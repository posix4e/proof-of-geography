//! Pure-Rust Hybrid Post-Quantum TLS 1.3 (`X25519MLKEM768`, NamedGroup `0x11ec`) for `rustls 0.23`.
//!
//! Implements IETF `draft-ietf-tls-ecdhe-mlkem` (`X25519MLKEM768`) directly on top of
//! `rustls::crypto::ring::default_provider()` + pure-Rust NIST FIPS 203 `fips203::ml_kem_768`:
//! - **Zero C/CMake/glibc dependencies** — compiles 100% deterministically into static `musl`
//!   `FROM scratch` Confidential Space / Nitro Enclave binaries.
//! - **Exact IETF wire layout (`post_quantum_first = true`):**
//!   - Client KeyShare (1216 B): `ML-KEM-768 EK (1184 B) || X25519 pub (32 B)`
//!   - Server KeyShare (1120 B): `ML-KEM-768 CT (1088 B) || X25519 pub (32 B)`
//!   - Shared Secret (64 B):     `ML-KEM-768 SS (32 B)   || X25519 SS (32 B)`
//! - **Seamless fallback:** Exposes `hybrid_component()` for `X25519` so classical TLS 1.3 clients
//!   fall back cleanly while Chrome/Firefox/OpenSSL 3.5/Cloudflare/`pog-cli` negotiate
//!   `X25519MLKEM768` out of the box!

use crate::pq::{ml_kem_768_encaps, MlKem768Keypair, ML_KEM_768_CT_LEN, ML_KEM_768_EK_LEN};
use rustls::crypto::ring::kx_group as ring_kx;
use rustls::crypto::{ActiveKeyExchange, CompletedKeyExchange, CryptoProvider, SharedSecret, SupportedKxGroup};
use rustls::{Error, NamedGroup, PeerMisbehaved, ProtocolVersion};

const X25519_LEN: usize = 32;
const INVALID_KEY_SHARE: Error = Error::PeerMisbehaved(PeerMisbehaved::InvalidKeyShare);

/// Pure-Rust `X25519MLKEM768` (`0x11ec`, IETF `draft-ietf-tls-ecdhe-mlkem`) `SupportedKxGroup`.
pub static X25519MLKEM768: &dyn SupportedKxGroup = &X25519MlKem768Group;

/// Build a `rustls::crypto::CryptoProvider` based on `ring` with **`X25519MLKEM768` preferred first**
/// ahead of `X25519`, `SECP256R1`, and `SECP384R1`.
pub fn pq_ring_crypto_provider() -> CryptoProvider {
    let mut provider = rustls::crypto::ring::default_provider();
    let mut kx = Vec::with_capacity(provider.kx_groups.len() + 1);
    kx.push(X25519MLKEM768);
    kx.extend_from_slice(&provider.kx_groups);
    provider.kx_groups = kx;
    provider
}

/// Install the PQ-hybrid `X25519MLKEM768` + `ring` provider as the process-wide `rustls` default.
pub fn install_pq_tls_provider() {
    let _ = pq_ring_crypto_provider().install_default();
}

#[derive(Debug)]
struct X25519MlKem768Group;

impl SupportedKxGroup for X25519MlKem768Group {
    fn start(&self) -> Result<Box<dyn ActiveKeyExchange>, Error> {
        let classical = ring_kx::X25519.start()?;
        let mlkem = MlKem768Keypair::generate().map_err(|_| Error::FailedToGetRandomBytes)?;
        let ek_bytes = mlkem.encaps_key_bytes();

        // IETF X25519MLKEM768 wire order: ML-KEM-768 EK (1184 B) || X25519 pub (32 B).
        let mut combined_pub_key = Vec::with_capacity(ML_KEM_768_EK_LEN + X25519_LEN);
        combined_pub_key.extend_from_slice(&ek_bytes);
        combined_pub_key.extend_from_slice(classical.pub_key());

        Ok(Box::new(ActiveX25519MlKem768 {
            classical,
            mlkem,
            combined_pub_key,
        }))
    }

    fn start_and_complete(&self, client_share: &[u8]) -> Result<CompletedKeyExchange, Error> {
        if client_share.len() != ML_KEM_768_EK_LEN + X25519_LEN {
            return Err(INVALID_KEY_SHARE);
        }
        let (pq_ek, cl_share) = client_share.split_at(ML_KEM_768_EK_LEN);

        let cl = ring_kx::X25519.start_and_complete(cl_share)?;
        let (pq_ct, pq_ss) = ml_kem_768_encaps(pq_ek).map_err(|_| INVALID_KEY_SHARE)?;

        // Server share: ML-KEM-768 CT (1088 B) || X25519 pub (32 B).
        let mut pub_key = Vec::with_capacity(ML_KEM_768_CT_LEN + X25519_LEN);
        pub_key.extend_from_slice(&pq_ct);
        pub_key.extend_from_slice(&cl.pub_key);

        // Shared secret: ML-KEM-768 SS (32 B) || X25519 SS (32 B).
        let mut secret = Vec::with_capacity(pq_ss.len() + cl.secret.secret_bytes().len());
        secret.extend_from_slice(&pq_ss);
        secret.extend_from_slice(cl.secret.secret_bytes());

        Ok(CompletedKeyExchange {
            group: NamedGroup::X25519MLKEM768,
            pub_key,
            secret: SharedSecret::from(secret),
        })
    }

    fn name(&self) -> NamedGroup {
        NamedGroup::X25519MLKEM768
    }

    fn usable_for_version(&self, version: ProtocolVersion) -> bool {
        version == ProtocolVersion::TLSv1_3
    }
}

struct ActiveX25519MlKem768 {
    classical: Box<dyn ActiveKeyExchange>,
    mlkem: MlKem768Keypair,
    combined_pub_key: Vec<u8>,
}

impl ActiveKeyExchange for ActiveX25519MlKem768 {
    fn complete(self: Box<Self>, peer_pub_key: &[u8]) -> Result<SharedSecret, Error> {
        if peer_pub_key.len() != ML_KEM_768_CT_LEN + X25519_LEN {
            return Err(INVALID_KEY_SHARE);
        }
        let (pq_ct, cl_share) = peer_pub_key.split_at(ML_KEM_768_CT_LEN);

        let cl_ss = self.classical.complete(cl_share)?;
        let pq_ss = self.mlkem.decaps(pq_ct).map_err(|_| INVALID_KEY_SHARE)?;

        let mut secret = Vec::with_capacity(pq_ss.len() + cl_ss.secret_bytes().len());
        secret.extend_from_slice(&pq_ss);
        secret.extend_from_slice(cl_ss.secret_bytes());
        Ok(SharedSecret::from(secret))
    }

    fn hybrid_component(&self) -> Option<(NamedGroup, &[u8])> {
        Some((self.classical.group(), self.classical.pub_key()))
    }

    fn complete_hybrid_component(
        self: Box<Self>,
        peer_pub_key: &[u8],
    ) -> Result<SharedSecret, Error> {
        self.classical.complete(peer_pub_key)
    }

    fn pub_key(&self) -> &[u8] {
        &self.combined_pub_key
    }

    fn group(&self) -> NamedGroup {
        NamedGroup::X25519MLKEM768
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_x25519mlkem768_kx_roundtrip_and_fallback() {
        // 1. Full hybrid PQ client <-> server key exchange
        let client_kx = X25519MLKEM768.start().unwrap();
        assert_eq!(client_kx.group(), NamedGroup::X25519MLKEM768);
        assert_eq!(client_kx.pub_key().len(), 1184 + 32);

        let server_done = X25519MLKEM768
            .start_and_complete(client_kx.pub_key())
            .unwrap();
        assert_eq!(server_done.group, NamedGroup::X25519MLKEM768);
        assert_eq!(server_done.pub_key.len(), 1088 + 32);
        assert_eq!(server_done.secret.secret_bytes().len(), 64);

        let client_ss = client_kx.complete(&server_done.pub_key).unwrap();
        assert_eq!(client_ss.secret_bytes(), server_done.secret.secret_bytes());

        // 2. Graceful classical X25519 fallback when peer only speaks X25519
        let client_kx2 = X25519MLKEM768.start().unwrap();
        let (comp_group, comp_pk) = client_kx2.hybrid_component().unwrap();
        assert_eq!(comp_group, NamedGroup::X25519);
        assert_eq!(comp_pk.len(), 32);
        let cl_server = ring_kx::X25519.start_and_complete(comp_pk).unwrap();
        let cl_client_ss = client_kx2
            .complete_hybrid_component(&cl_server.pub_key)
            .unwrap();
        assert_eq!(cl_client_ss.secret_bytes(), cl_server.secret.secret_bytes());
    }

    #[test]
    fn test_x25519mlkem768_rejects_bad_share_lengths() {
        assert!(X25519MLKEM768.start_and_complete(&[0u8; 32]).is_err());
        let client_kx = X25519MLKEM768.start().unwrap();
        assert!(client_kx.complete(&[0u8; 64]).is_err());
    }

    #[test]
    fn test_full_tls13_handshake_negotiates_x25519mlkem768_and_falls_back_for_classical() {
        use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName};
        use rustls::{ClientConfig, ClientConnection, RootCertStore, ServerConfig, ServerConnection};
        use std::sync::Arc;

        let cert = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
        let cert_der = CertificateDer::from(cert.cert.der().to_vec());
        let key_der = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(cert.key_pair.serialize_der()));

        let pq_provider = Arc::new(pq_ring_crypto_provider());
        let server_cfg = Arc::new(
            ServerConfig::builder_with_provider(Arc::clone(&pq_provider))
                .with_protocol_versions(&[&rustls::version::TLS13])
                .unwrap()
                .with_no_client_auth()
                .with_single_cert(vec![cert_der.clone()], key_der)
                .unwrap(),
        );

        let mut roots = RootCertStore::empty();
        roots.add(cert_der).unwrap();

        let drive = |client: &mut ClientConnection, server: &mut ServerConnection| {
            let mut buf = Vec::new();
            for _ in 0..10 {
                if !client.is_handshaking() && !server.is_handshaking() {
                    break;
                }
                buf.clear();
                let _ = client.write_tls(&mut buf);
                if !buf.is_empty() {
                    server.read_tls(&mut &buf[..]).unwrap();
                    server.process_new_packets().unwrap();
                }
                buf.clear();
                let _ = server.write_tls(&mut buf);
                if !buf.is_empty() {
                    client.read_tls(&mut &buf[..]).unwrap();
                    client.process_new_packets().unwrap();
                }
            }
            assert!(!client.is_handshaking() && !server.is_handshaking());
        };

        // 1. PQ client <-> PQ server negotiates X25519MLKEM768 + identical TLS 1.3 EKM!
        let pq_client_cfg = Arc::new(
            ClientConfig::builder_with_provider(Arc::clone(&pq_provider))
                .with_protocol_versions(&[&rustls::version::TLS13])
                .unwrap()
                .with_root_certificates(roots.clone())
                .with_no_client_auth(),
        );
        let mut c1 = ClientConnection::new(pq_client_cfg, ServerName::try_from("localhost").unwrap()).unwrap();
        let mut s1 = ServerConnection::new(Arc::clone(&server_cfg)).unwrap();
        drive(&mut c1, &mut s1);
        assert_eq!(
            c1.negotiated_key_exchange_group().unwrap().name(),
            NamedGroup::X25519MLKEM768
        );
        assert_eq!(
            s1.negotiated_key_exchange_group().unwrap().name(),
            NamedGroup::X25519MLKEM768
        );
        let mut ekm_c = [0u8; 32];
        let mut ekm_s = [0u8; 32];
        c1.export_keying_material(&mut ekm_c, b"EXPORTER-pog-inference-v1", None).unwrap();
        s1.export_keying_material(&mut ekm_s, b"EXPORTER-pog-inference-v1", None).unwrap();
        assert_eq!(ekm_c, ekm_s);

        // 2. Classical-only client <-> PQ server gracefully falls back to X25519!
        let cl_provider = Arc::new(rustls::crypto::ring::default_provider());
        let cl_client_cfg = Arc::new(
            ClientConfig::builder_with_provider(cl_provider)
                .with_protocol_versions(&[&rustls::version::TLS13])
                .unwrap()
                .with_root_certificates(roots)
                .with_no_client_auth(),
        );
        let mut c2 = ClientConnection::new(cl_client_cfg, ServerName::try_from("localhost").unwrap()).unwrap();
        let mut s2 = ServerConnection::new(server_cfg).unwrap();
        drive(&mut c2, &mut s2);
        assert_eq!(c2.negotiated_key_exchange_group().unwrap().name(), NamedGroup::X25519);
        assert_eq!(s2.negotiated_key_exchange_group().unwrap().name(), NamedGroup::X25519);
    }
}
