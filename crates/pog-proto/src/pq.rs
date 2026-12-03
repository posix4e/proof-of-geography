//! Post-Quantum & Crypto-Agile Primitives for Proof of Geography:
//! - Explicit algorithm discriminators (`SignatureAlgorithm`, `KemAlgorithm`) that fail closed on
//!   unknown identifiers while remaining 100% backwards-compatible with existing `v0.2.0` artifacts.
//! - Pure-Rust NIST FIPS 203 **ML-KEM-768** (zero `unsafe`, zero C/cmake dependencies).
//! - Pure-Rust NIST FIPS 204 **ML-DSA-65** (zero `unsafe`, zero C/cmake dependencies).
//! - Domain-separated hybrid **X25519 + ML-KEM-768** key combiner for Phase 1 v3 (`POG-PHASE1-V3`).

use crate::wire::{ct_eq_32, HandshakeSessionKeys, ProtoError};
use fips203::ml_kem_768;
use fips203::traits::{Decaps, Encaps, KeyGen as KemKeyGen, SerDes as KemSerDes};
use fips204::ml_dsa_65;
use fips204::traits::{KeyGen as DsaKeyGen, SerDes as DsaSerDes, Signer as DsaSigner, Verifier as DsaVerifier};
use serde::{Deserialize, Serialize};

/// FIPS 203 ML-KEM-768 encapsulation key (public key) length in bytes.
pub const ML_KEM_768_EK_LEN: usize = ml_kem_768::EK_LEN; // 1184
/// FIPS 203 ML-KEM-768 ciphertext length in bytes.
pub const ML_KEM_768_CT_LEN: usize = ml_kem_768::CT_LEN; // 1088
/// FIPS 203 ML-KEM-768 shared secret length in bytes.
pub const ML_KEM_768_SS_LEN: usize = fips203::SSK_LEN; // 32

/// FIPS 204 ML-DSA-65 public (verifying) key length in bytes.
pub const ML_DSA_65_PK_LEN: usize = ml_dsa_65::PK_LEN; // 1952
/// FIPS 204 ML-DSA-65 secret (signing) key length in bytes.
pub const ML_DSA_65_SK_LEN: usize = ml_dsa_65::SK_LEN; // 4032
/// FIPS 204 ML-DSA-65 signature length in bytes.
pub const ML_DSA_65_SIG_LEN: usize = ml_dsa_65::SIG_LEN; // 3309

/// Explicit FIPS 204 context string domain-separating all Proof of Geography ML-DSA-65 signatures.
pub const POG_ML_DSA_65_CONTEXT: &[u8] = b"POG-ML-DSA-65-V1";

const DOMAIN_HYBRID_MASTER_V3: &[u8] = b"POG-PHASE1-HYBRID-KEM-V3";
const DOMAIN_KEY_PHASE2_MAC_V3: &[u8] = b"POG-PHASE2-MAC-KEY-V3";
const DOMAIN_ANCHOR_CONFIRM_V3: &[u8] = b"POG-PHASE1-ANCHOR-CONFIRM-V3";
const DOMAIN_PROVER_CONFIRM_V3: &[u8] = b"POG-PHASE1-PROVER-CONFIRM-V3";

/// Explicit signature algorithm identifier for crypto-agile Proof of Geography artifacts
/// (`SignedNetworkRegistry`, `AnchorEndorsement`, `AnchorReceipt`, `CoarseJurisdictionLease`,
/// and Phase 1 handshakes).
///
/// Defaults to `Ed25519` when omitted in legacy `v0.2.0` JSON; rejects any unrecognized value
/// fail-closed during deserialization.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
pub enum SignatureAlgorithm {
    /// Classical Ed25519 (RFC 8032) — 32-byte public key, 64-byte signature.
    #[default]
    #[serde(rename = "ed25519")]
    Ed25519,
    /// Post-quantum hybrid: BOTH Ed25519 AND NIST FIPS 204 ML-DSA-65 MUST verify.
    #[serde(rename = "ed25519+ml-dsa-65")]
    Ed25519MlDsa65,
}

impl SignatureAlgorithm {
    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::Ed25519 => "ed25519",
            Self::Ed25519MlDsa65 => "ed25519+ml-dsa-65",
        }
    }

    pub const fn is_ed25519(&self) -> bool {
        matches!(self, Self::Ed25519)
    }

    pub const fn is_post_quantum_hybrid(&self) -> bool {
        matches!(self, Self::Ed25519MlDsa65)
    }
}

/// Explicit key-agreement / KEM algorithm identifier for Phase 1 handshakes and receipts.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
pub enum KemAlgorithm {
    /// Classical X25519 ECDH (RFC 7748) — Phase 1 v2 (`POG-PHASE1-V2`).
    #[default]
    #[serde(rename = "x25519")]
    X25519,
    /// Post-quantum hybrid X25519 + NIST FIPS 203 ML-KEM-768 — Phase 1 v3 (`POG-PHASE1-V3`).
    #[serde(rename = "x25519+ml-kem-768")]
    X25519MlKem768,
}

impl KemAlgorithm {
    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::X25519 => "x25519",
            Self::X25519MlKem768 => "x25519+ml-kem-768",
        }
    }

    pub const fn is_post_quantum_hybrid(&self) -> bool {
        matches!(self, Self::X25519MlKem768)
    }
}

/// Ephemeral FIPS 203 ML-KEM-768 keypair held in RAM for a single Phase 1 v3 session.
pub struct MlKem768Keypair {
    ek: ml_kem_768::EncapsKey,
    dk: ml_kem_768::DecapsKey,
}

impl MlKem768Keypair {
    pub fn generate() -> Result<Self, ProtoError> {
        let (ek, dk) = ml_kem_768::KG::try_keygen()
            .map_err(|e| ProtoError::HandshakeAuthFailed(format!("ML-KEM-768 keygen failed: {e}")))?;
        Ok(Self { ek, dk })
    }

    pub fn encaps_key_bytes(&self) -> [u8; ML_KEM_768_EK_LEN] {
        self.ek.clone().into_bytes()
    }

    pub fn encaps_key_hex(&self) -> String {
        hex::encode(self.encaps_key_bytes())
    }

    pub fn decaps(&self, ct_bytes: &[u8]) -> Result<[u8; ML_KEM_768_SS_LEN], ProtoError> {
        let ct_arr: [u8; ML_KEM_768_CT_LEN] = ct_bytes.try_into().map_err(|_| {
            ProtoError::HandshakeAuthFailed(format!(
                "ML-KEM-768 ciphertext must be {ML_KEM_768_CT_LEN} bytes (got {})",
                ct_bytes.len()
            ))
        })?;
        let ct = ml_kem_768::CipherText::try_from_bytes(ct_arr)
            .map_err(|e| ProtoError::HandshakeAuthFailed(format!("invalid ML-KEM-768 ciphertext: {e}")))?;
        let ssk = self
            .dk
            .try_decaps(&ct)
            .map_err(|e| ProtoError::HandshakeAuthFailed(format!("ML-KEM-768 decaps failed: {e}")))?;
        Ok(ssk.into_bytes())
    }
}

/// Encapsulate a fresh 32-byte shared secret against a peer's 1184-byte ML-KEM-768 encapsulation key.
/// Returns `(ciphertext_1088_bytes, shared_secret_32_bytes)`.
pub fn ml_kem_768_encaps(
    ek_bytes: &[u8],
) -> Result<([u8; ML_KEM_768_CT_LEN], [u8; ML_KEM_768_SS_LEN]), ProtoError> {
    let ek_arr: [u8; ML_KEM_768_EK_LEN] = ek_bytes.try_into().map_err(|_| {
        ProtoError::HandshakeAuthFailed(format!(
            "ML-KEM-768 encapsulation key must be {ML_KEM_768_EK_LEN} bytes (got {})",
            ek_bytes.len()
        ))
    })?;
    let ek = ml_kem_768::EncapsKey::try_from_bytes(ek_arr)
        .map_err(|e| ProtoError::HandshakeAuthFailed(format!("invalid ML-KEM-768 encaps key: {e}")))?;
    let (ssk, ct) = ek
        .try_encaps()
        .map_err(|e| ProtoError::HandshakeAuthFailed(format!("ML-KEM-768 encaps failed: {e}")))?;
    Ok((ct.into_bytes(), ssk.into_bytes()))
}

/// NIST FIPS 204 ML-DSA-65 keypair (1952-byte public key, 3309-byte signatures).
#[derive(Clone)]
pub struct MlDsa65Keypair {
    pk: ml_dsa_65::PublicKey,
    sk: ml_dsa_65::PrivateKey,
}

impl std::fmt::Debug for MlDsa65Keypair {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MlDsa65Keypair")
            .field("pk_prefix", &&self.public_key_hex()[..16])
            .finish()
    }
}

impl MlDsa65Keypair {
    pub fn generate() -> Result<Self, ProtoError> {
        let (pk, sk) = ml_dsa_65::KG::try_keygen()
            .map_err(|e| ProtoError::SignatureError(format!("ML-DSA-65 keygen failed: {e}")))?;
        Ok(Self { pk, sk })
    }

    pub fn from_seed(seed: &[u8; 32]) -> Self {
        let (pk, sk) = ml_dsa_65::KG::keygen_from_seed(seed);
        Self { pk, sk }
    }

    pub fn from_secret_bytes(sk_bytes: &[u8]) -> Result<Self, ProtoError> {
        let sk_arr: [u8; ML_DSA_65_SK_LEN] = sk_bytes.try_into().map_err(|_| {
            ProtoError::SignatureError(format!(
                "ML-DSA-65 secret key must be {ML_DSA_65_SK_LEN} bytes (got {})",
                sk_bytes.len()
            ))
        })?;
        let sk = ml_dsa_65::PrivateKey::try_from_bytes(sk_arr)
            .map_err(|e| ProtoError::SignatureError(format!("invalid ML-DSA-65 secret key: {e}")))?;
        let pk = sk.get_public_key();
        Ok(Self { pk, sk })
    }

    pub fn public_key_bytes(&self) -> [u8; ML_DSA_65_PK_LEN] {
        self.pk.clone().into_bytes()
    }

    pub fn public_key_hex(&self) -> String {
        hex::encode(self.public_key_bytes())
    }

    pub fn secret_key_bytes(&self) -> [u8; ML_DSA_65_SK_LEN] {
        self.sk.clone().into_bytes()
    }

    pub fn sign(&self, message: &[u8]) -> Result<[u8; ML_DSA_65_SIG_LEN], ProtoError> {
        self.sk
            .try_sign(message, POG_ML_DSA_65_CONTEXT)
            .map_err(|e| ProtoError::SignatureError(format!("ML-DSA-65 sign failed: {e}")))
    }

    pub fn sign_hex(&self, message: &[u8]) -> Result<String, ProtoError> {
        Ok(hex::encode(self.sign(message)?))
    }
}

/// Verify a FIPS 204 ML-DSA-65 signature over `message` with `POG_ML_DSA_65_CONTEXT`.
pub fn verify_ml_dsa_65(
    pk_bytes: &[u8],
    message: &[u8],
    sig_bytes: &[u8],
    label: &str,
) -> Result<(), ProtoError> {
    let pk_arr: [u8; ML_DSA_65_PK_LEN] = pk_bytes.try_into().map_err(|_| {
        ProtoError::SignatureError(format!(
            "{label}: ML-DSA-65 public key must be {ML_DSA_65_PK_LEN} bytes (got {})",
            pk_bytes.len()
        ))
    })?;
    let sig_arr: [u8; ML_DSA_65_SIG_LEN] = sig_bytes.try_into().map_err(|_| {
        ProtoError::SignatureError(format!(
            "{label}: ML-DSA-65 signature must be {ML_DSA_65_SIG_LEN} bytes (got {})",
            sig_bytes.len()
        ))
    })?;
    let pk = ml_dsa_65::PublicKey::try_from_bytes(pk_arr)
        .map_err(|e| ProtoError::SignatureError(format!("{label}: invalid ML-DSA-65 pk: {e}")))?;
    if !pk.verify(message, &sig_arr, POG_ML_DSA_65_CONTEXT) {
        return Err(ProtoError::SignatureError(format!(
            "{label}: ML-DSA-65 signature verification failed"
        )));
    }
    Ok(())
}

/// Verify a hex-encoded FIPS 204 ML-DSA-65 signature against a hex-encoded public key.
pub fn verify_ml_dsa_65_hex(
    pk_hex: &str,
    message: &[u8],
    sig_hex: &str,
    label: &str,
) -> Result<(), ProtoError> {
    let pk_raw = hex::decode(pk_hex)
        .map_err(|e| ProtoError::SignatureError(format!("{label}: bad ML-DSA-65 pk hex: {e}")))?;
    let sig_raw = hex::decode(sig_hex)
        .map_err(|e| ProtoError::SignatureError(format!("{label}: bad ML-DSA-65 sig hex: {e}")))?;
    verify_ml_dsa_65(&pk_raw, message, &sig_raw, label)
}

/// Combine classical X25519 + post-quantum FIPS 203 ML-KEM-768 shared secrets into domain-separated
/// Phase 1 v3 session keys (BLAKE3 KDF over `DOMAIN_HYBRID_MASTER_V3 || ss_mlkem || ss_x25519 || H_hs`).
///
/// Fails closed if either shared secret is all-zero. Preserves security as long as AT LEAST ONE
/// of X25519 or ML-KEM-768 remains secure.
pub fn derive_handshake_keys_v3_hybrid(
    ss_x25519: &[u8; 32],
    ss_mlkem768: &[u8; 32],
    handshake_transcript_hash: &[u8; 32],
) -> Result<HandshakeSessionKeys, ProtoError> {
    if ct_eq_32(ss_x25519, &[0u8; 32]) {
        return Err(ProtoError::WeakDhSharedSecret);
    }
    if ct_eq_32(ss_mlkem768, &[0u8; 32]) {
        return Err(ProtoError::HandshakeAuthFailed(
            "ML-KEM-768 shared secret must not be all-zero".into(),
        ));
    }

    // Standard hybrid combiner hashing BOTH secrets together with the full transcript hash.
    let mut mk_h = blake3::Hasher::new();
    mk_h.update(DOMAIN_HYBRID_MASTER_V3);
    mk_h.update(ss_mlkem768);
    mk_h.update(ss_x25519);
    mk_h.update(handshake_transcript_hash);
    let master_key: [u8; 32] = *mk_h.finalize().as_bytes();

    let mut p2_h = blake3::Hasher::new_keyed(&master_key);
    p2_h.update(DOMAIN_KEY_PHASE2_MAC_V3);
    p2_h.update(handshake_transcript_hash);
    let phase2_mac_key = *p2_h.finalize().as_bytes();

    let mut ac_h = blake3::Hasher::new_keyed(&master_key);
    ac_h.update(DOMAIN_ANCHOR_CONFIRM_V3);
    ac_h.update(handshake_transcript_hash);
    let anchor_confirm_mac = *ac_h.finalize().as_bytes();

    let mut pc_h = blake3::Hasher::new_keyed(&master_key);
    pc_h.update(DOMAIN_PROVER_CONFIRM_V3);
    pc_h.update(handshake_transcript_hash);
    let prover_confirm_mac = *pc_h.finalize().as_bytes();

    Ok(HandshakeSessionKeys {
        handshake_transcript_hash: *handshake_transcript_hash,
        phase2_mac_key,
        anchor_confirm_mac,
        prover_confirm_mac,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_ml_kem_768_roundtrip_and_tamper() {
        let kp = MlKem768Keypair::generate().unwrap();
        let ek = kp.encaps_key_bytes();
        assert_eq!(ek.len(), 1184);

        let (mut ct, ss_sender) = ml_kem_768_encaps(&ek).unwrap();
        assert_eq!(ct.len(), 1088);
        let ss_receiver = kp.decaps(&ct).unwrap();
        assert_eq!(ss_sender, ss_receiver);

        // Tampering ciphertext triggers ML-KEM implicit rejection (different shared secret).
        ct[0] ^= 0xFF;
        let ss_tampered = kp.decaps(&ct).unwrap();
        assert_ne!(ss_sender, ss_tampered);
    }

    #[test]
    fn test_ml_dsa_65_sign_verify_and_tamper() {
        let kp = MlDsa65Keypair::generate().unwrap();
        let pk = kp.public_key_bytes();
        assert_eq!(pk.len(), 1952);

        let msg = b"proof-of-geography hybrid pq signature test";
        let mut sig = kp.sign(msg).unwrap();
        assert_eq!(sig.len(), 3309);
        verify_ml_dsa_65(&pk, msg, &sig, "test").unwrap();

        // Wrong message fails
        assert!(verify_ml_dsa_65(&pk, b"tampered", &sig, "test").is_err());

        // Bit-flipped signature fails
        sig[10] ^= 0x01;
        assert!(verify_ml_dsa_65(&pk, msg, &sig, "test").is_err());
    }

    #[test]
    fn test_hybrid_combiner_rejects_zero_secrets() {
        let nz = [0x42u8; 32];
        let zero = [0u8; 32];
        let hs = [0x11u8; 32];
        assert!(derive_handshake_keys_v3_hybrid(&zero, &nz, &hs).is_err());
        assert!(derive_handshake_keys_v3_hybrid(&nz, &zero, &hs).is_err());
        let k1 = derive_handshake_keys_v3_hybrid(&nz, &nz, &hs).unwrap();
        let k2 = derive_handshake_keys_v3_hybrid(&nz, &[0x43u8; 32], &hs).unwrap();
        assert_ne!(k1.phase2_mac_key, k2.phase2_mac_key);
    }

    #[test]
    fn test_algorithm_serde_fail_closed() {
        assert_eq!(
            serde_json::from_str::<SignatureAlgorithm>("\"ed25519\"").unwrap(),
            SignatureAlgorithm::Ed25519
        );
        assert_eq!(
            serde_json::from_str::<SignatureAlgorithm>("\"ed25519+ml-dsa-65\"").unwrap(),
            SignatureAlgorithm::Ed25519MlDsa65
        );
        assert!(serde_json::from_str::<SignatureAlgorithm>("\"rsa-md5\"").is_err());
        assert_eq!(
            serde_json::from_str::<KemAlgorithm>("\"x25519+ml-kem-768\"").unwrap(),
            KemAlgorithm::X25519MlKem768
        );
        assert!(serde_json::from_str::<KemAlgorithm>("\"none\"").is_err());
    }
}
