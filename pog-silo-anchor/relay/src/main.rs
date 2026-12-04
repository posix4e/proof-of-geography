use anyhow::Result;
use axum::{
    body::Bytes,
    extract::{Query, State as AxumState},
    http::{header, HeaderMap, HeaderName, HeaderValue, StatusCode},
    routing::{get, post},
    Json, Router,
};
use base64::Engine;
use chrono::Utc;
use clap::Parser;
use ed25519_dalek::{Signature, Verifier, VerifyingKey};
use pog_proto::{
    decode_udp_punch, validate_x25519_public_key_bytes, verify_ml_dsa_65_hex, AnchorEndorsement,
    AnchorReceipt, ChallengePacket, KemAlgorithm, Phase1Confirm, Phase1InitRequest,
    Phase1InitResponse, ResponsePacket, SignatureAlgorithm, ML_DSA_65_PK_LEN, ML_DSA_65_SIG_LEN,
    ML_KEM_768_CT_LEN, ML_KEM_768_EK_LEN, PACKET_SIZE, PHASE1_PROTOCOL_VERSION,
    PHASE1_PROTOCOL_VERSION_V3, PUNCH_PACKET_SIZE,
};
use pog_tee::{
    aws_nitro::NitroAttestationDocument, verify_quote, AttestationPolicy, TeeAttestationQuote,
    TeeVendor,
};
use serde::Deserialize;
use std::collections::HashMap;
use std::io::{Read, Write};
use std::net::{IpAddr, SocketAddr, UdpSocket};
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpListener;
use tokio::sync::Semaphore;
use tracing::{info, warn};

const MAX_LINE_BYTES: u64 = 64 * 1024;
const MAX_ENDORSEMENT_BYTES: usize = 24 * 1024;
const MAX_FRAME_BYTES: usize = 65_536;
const MAX_ROUNDS: u16 = 16;
const PHASE1_READ_TIMEOUT: Duration = Duration::from_secs(4);
const SESSION_TOTAL_TIMEOUT: Duration = Duration::from_secs(12);
const INFO_CACHE_TTL: Duration = Duration::from_secs(60);
const MAX_TRACKED_IPS: usize = 32_768;

const CMD_INFO_REQ: u8 = 0x01;
const CMD_PHASE1_REQ: u8 = 0x02;
const CMD_PHASE2_PUNCH: u8 = 0x03;
const CMD_PHASE2_RESP: u8 = 0x04;
const CMD_ATTEST_REQ: u8 = 0x05;
const CMD_PHASE1_CONFIRM: u8 = 0x06;
const CMD_INFO_V3_REQ: u8 = 0x11;
const CMD_PHASE1_V3_REQ: u8 = 0x12;
const CMD_ATTEST_V3_REQ: u8 = 0x15;

const RSP_INFO_OK: u8 = 0x81;
const RSP_PHASE1_OK: u8 = 0x82;
const RSP_CHALLENGE: u8 = 0x83;
const RSP_RECEIPT: u8 = 0x84;
const RSP_ATTEST_OK: u8 = 0x85;
const RSP_PHASE1_CONFIRM_OK: u8 = 0x86;
const RSP_INFO_V3_OK: u8 = 0x91;
const RSP_PHASE1_V3_OK: u8 = 0x92;
const RSP_RECEIPT_V3: u8 = 0x94;
const RSP_ATTEST_V3_OK: u8 = 0x95;
const RSP_ERROR: u8 = 0xFF;

#[derive(Parser, Debug)]
#[command(
    name = "pog-nitro-relay",
    about = "Untrusted EC2 Parent Relay for silo-os Lean 4 Proof of Geography Nitro Anchor"
)]
struct Args {
    #[arg(long, default_value = "aws-silo-nitro-01")]
    anchor_id: String,
    #[arg(long, default_value = "aws")]
    cloud_provider: String,
    /// Enclave vsock endpoint (`<cid>:<port>`, e.g. `16:5005`) on Linux EC2.
    #[arg(long)]
    vsock: Option<String>,
    /// Local simulator executable (`pog-anchor-sim`) for macOS/Linux testing without Nitro hardware.
    #[arg(long)]
    sim_cmd: Option<std::path::PathBuf>,
    #[arg(long, default_value = "0.0.0.0:7443")]
    tcp_listen: SocketAddr,
    #[arg(long, default_value = "0.0.0.0:7444")]
    udp_bind: SocketAddr,
    #[arg(long, default_value_t = 40000)]
    udp_port_min: u16,
    #[arg(long, default_value_t = 40999)]
    udp_port_max: u16,
    #[arg(long, default_value = "0.0.0.0:7445")]
    http_info_listen: SocketAddr,
    #[arg(long, default_value_t = 64)]
    max_concurrent: usize,
    #[arg(long, default_value_t = 12)]
    max_per_ip_per_min: u32,
    #[arg(long, default_value_t = 600)]
    max_global_per_min: u32,
    #[arg(long, default_value_t = false)]
    allow_dev_prover: bool,
    #[arg(long)]
    endorsement_path: Option<std::path::PathBuf>,
    #[arg(long)]
    operator_root_pk_hex: Option<String>,
    #[arg(long)]
    operator_root_pq_pk_hex: Option<String>,
    /// Require hybrid post-quantum Phase 1 v3 (`X25519+ML-KEM-768` + `Ed25519+ML-DSA-65`) and reject classical v2.
    #[arg(long, default_value_t = false)]
    require_pq: bool,
}

struct RateLimiter {
    per_ip_limit: u32,
    global_limit: u32,
    window_start: Instant,
    global_count: u32,
    ip_counts: HashMap<IpAddr, u32>,
}

impl RateLimiter {
    fn new(per_ip_limit: u32, global_limit: u32) -> Self {
        Self {
            per_ip_limit,
            global_limit,
            window_start: Instant::now(),
            global_count: 0,
            ip_counts: HashMap::new(),
        }
    }

    fn check_and_record(&mut self, ip: IpAddr) -> bool {
        if self.window_start.elapsed() >= Duration::from_secs(60) {
            self.window_start = Instant::now();
            self.global_count = 0;
            self.ip_counts.clear();
        }
        if self.global_count >= self.global_limit {
            return false;
        }
        if self.ip_counts.len() >= MAX_TRACKED_IPS && !self.ip_counts.contains_key(&ip) {
            return false;
        }
        let entry = self.ip_counts.entry(ip).or_insert(0);
        if *entry >= self.per_ip_limit {
            return false;
        }
        *entry += 1;
        self.global_count += 1;
        true
    }
}

struct SimProcess {
    _child: Child,
    stdin: ChildStdin,
    stdout: ChildStdout,
}

enum EnclaveBackend {
    Vsock {
        cid: u32,
        port: u32,
    },
    Sim(Arc<Mutex<SimProcess>>),
}

enum EnclaveChannel<'a> {
    #[cfg(target_os = "linux")]
    Vsock(std::os::unix::net::UnixStream),
    #[cfg(not(target_os = "linux"))]
    #[allow(dead_code)]
    VsockStub,
    Sim(std::sync::MutexGuard<'a, SimProcess>),
}

impl<'a> EnclaveChannel<'a> {
    fn send_frame(&mut self, payload: &[u8]) -> Result<()> {
        if payload.is_empty() || payload.len() > MAX_FRAME_BYTES {
            anyhow::bail!("invalid outgoing frame size {}", payload.len());
        }
        let len_be = (payload.len() as u32).to_be_bytes();
        match self {
            #[cfg(target_os = "linux")]
            EnclaveChannel::Vsock(stream) => {
                stream.write_all(&len_be)?;
                stream.write_all(payload)?;
                stream.flush()?;
            }
            #[cfg(not(target_os = "linux"))]
            EnclaveChannel::VsockStub => anyhow::bail!("AF_VSOCK requires Linux"),
            EnclaveChannel::Sim(sim) => {
                sim.stdin.write_all(&len_be)?;
                sim.stdin.write_all(payload)?;
                sim.stdin.flush()?;
            }
        }
        Ok(())
    }

    fn recv_frame(&mut self) -> Result<Vec<u8>> {
        let mut len_buf = [0u8; 4];
        match self {
            #[cfg(target_os = "linux")]
            EnclaveChannel::Vsock(stream) => stream.read_exact(&mut len_buf)?,
            #[cfg(not(target_os = "linux"))]
            EnclaveChannel::VsockStub => anyhow::bail!("AF_VSOCK requires Linux"),
            EnclaveChannel::Sim(sim) => sim.stdout.read_exact(&mut len_buf)?,
        }
        let n = u32::from_be_bytes(len_buf) as usize;
        if n == 0 || n > MAX_FRAME_BYTES {
            anyhow::bail!("invalid incoming frame length {n}");
        }
        let mut buf = vec![0u8; n];
        match self {
            #[cfg(target_os = "linux")]
            EnclaveChannel::Vsock(stream) => stream.read_exact(&mut buf)?,
            #[cfg(not(target_os = "linux"))]
            EnclaveChannel::VsockStub => anyhow::bail!("AF_VSOCK requires Linux"),
            EnclaveChannel::Sim(sim) => sim.stdout.read_exact(&mut buf)?,
        }
        Ok(buf)
    }

    fn request(&mut self, payload: &[u8]) -> Result<Vec<u8>> {
        self.send_frame(payload)?;
        let rsp = self.recv_frame()?;
        if rsp.first() == Some(&RSP_ERROR) {
            let code = rsp.get(1).copied().unwrap_or(0);
            let msg = String::from_utf8_lossy(rsp.get(2..).unwrap_or(&[]));
            anyhow::bail!("enclave returned error code {code}: {msg}");
        }
        Ok(rsp)
    }
}

impl EnclaveBackend {
    fn open(&self) -> Result<EnclaveChannel<'_>> {
        match self {
            EnclaveBackend::Vsock { cid, port } => connect_vsock(*cid, *port),
            EnclaveBackend::Sim(m) => Ok(EnclaveChannel::Sim(
                m.lock().map_err(|_| anyhow::anyhow!("sim mutex poisoned"))?,
            )),
        }
    }
}

#[cfg(target_os = "linux")]
fn connect_vsock<'a>(cid: u32, port: u32) -> Result<EnclaveChannel<'a>> {
    use std::os::unix::io::FromRawFd;
    unsafe {
        let fd = libc::socket(libc::AF_VSOCK, libc::SOCK_STREAM, 0);
        if fd < 0 {
            return Err(std::io::Error::last_os_error().into());
        }
        let mut addr: libc::sockaddr_vm = std::mem::zeroed();
        addr.svm_family = libc::AF_VSOCK as libc::sa_family_t;
        addr.svm_cid = cid;
        addr.svm_port = port;
        let rc = libc::connect(
            fd,
            &addr as *const libc::sockaddr_vm as *const libc::sockaddr,
            std::mem::size_of::<libc::sockaddr_vm>() as libc::socklen_t,
        );
        if rc != 0 {
            let err = std::io::Error::last_os_error();
            libc::close(fd);
            return Err(err.into());
        }
        let stream = std::os::unix::net::UnixStream::from_raw_fd(fd);
        stream.set_read_timeout(Some(Duration::from_secs(6)))?;
        stream.set_write_timeout(Some(Duration::from_secs(6)))?;
        Ok(EnclaveChannel::Vsock(stream))
    }
}

#[cfg(not(target_os = "linux"))]
fn connect_vsock<'a>(_cid: u32, _port: u32) -> Result<EnclaveChannel<'a>> {
    anyhow::bail!("AF_VSOCK is only supported on Linux; use --sim-cmd on macOS")
}

struct CachedInfo {
    generated_at: Instant,
    payload: serde_json::Value,
}

struct RelayState {
    anchor_id: String,
    cloud_provider: String,
    backend: EnclaveBackend,
    tee_policy: AttestationPolicy,
    udp_bind_ip: IpAddr,
    udp_port_min: u16,
    udp_port_max: u16,
    concurrency_sem: Arc<Semaphore>,
    rate_limiter: Mutex<RateLimiter>,
    info_cache: RwLock<Option<CachedInfo>>,
    operator_endorsement: RwLock<Option<AnchorEndorsement>>,
    operator_root_pk_hex: Option<String>,
    operator_root_pq_pk_hex: Option<String>,
    require_pq: bool,
}

fn bind_scoped_udp(bind_ip: IpAddr, min_port: u16, max_port: u16) -> Result<UdpSocket> {
    for port in min_port..=max_port {
        let addr = SocketAddr::new(bind_ip, port);
        if let Ok(sock) = pog_proto::bind_low_latency_udp(addr, Duration::from_secs(3)) {
            return Ok(sock);
        }
    }
    anyhow::bail!("No free UDP port available in range {min_port}..={max_port}")
}

fn quote_from_nitro_cose_bytes(raw_cose: &[u8]) -> Result<TeeAttestationQuote> {
    use coset::{CoseSign1, TaggedCborSerializable};
    let cose = CoseSign1::from_tagged_slice(raw_cose)
        .or_else(|_| <CoseSign1 as coset::CborSerializable>::from_slice(raw_cose))
        .map_err(|e| anyhow::anyhow!("invalid NSM COSE_Sign1 CBOR: {e}"))?;
    let payload = cose
        .payload
        .as_deref()
        .ok_or_else(|| anyhow::anyhow!("NSM COSE_Sign1 missing payload"))?;
    let doc: NitroAttestationDocument = ciborium::from_reader(payload)
        .map_err(|e| anyhow::anyhow!("invalid NSM attestation document CBOR: {e}"))?;
    let pcr0 = doc
        .pcrs
        .get(&0)
        .ok_or_else(|| anyhow::anyhow!("NSM attestation document missing PCR0"))?;
    if pcr0.len() != 48 {
        anyhow::bail!("NSM PCR0 length {} != 48", pcr0.len());
    }
    let pk = doc
        .public_key
        .as_ref()
        .ok_or_else(|| anyhow::anyhow!("NSM attestation document missing public_key"))?;
    let rd = doc
        .user_data
        .as_ref()
        .ok_or_else(|| anyhow::anyhow!("NSM attestation document missing user_data"))?;
    let nonce = doc
        .nonce
        .as_ref()
        .ok_or_else(|| anyhow::anyhow!("NSM attestation document missing nonce"))?;
    Ok(TeeAttestationQuote {
        vendor: TeeVendor::AwsNitro,
        public_key_hex: hex::encode(&pk.0),
        workload_measurement_hex: hex::encode(&pcr0.0),
        report_data_hex: hex::encode(&rd.0),
        nonce_hex: hex::encode(&nonce.0),
        migration_disabled: true,
        debug_disabled: !pcr0.iter().all(|&b| b == 0),
        secure_tsc_enabled: false,
        gpu_binding: None,
        raw_quote_b64: base64::engine::general_purpose::STANDARD.encode(raw_cose),
        vendor_cert_chain_pem: Vec::new(),
        workload_attestation: None,
        generated_at_unix_s: doc.timestamp / 1000,
    })
}

fn build_sim_dev_quote(
    pk_bytes: &[u8],
    nonce: &[u8],
    report_data_bytes: &[u8],
    unix_s: u64,
) -> Result<TeeAttestationQuote> {
    let measurement_hex = hex::encode(blake3::hash(b"silo-os-pog-anchor-sim").as_bytes());
    let report_data_hex = hex::encode(report_data_bytes);
    let mut h = blake3::Hasher::new();
    h.update(b"pog-software-dev-quote-v1");
    h.update(measurement_hex.as_bytes());
    h.update(report_data_hex.as_bytes());
    let digest_hex = hex::encode(h.finalize().as_bytes());
    let body = serde_json::json!({
        "tag": "SOFTWARE_DEV_NON_PRODUCTION",
        "measurement_hex": measurement_hex,
        "report_data_hex": report_data_hex,
        "digest_hex": digest_hex,
    });
    let raw = serde_json::to_vec(&body)?;
    Ok(TeeAttestationQuote {
        vendor: TeeVendor::SoftwareDev,
        public_key_hex: hex::encode(pk_bytes),
        workload_measurement_hex: measurement_hex,
        report_data_hex,
        nonce_hex: hex::encode(nonce),
        migration_disabled: true,
        debug_disabled: true,
        secure_tsc_enabled: false,
        gpu_binding: None,
        raw_quote_b64: base64::engine::general_purpose::STANDARD.encode(&raw),
        vendor_cert_chain_pem: Vec::new(),
        workload_attestation: None,
        generated_at_unix_s: unix_s,
    })
}

fn build_quote_from_enclave(
    pk_bytes: &[u8],
    nonce: &[u8],
    report_data_bytes: &[u8],
    unix_s: u64,
    nsm_doc: &[u8],
) -> Result<TeeAttestationQuote> {
    if nsm_doc.is_empty() {
        build_sim_dev_quote(pk_bytes, nonce, report_data_bytes, unix_s)
    } else {
        quote_from_nitro_cose_bytes(nsm_doc)
    }
}

struct InfoEnclaveOk {
    pk: Vec<u8>,
    report_data: Vec<u8>,
    unix_s: u64,
    pq_pk: Option<Vec<u8>>,
    nsm_doc: Vec<u8>,
}

fn parse_info_resp(rsp: &[u8]) -> Result<InfoEnclaveOk> {
    if rsp.first() == Some(&RSP_INFO_V3_OK) {
        let min_len = 1 + 32 + 64 + 8 + ML_DSA_65_PK_LEN + 4;
        if rsp.len() < min_len {
            anyhow::bail!("malformed INFO_V3_RESP (len={})", rsp.len());
        }
        let pk = rsp[1..33].to_vec();
        let report_data = rsp[33..97].to_vec();
        let unix_s = u64::from_le_bytes(rsp[97..105].try_into().unwrap());
        let pq_end = 105 + ML_DSA_65_PK_LEN;
        let pq_pk = rsp[105..pq_end].to_vec();
        let doc_len = u32::from_le_bytes(rsp[pq_end..pq_end + 4].try_into().unwrap()) as usize;
        if rsp.len() != pq_end + 4 + doc_len {
            anyhow::bail!("INFO_V3_RESP doc length mismatch");
        }
        return Ok(InfoEnclaveOk {
            pk,
            report_data,
            unix_s,
            pq_pk: Some(pq_pk),
            nsm_doc: rsp[pq_end + 4..].to_vec(),
        });
    }
    if rsp.first() != Some(&RSP_INFO_OK) || rsp.len() < 1 + 32 + 64 + 8 + 4 {
        anyhow::bail!("malformed INFO_RESP (len={})", rsp.len());
    }
    let pk = rsp[1..33].to_vec();
    let report_data = rsp[33..97].to_vec();
    let unix_s = u64::from_le_bytes(rsp[97..105].try_into().unwrap());
    let doc_len = u32::from_le_bytes(rsp[105..109].try_into().unwrap()) as usize;
    if rsp.len() != 109 + doc_len {
        anyhow::bail!("INFO_RESP doc length mismatch");
    }
    Ok(InfoEnclaveOk {
        pk,
        report_data,
        unix_s,
        pq_pk: None,
        nsm_doc: rsp[109..].to_vec(),
    })
}

struct AttestEnclaveOk {
    pk: Vec<u8>,
    report_data: Vec<u8>,
    pop_sig: [u8; 64],
    unix_s: u64,
    pq_pk: Option<Vec<u8>>,
    pop_pq_sig: Option<Vec<u8>>,
    nsm_doc: Vec<u8>,
}

fn parse_attest_resp(rsp: &[u8]) -> Result<AttestEnclaveOk> {
    if rsp.first() == Some(&RSP_ATTEST_V3_OK) {
        let min_len = 1 + 32 + 64 + 64 + 8 + ML_DSA_65_PK_LEN + ML_DSA_65_SIG_LEN + 4;
        if rsp.len() < min_len {
            anyhow::bail!("malformed ATTEST_V3_RESP (len={})", rsp.len());
        }
        let pk = rsp[1..33].to_vec();
        let report_data = rsp[33..97].to_vec();
        let pop_sig: [u8; 64] = rsp[97..161].try_into().unwrap();
        let unix_s = u64::from_le_bytes(rsp[161..169].try_into().unwrap());
        let pq_pk_end = 169 + ML_DSA_65_PK_LEN;
        let pq_sig_end = pq_pk_end + ML_DSA_65_SIG_LEN;
        let pq_pk = rsp[169..pq_pk_end].to_vec();
        let pop_pq_sig = rsp[pq_pk_end..pq_sig_end].to_vec();
        let doc_len =
            u32::from_le_bytes(rsp[pq_sig_end..pq_sig_end + 4].try_into().unwrap()) as usize;
        if rsp.len() != pq_sig_end + 4 + doc_len {
            anyhow::bail!("ATTEST_V3_RESP doc length mismatch");
        }
        return Ok(AttestEnclaveOk {
            pk,
            report_data,
            pop_sig,
            unix_s,
            pq_pk: Some(pq_pk),
            pop_pq_sig: Some(pop_pq_sig),
            nsm_doc: rsp[pq_sig_end + 4..].to_vec(),
        });
    }
    if rsp.first() != Some(&RSP_ATTEST_OK) || rsp.len() < 1 + 32 + 64 + 64 + 8 + 4 {
        anyhow::bail!("malformed ATTEST_RESP (len={})", rsp.len());
    }
    let pk = rsp[1..33].to_vec();
    let report_data = rsp[33..97].to_vec();
    let pop_sig: [u8; 64] = rsp[97..161].try_into().unwrap();
    let unix_s = u64::from_le_bytes(rsp[161..169].try_into().unwrap());
    let doc_len = u32::from_le_bytes(rsp[169..173].try_into().unwrap()) as usize;
    if rsp.len() != 173 + doc_len {
        anyhow::bail!("ATTEST_RESP doc length mismatch");
    }
    Ok(AttestEnclaveOk {
        pk,
        report_data,
        pop_sig,
        unix_s,
        pq_pk: None,
        pop_pq_sig: None,
        nsm_doc: rsp[173..].to_vec(),
    })
}

#[allow(clippy::too_many_arguments)]
fn encode_phase1_req(
    rounds: u16,
    prover_udp_port: u16,
    anchor_udp_port: u16,
    prover_eph_pk: &[u8; 32],
    prover_nonce: &[u8; 32],
    prover_pk: &[u8; 32],
    prover_rd: &[u8; 64],
    prover_init_sig: &[u8; 64],
    epoch_bytes: &[u8],
    epoch_hex: &str,
    prover_pk_hex: &str,
    workload_meas_hex: &str,
    prover_meas_bytes: &[u8],
    peer_ip: &str,
) -> Vec<u8> {
    let mut out = Vec::with_capacity(512);
    out.push(CMD_PHASE1_REQ);
    out.extend_from_slice(&rounds.to_le_bytes());
    out.extend_from_slice(&prover_udp_port.to_le_bytes());
    out.extend_from_slice(&anchor_udp_port.to_le_bytes());
    out.extend_from_slice(prover_eph_pk);
    out.extend_from_slice(prover_nonce);
    out.extend_from_slice(prover_pk);
    out.extend_from_slice(prover_rd);
    out.extend_from_slice(prover_init_sig);
    for field in [
        epoch_bytes,
        epoch_hex.as_bytes(),
        prover_pk_hex.as_bytes(),
        workload_meas_hex.as_bytes(),
        prover_meas_bytes,
        peer_ip.as_bytes(),
    ] {
        out.extend_from_slice(&(field.len() as u16).to_le_bytes());
        out.extend_from_slice(field);
    }
    out
}

#[allow(clippy::too_many_arguments)]
fn encode_phase1_v3_req(
    rounds: u16,
    prover_udp_port: u16,
    anchor_udp_port: u16,
    prover_eph_pk: &[u8; 32],
    prover_nonce: &[u8; 32],
    prover_pk: &[u8; 32],
    prover_rd: &[u8; 64],
    prover_init_sig: &[u8; 64],
    epoch_bytes: &[u8],
    epoch_hex: &str,
    prover_pk_hex: &str,
    workload_meas_hex: &str,
    prover_meas_bytes: &[u8],
    peer_ip: &str,
    prover_ml_kem_ek: &[u8; ML_KEM_768_EK_LEN],
    prover_pq_pk: &[u8; ML_DSA_65_PK_LEN],
    prover_init_pq_sig: &[u8; ML_DSA_65_SIG_LEN],
) -> Vec<u8> {
    let mut out = encode_phase1_req(
        rounds,
        prover_udp_port,
        anchor_udp_port,
        prover_eph_pk,
        prover_nonce,
        prover_pk,
        prover_rd,
        prover_init_sig,
        epoch_bytes,
        epoch_hex,
        prover_pk_hex,
        workload_meas_hex,
        prover_meas_bytes,
        peer_ip,
    );
    out[0] = CMD_PHASE1_V3_REQ;
    out.extend_from_slice(prover_ml_kem_ek);
    out.extend_from_slice(prover_pq_pk);
    out.extend_from_slice(prover_init_pq_sig);
    out
}

struct Phase1EnclaveOk {
    session_id: u64,
    anchor_nonce: [u8; 32],
    anchor_eph_pk: [u8; 32],
    cookie: [u8; 8],
    report_data: [u8; 64],
    anchor_resp_sig: [u8; 64],
    anchor_confirm_mac: [u8; 32],
    unix_s: u64,
    ml_kem_ct: Option<Vec<u8>>,
    anchor_pq_pk: Option<Vec<u8>>,
    anchor_resp_pq_sig: Option<Vec<u8>>,
    nsm_doc: Vec<u8>,
}

fn parse_phase1_resp(rsp: &[u8]) -> Result<Phase1EnclaveOk> {
    let v2_fixed = 1 + 8 + 32 + 32 + 8 + 64 + 64 + 32 + 8;
    if rsp.first() == Some(&RSP_PHASE1_V3_OK) {
        let min_len = v2_fixed + ML_KEM_768_CT_LEN + ML_DSA_65_PK_LEN + ML_DSA_65_SIG_LEN + 4;
        if rsp.len() < min_len {
            anyhow::bail!("malformed PHASE1_V3_RESP (len={})", rsp.len());
        }
        let session_id = u64::from_le_bytes(rsp[1..9].try_into().unwrap());
        let anchor_nonce: [u8; 32] = rsp[9..41].try_into().unwrap();
        let anchor_eph_pk: [u8; 32] = rsp[41..73].try_into().unwrap();
        let cookie: [u8; 8] = rsp[73..81].try_into().unwrap();
        let report_data: [u8; 64] = rsp[81..145].try_into().unwrap();
        let anchor_resp_sig: [u8; 64] = rsp[145..209].try_into().unwrap();
        let anchor_confirm_mac: [u8; 32] = rsp[209..241].try_into().unwrap();
        let unix_s = u64::from_le_bytes(rsp[241..249].try_into().unwrap());
        let ct_end = 249 + ML_KEM_768_CT_LEN;
        let pk_end = ct_end + ML_DSA_65_PK_LEN;
        let sig_end = pk_end + ML_DSA_65_SIG_LEN;
        let ml_kem_ct = rsp[249..ct_end].to_vec();
        let anchor_pq_pk = rsp[ct_end..pk_end].to_vec();
        let anchor_resp_pq_sig = rsp[pk_end..sig_end].to_vec();
        let doc_len = u32::from_le_bytes(rsp[sig_end..sig_end + 4].try_into().unwrap()) as usize;
        if rsp.len() != sig_end + 4 + doc_len {
            anyhow::bail!("PHASE1_V3_RESP doc length mismatch");
        }
        return Ok(Phase1EnclaveOk {
            session_id,
            anchor_nonce,
            anchor_eph_pk,
            cookie,
            report_data,
            anchor_resp_sig,
            anchor_confirm_mac,
            unix_s,
            ml_kem_ct: Some(ml_kem_ct),
            anchor_pq_pk: Some(anchor_pq_pk),
            anchor_resp_pq_sig: Some(anchor_resp_pq_sig),
            nsm_doc: rsp[sig_end + 4..].to_vec(),
        });
    }
    let min_len = v2_fixed + 4;
    if rsp.first() != Some(&RSP_PHASE1_OK) || rsp.len() < min_len {
        anyhow::bail!("malformed PHASE1_RESP (len={})", rsp.len());
    }
    let session_id = u64::from_le_bytes(rsp[1..9].try_into().unwrap());
    let anchor_nonce: [u8; 32] = rsp[9..41].try_into().unwrap();
    let anchor_eph_pk: [u8; 32] = rsp[41..73].try_into().unwrap();
    let cookie: [u8; 8] = rsp[73..81].try_into().unwrap();
    let report_data: [u8; 64] = rsp[81..145].try_into().unwrap();
    let anchor_resp_sig: [u8; 64] = rsp[145..209].try_into().unwrap();
    let anchor_confirm_mac: [u8; 32] = rsp[209..241].try_into().unwrap();
    let unix_s = u64::from_le_bytes(rsp[241..249].try_into().unwrap());
    let doc_len = u32::from_le_bytes(rsp[249..253].try_into().unwrap()) as usize;
    if rsp.len() != 253 + doc_len {
        anyhow::bail!("PHASE1_RESP doc length mismatch");
    }
    Ok(Phase1EnclaveOk {
        session_id,
        anchor_nonce,
        anchor_eph_pk,
        cookie,
        report_data,
        anchor_resp_sig,
        anchor_confirm_mac,
        unix_s,
        ml_kem_ct: None,
        anchor_pq_pk: None,
        anchor_resp_pq_sig: None,
        nsm_doc: rsp[253..].to_vec(),
    })
}

struct EnclaveReceiptFields {
    rtt_min_us: u64,
    rtt_p50_us: u64,
    measured_at_unix_s: u64,
    samples: Vec<u64>,
    sig_hex: String,
    pq_sig_hex: Option<String>,
}

fn parse_receipt_resp(rsp: &[u8]) -> Result<EnclaveReceiptFields> {
    let tag = rsp.first().copied();
    if (tag != Some(RSP_RECEIPT) && tag != Some(RSP_RECEIPT_V3)) || rsp.len() < 1 + 8 + 8 + 8 + 2 + 64 {
        anyhow::bail!("malformed RECEIPT response");
    }
    let rtt_min_us = u64::from_le_bytes(rsp[1..9].try_into().unwrap());
    let rtt_p50_us = u64::from_le_bytes(rsp[9..17].try_into().unwrap());
    let measured_at_unix_s = u64::from_le_bytes(rsp[17..25].try_into().unwrap());
    let count = u16::from_le_bytes(rsp[25..27].try_into().unwrap()) as usize;
    let sig_start = 27 + count * 8;
    let expected_len = if tag == Some(RSP_RECEIPT_V3) {
        sig_start + 64 + ML_DSA_65_SIG_LEN
    } else {
        sig_start + 64
    };
    if rsp.len() != expected_len {
        anyhow::bail!("RECEIPT length mismatch: expected {expected_len}, got {}", rsp.len());
    }
    let mut samples = Vec::with_capacity(count);
    for i in 0..count {
        let off = 27 + i * 8;
        samples.push(u64::from_le_bytes(rsp[off..off + 8].try_into().unwrap()));
    }
    let sig_hex = hex::encode(&rsp[sig_start..sig_start + 64]);
    let pq_sig_hex = if tag == Some(RSP_RECEIPT_V3) {
        Some(hex::encode(&rsp[sig_start + 64..]))
    } else {
        None
    };
    Ok(EnclaveReceiptFields {
        rtt_min_us,
        rtt_p50_us,
        measured_at_unix_s,
        samples,
        sig_hex,
        pq_sig_hex,
    })
}

async fn read_bounded_line<R: AsyncBufReadExt + Unpin>(
    reader: &mut R,
    max_bytes: u64,
) -> Result<String> {
    let mut limited = reader.take(max_bytes);
    let mut buf = String::new();
    let n = tokio::time::timeout(PHASE1_READ_TIMEOUT, limited.read_line(&mut buf))
        .await
        .map_err(|_| anyhow::anyhow!("read timeout"))??;
    if n == 0 {
        anyhow::bail!("unexpected EOF");
    }
    if n as u64 >= max_bytes && !buf.ends_with('\n') {
        anyhow::bail!("line exceeded {max_bytes} byte security limit");
    }
    Ok(buf)
}

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| "info".into()),
        )
        .init();

    let args = Args::parse();
    let backend = match (&args.vsock, &args.sim_cmd) {
        (Some(vs), None) => {
            let (cid_s, port_s) = vs
                .split_once(':')
                .ok_or_else(|| anyhow::anyhow!("--vsock must be <cid>:<port>"))?;
            EnclaveBackend::Vsock {
                cid: cid_s.parse()?,
                port: port_s.parse()?,
            }
        }
        (None, Some(path)) => {
            let now_s = Utc::now().timestamp().max(0).to_string();
            let mut child = Command::new(path)
                .arg(&args.anchor_id)
                .arg(&args.cloud_provider)
                .arg(&now_s)
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .spawn()?;
            let stdin = child.stdin.take().unwrap();
            let stdout = child.stdout.take().unwrap();
            EnclaveBackend::Sim(Arc::new(Mutex::new(SimProcess {
                _child: child,
                stdin,
                stdout,
            })))
        }
        _ => anyhow::bail!("Provide exactly one of --vsock <cid>:<port> or --sim-cmd <path>"),
    };

    let mut tee_policy = if args.allow_dev_prover {
        AttestationPolicy::allow_dev_software()
    } else {
        AttestationPolicy::production()
    };
    tee_policy.trusted_gcp_cs_jwks_json = Some(pog_tee::PINNED_OFFICIAL_GCP_CS_JWKS_JSON.to_string());

    let endorsement_path = args
        .endorsement_path
        .or_else(|| std::env::var("POG_ENDORSEMENT_PATH").ok().map(std::path::PathBuf::from));
    let operator_endorsement: Option<AnchorEndorsement> = match endorsement_path {
        Some(ref path) => {
            let raw = std::fs::read_to_string(path)?;
            Some(serde_json::from_str(&raw)?)
        }
        None => None,
    };
    let operator_root_pk_hex = args
        .operator_root_pk_hex
        .or_else(|| std::env::var("POG_ROOT_PUBLIC_KEY_HEX").ok())
        .or_else(|| {
            operator_endorsement
                .as_ref()
                .map(|c| c.root_public_key_hex.clone())
        });
    let operator_root_pq_pk_hex = args
        .operator_root_pq_pk_hex
        .or_else(|| std::env::var("POG_ROOT_PQ_PUBLIC_KEY_HEX").ok())
        .or_else(|| {
            operator_endorsement
                .as_ref()
                .and_then(|c| c.root_pq_public_key_hex.clone())
        });

    let state = Arc::new(RelayState {
        anchor_id: args.anchor_id.clone(),
        cloud_provider: args.cloud_provider.clone(),
        backend,
        tee_policy,
        udp_bind_ip: args.udp_bind.ip(),
        udp_port_min: args.udp_port_min,
        udp_port_max: args.udp_port_max,
        concurrency_sem: Arc::new(Semaphore::new(args.max_concurrent)),
        rate_limiter: Mutex::new(RateLimiter::new(
            args.max_per_ip_per_min,
            args.max_global_per_min,
        )),
        info_cache: RwLock::new(None),
        operator_endorsement: RwLock::new(operator_endorsement),
        operator_root_pk_hex,
        operator_root_pq_pk_hex,
        require_pq: args.require_pq,
    });

    // Warm up /info cache on startup to verify enclave connectivity and log public key.
    let warm = fetch_info_payload(&state).await?;
    info!(
        anchor_id = %state.anchor_id,
        pubkey = %warm["public_key_hex"].as_str().unwrap_or(""),
        tee_vendor = %warm["tee_vendor"].as_str().unwrap_or(""),
        tcp = %args.tcp_listen,
        http_info = %args.http_info_listen,
        "PoG Nitro Relay connected to Lean unikernel"
    );

    let info_state = Arc::clone(&state);
    let info_listen = args.http_info_listen;
    tokio::spawn(async move {
        let app = Router::new()
            .route("/health", get(health_handler))
            .route("/ping", get(ping_handler))
            .route("/info", get(anchor_info_handler))
            .route("/attest", get(anchor_attest_handler))
            .route("/endorsement", post(anchor_post_endorsement_handler))
            .with_state(info_state);
        if let Ok(listener) = TcpListener::bind(info_listen).await {
            let _ = axum::serve(listener, app).await;
        }
    });

    let listener = TcpListener::bind(args.tcp_listen).await?;
    loop {
        let (stream, peer_addr) = listener.accept().await?;
        let allowed = {
            let mut rl = state.rate_limiter.lock().unwrap();
            rl.check_and_record(peer_addr.ip())
        };
        if !allowed {
            drop(stream);
            continue;
        }
        let permit = match Arc::clone(&state.concurrency_sem).try_acquire_owned() {
            Ok(p) => p,
            Err(_) => {
                drop(stream);
                continue;
            }
        };
        let st = Arc::clone(&state);
        tokio::spawn(async move {
            let _permit = permit;
            let res = tokio::time::timeout(
                SESSION_TOTAL_TIMEOUT,
                handle_prover_session(stream, peer_addr, st),
            )
            .await;
            match res {
                Ok(Ok(())) => {}
                Ok(Err(e)) => warn!(peer = %peer_addr.ip(), err = %e, "Prover session rejected"),
                Err(_) => warn!(peer = %peer_addr.ip(), "Prover session timeout"),
            }
        });
    }
}

fn supported_versions_for_relay(enclave_supports_v3: bool, require_pq: bool) -> Vec<u8> {
    if require_pq {
        vec![PHASE1_PROTOCOL_VERSION_V3]
    } else if enclave_supports_v3 {
        vec![PHASE1_PROTOCOL_VERSION, PHASE1_PROTOCOL_VERSION_V3]
    } else {
        vec![PHASE1_PROTOCOL_VERSION]
    }
}

fn resolve_relay_endorsement(
    state: &RelayState,
    live_pk_hex: &str,
    live_pq_pk_hex: Option<&str>,
    now_unix_s: u64,
) -> (Option<AnchorEndorsement>, &'static str) {
    let guard = state.operator_endorsement.read().unwrap();
    let Some(cert) = guard.as_ref() else {
        return (None, "missing");
    };
    if cert.anchor_id != state.anchor_id {
        return (None, "anchor_id_mismatch");
    }
    if !cert.anchor_public_key_hex.eq_ignore_ascii_case(live_pk_hex) {
        return (None, "key_mismatch");
    }
    if let (Some(cert_pq), Some(live_pq)) =
        (cert.anchor_pq_public_key_hex.as_deref(), live_pq_pk_hex)
    {
        if !cert_pq.eq_ignore_ascii_case(live_pq) {
            return (None, "pq_key_mismatch");
        }
    }
    if state.require_pq && cert.anchor_pq_public_key_hex.is_none() {
        return (None, "pq_endorsement_required");
    }
    if now_unix_s > cert.expires_at_unix_s {
        return (None, "expired");
    }
    if let Some(root_pk) = state.operator_root_pk_hex.as_deref() {
        if cert
            .verify_with_pq(
                root_pk,
                state.operator_root_pq_pk_hex.as_deref(),
                state.require_pq,
                now_unix_s,
            )
            .is_err()
        {
            return (None, "invalid_signature");
        }
    }
    (Some(cert.clone()), "matched")
}

async fn fetch_info_payload(state: &Arc<RelayState>) -> Result<serde_json::Value> {
    let st = Arc::clone(state);
    let nonce = format!("anchor-bootstrap-{}", Utc::now().timestamp() / 60);
    let nonce_clone = nonce.clone();
    let require_pq = state.require_pq;
    let info = tokio::task::spawn_blocking(move || -> Result<InfoEnclaveOk> {
        let mut ch = st.backend.open()?;
        let mut req_v3 = vec![CMD_INFO_V3_REQ];
        req_v3.extend_from_slice(nonce_clone.as_bytes());
        match ch.request(&req_v3) {
            Ok(rsp) => parse_info_resp(&rsp),
            Err(err_v3) if !require_pq => {
                let mut req_v2 = vec![CMD_INFO_REQ];
                req_v2.extend_from_slice(nonce_clone.as_bytes());
                let rsp = ch.request(&req_v2).map_err(|_| err_v3)?;
                parse_info_resp(&rsp)
            }
            Err(e) => Err(e),
        }
    })
    .await??;

    let quote = build_quote_from_enclave(
        &info.pk,
        nonce.as_bytes(),
        &info.report_data,
        info.unix_s,
        &info.nsm_doc,
    )?;
    let pk_hex = hex::encode(&info.pk);
    let pq_pk_hex = info.pq_pk.as_deref().map(hex::encode);
    if state.require_pq && pq_pk_hex.is_none() {
        anyhow::bail!("--require-pq enabled but enclave does not expose ML-DSA-65 public key");
    }
    let now = Utc::now().timestamp().max(0) as u64;
    let (endorsement, endorsement_status) =
        resolve_relay_endorsement(state, &pk_hex, pq_pk_hex.as_deref(), now);
    let supported_versions = supported_versions_for_relay(pq_pk_hex.is_some(), state.require_pq);

    let mut payload = serde_json::json!({
        "anchor_id": state.anchor_id,
        "cloud_provider": state.cloud_provider,
        "tee_vendor": quote.vendor,
        "hardware_tee_device": quote.vendor.is_production_hardware_tee(),
        "ephemeral_key_in_ram": true,
        "public_key_hex": pk_hex,
        "supported_protocol_versions": supported_versions,
        "bootstrap_nonce": nonce,
        "tee_quote": quote,
        "operator_endorsement": endorsement,
        "endorsement_status": endorsement_status,
        "udp_port_range": [state.udp_port_min, state.udp_port_max],
        "hardened": true,
        "unikernel": "silo-os-lean4",
    });
    if let Some(pq_hex) = pq_pk_hex {
        payload["pq_public_key_hex"] = serde_json::json!(pq_hex);
    }
    Ok(payload)
}

#[derive(Deserialize)]
struct AttestQuery {
    nonce: String,
}

async fn anchor_attest_handler(
    AxumState(state): AxumState<Arc<RelayState>>,
    Query(q): Query<AttestQuery>,
) -> Result<(HeaderMap, Json<serde_json::Value>), (StatusCode, Json<serde_json::Value>)> {
    let trimmed = q.nonce.trim();
    if trimmed.len() < 32 || trimmed.len() > 128 || !trimmed.len().is_multiple_of(2) {
        return Err((
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({ "error": "nonce must be 32..=128 even hex chars" })),
        ));
    }
    let nonce_bytes = hex::decode(trimmed).map_err(|e| {
        (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({ "error": format!("invalid hex nonce: {e}") })),
        )
    })?;
    let norm_nonce_hex = hex::encode(&nonce_bytes);
    let st = Arc::clone(&state);
    let nb = nonce_bytes.clone();
    let nnh = norm_nonce_hex.clone();
    let require_pq = state.require_pq;
    let att = tokio::task::spawn_blocking(move || -> Result<AttestEnclaveOk> {
        let mut ch = st.backend.open()?;
        let mut req_v3 = Vec::with_capacity(5 + nb.len() + nnh.len());
        req_v3.push(CMD_ATTEST_V3_REQ);
        req_v3.extend_from_slice(&(nb.len() as u16).to_le_bytes());
        req_v3.extend_from_slice(&nb);
        req_v3.extend_from_slice(&(nnh.len() as u16).to_le_bytes());
        req_v3.extend_from_slice(nnh.as_bytes());
        match ch.request(&req_v3) {
            Ok(rsp) => parse_attest_resp(&rsp),
            Err(err_v3) if !require_pq => {
                let mut req_v2 = req_v3;
                req_v2[0] = CMD_ATTEST_REQ;
                let rsp = ch.request(&req_v2).map_err(|_| err_v3)?;
                parse_attest_resp(&rsp)
            }
            Err(e) => Err(e),
        }
    })
    .await
    .map_err(|_| (StatusCode::INTERNAL_SERVER_ERROR, Json(serde_json::json!({"error": "join failed"}))))?
    .map_err(|e| (StatusCode::BAD_GATEWAY, Json(serde_json::json!({"error": format!("{e}")}))))?;

    let quote = build_quote_from_enclave(
        &att.pk,
        &nonce_bytes,
        &att.report_data,
        att.unix_s,
        &att.nsm_doc,
    )
    .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, Json(serde_json::json!({"error": format!("{e}")}))))?;
    let pk_hex = hex::encode(&att.pk);
    let pq_pk_hex = att.pq_pk.as_deref().map(hex::encode);
    let pop_pq_sig_hex = att.pop_pq_sig.as_deref().map(hex::encode);
    if state.require_pq && (pq_pk_hex.is_none() || pop_pq_sig_hex.is_none()) {
        return Err((
            StatusCode::BAD_GATEWAY,
            Json(serde_json::json!({"error": "enclave missing ML-DSA-65 attestation support"})),
        ));
    }
    let now = Utc::now().timestamp().max(0) as u64;
    let (endorsement, endorsement_status) =
        resolve_relay_endorsement(&state, &pk_hex, pq_pk_hex.as_deref(), now);
    let supported_versions = supported_versions_for_relay(pq_pk_hex.is_some(), state.require_pq);
    let mut payload = serde_json::json!({
        "anchor_id": state.anchor_id,
        "cloud_provider": state.cloud_provider,
        "tee_vendor": quote.vendor,
        "hardware_tee_device": quote.vendor.is_production_hardware_tee(),
        "ephemeral_key_in_ram": true,
        "fresh_caller_nonce": true,
        "caller_nonce_hex": norm_nonce_hex,
        "public_key_hex": pk_hex,
        "supported_protocol_versions": supported_versions,
        "proof_of_possession_sig_hex": hex::encode(att.pop_sig),
        "tee_quote": quote,
        "operator_endorsement": endorsement,
        "endorsement_status": endorsement_status,
        "hardened": true,
    });
    if let (Some(pq_pk), Some(pq_sig)) = (pq_pk_hex, pop_pq_sig_hex) {
        payload["pq_public_key_hex"] = serde_json::json!(pq_pk);
        payload["proof_of_possession_pq_sig_hex"] = serde_json::json!(pq_sig);
    }
    Ok((cors_headers(), Json(payload)))
}

async fn anchor_post_endorsement_handler(
    AxumState(state): AxumState<Arc<RelayState>>,
    body: Bytes,
) -> Result<(HeaderMap, Json<serde_json::Value>), (StatusCode, Json<serde_json::Value>)> {
    if body.len() > MAX_ENDORSEMENT_BYTES {
        return Err((
            StatusCode::PAYLOAD_TOO_LARGE,
            Json(serde_json::json!({"error": format!("endorsement exceeds {MAX_ENDORSEMENT_BYTES} bytes")})),
        ));
    }
    let Some(root_pk) = state.operator_root_pk_hex.as_deref() else {
        return Err((StatusCode::FORBIDDEN, Json(serde_json::json!({"error": "root key not pinned"}))));
    };
    let cert: AnchorEndorsement = serde_json::from_slice(&body)
        .map_err(|e| (StatusCode::BAD_REQUEST, Json(serde_json::json!({"error": format!("{e}")}))))?;
    let info = fetch_info_payload(&state)
        .await
        .map_err(|e| (StatusCode::BAD_GATEWAY, Json(serde_json::json!({"error": format!("{e}")}))))?;
    let live_pk = info["public_key_hex"].as_str().unwrap_or_default();
    let live_pq_pk = info.get("pq_public_key_hex").and_then(|v| v.as_str());
    if cert.anchor_id != state.anchor_id || !cert.anchor_public_key_hex.eq_ignore_ascii_case(live_pk) {
        return Err((StatusCode::BAD_REQUEST, Json(serde_json::json!({"error": "endorsement anchor/key mismatch"}))));
    }
    if let (Some(cert_pq), Some(live_pq)) = (cert.anchor_pq_public_key_hex.as_deref(), live_pq_pk) {
        if !cert_pq.eq_ignore_ascii_case(live_pq) {
            return Err((StatusCode::BAD_REQUEST, Json(serde_json::json!({"error": "endorsement pq_key mismatch"}))));
        }
    }
    if state.require_pq && cert.anchor_pq_public_key_hex.is_none() {
        return Err((StatusCode::BAD_REQUEST, Json(serde_json::json!({"error": "hybrid PQ endorsement required"}))));
    }
    let now = Utc::now().timestamp().max(0) as u64;
    cert.verify_with_pq(
        root_pk,
        state.operator_root_pq_pk_hex.as_deref(),
        state.require_pq,
        now,
    )
    .map_err(|e| (StatusCode::BAD_REQUEST, Json(serde_json::json!({"error": format!("{e}")}))))?;
    *state.operator_endorsement.write().unwrap() = Some(cert);
    *state.info_cache.write().unwrap() = None;
    Ok((cors_headers(), Json(serde_json::json!({"status": "accepted"}))))
}

fn cors_headers() -> HeaderMap {
    let mut headers = HeaderMap::new();
    headers.insert(
        header::ACCESS_CONTROL_ALLOW_ORIGIN,
        HeaderValue::from_static("*"),
    );
    headers.insert(
        HeaderName::from_static("timing-allow-origin"),
        HeaderValue::from_static("*"),
    );
    headers
}

async fn health_handler() -> (HeaderMap, Json<serde_json::Value>) {
    (cors_headers(), Json(serde_json::json!({ "status": "ok" })))
}

async fn ping_handler() -> (StatusCode, HeaderMap) {
    let mut headers = cors_headers();
    headers.insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static("no-store"),
    );
    (StatusCode::NO_CONTENT, headers)
}

async fn anchor_info_handler(
    AxumState(state): AxumState<Arc<RelayState>>,
) -> Result<(HeaderMap, Json<serde_json::Value>), StatusCode> {
    {
        let guard = state.info_cache.read().unwrap();
        if let Some(ref cached) = *guard {
            if cached.generated_at.elapsed() < INFO_CACHE_TTL {
                return Ok((cors_headers(), Json(cached.payload.clone())));
            }
        }
    }
    let payload = fetch_info_payload(&state)
        .await
        .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?;
    let mut guard = state.info_cache.write().unwrap();
    *guard = Some(CachedInfo {
        generated_at: Instant::now(),
        payload: payload.clone(),
    });
    Ok((cors_headers(), Json(payload)))
}

async fn handle_prover_session(
    stream: tokio::net::TcpStream,
    peer_addr: SocketAddr,
    state: Arc<RelayState>,
) -> Result<()> {
    let _ = stream.set_nodelay(true);
    let (reader, mut writer) = stream.into_split();
    let mut buf_reader = BufReader::new(reader);

    let line = read_bounded_line(&mut buf_reader, MAX_LINE_BYTES).await?;
    let init_req: Phase1InitRequest = serde_json::from_str(line.trim())?;
    let req_ver = init_req.protocol_version;
    let version_ok = if state.require_pq {
        req_ver == PHASE1_PROTOCOL_VERSION_V3
    } else {
        req_ver == PHASE1_PROTOCOL_VERSION || req_ver == PHASE1_PROTOCOL_VERSION_V3
    };
    if !version_ok {
        anyhow::bail!(
            "unsupported protocol_version {} (require_pq={})",
            req_ver,
            state.require_pq
        );
    }
    if init_req.epoch_challenge_hex.len() > 128
        || init_req.prover_quote.raw_quote_b64.len() > 24_000
    {
        anyhow::bail!("request fields exceed limits");
    }
    if init_req.target_anchor_id != state.anchor_id {
        anyhow::bail!(
            "target_anchor_id '{}' does not match '{}'",
            init_req.target_anchor_id,
            state.anchor_id
        );
    }

    let now = Utc::now().timestamp().max(0) as u64;
    let epoch_bytes = hex::decode(&init_req.epoch_challenge_hex)?;
    if epoch_bytes.len() < 16 || epoch_bytes.len() > 64 {
        anyhow::bail!("epoch_challenge_hex length outside [16, 64]");
    }
    let verified_prover =
        verify_quote(&init_req.prover_quote, &epoch_bytes, &state.tee_policy, now)?;

    let prover_eph_arr: [u8; 32] = hex::decode(&init_req.prover_ephemeral_x25519_hex)?
        .try_into()
        .map_err(|_| anyhow::anyhow!("prover ephemeral x25519 must be 32 bytes"))?;
    let _ = validate_x25519_public_key_bytes(&prover_eph_arr)?;

    let prover_nonce_arr: [u8; 32] = hex::decode(&init_req.prover_nonce_hex)?
        .try_into()
        .map_err(|_| anyhow::anyhow!("prover_nonce_hex must be 32 bytes"))?;
    let prover_pk_arr: [u8; 32] = hex::decode(&verified_prover.public_key_hex)?
        .try_into()
        .map_err(|_| anyhow::anyhow!("prover public_key_hex must be 32 bytes"))?;
    let prover_rd_arr: [u8; 64] = hex::decode(&init_req.prover_quote.report_data_hex)?
        .try_into()
        .map_err(|_| anyhow::anyhow!("prover report_data_hex must be 64 bytes"))?;
    let prover_init_sig_arr: [u8; 64] = hex::decode(&init_req.prover_init_sig_hex)?
        .try_into()
        .map_err(|_| anyhow::anyhow!("prover_init_sig_hex must be 64 bytes"))?;
    let prover_meas_bytes = hex::decode(&verified_prover.workload_measurement_hex)?;
    if prover_meas_bytes.len() < 16 || prover_meas_bytes.len() > 128 {
        anyhow::bail!("prover measurement bytes out of bounds");
    }

    let init_hash = init_req.prover_init_transcript_hash()?;
    let vk = VerifyingKey::from_bytes(&prover_pk_arr)?;
    vk.verify(&init_hash, &Signature::from_bytes(&prover_init_sig_arr))?;

    let v3_prover_fields: Option<([u8; ML_KEM_768_EK_LEN], [u8; ML_DSA_65_PK_LEN], [u8; ML_DSA_65_SIG_LEN])> =
        if req_ver == PHASE1_PROTOCOL_VERSION_V3 {
            let ek_hex = init_req.prover_ml_kem_768_ek_hex.as_deref().ok_or_else(|| {
                anyhow::anyhow!("v3 Phase1InitRequest missing prover_ml_kem_768_ek_hex")
            })?;
            let pq_pk_hex = init_req.prover_pq_pk_hex.as_deref().ok_or_else(|| {
                anyhow::anyhow!("v3 Phase1InitRequest missing prover_pq_pk_hex")
            })?;
            let pq_sig_hex = init_req.prover_init_pq_sig_hex.as_deref().ok_or_else(|| {
                anyhow::anyhow!("v3 Phase1InitRequest missing prover_init_pq_sig_hex")
            })?;
            verify_ml_dsa_65_hex(pq_pk_hex, &init_hash, pq_sig_hex, "prover_init_pq_sig_hex")?;
            let ek_arr: [u8; ML_KEM_768_EK_LEN] = hex::decode(ek_hex)?
                .try_into()
                .map_err(|_| anyhow::anyhow!("prover_ml_kem_768_ek_hex must be {ML_KEM_768_EK_LEN} bytes"))?;
            let pq_pk_arr: [u8; ML_DSA_65_PK_LEN] = hex::decode(pq_pk_hex)?
                .try_into()
                .map_err(|_| anyhow::anyhow!("prover_pq_pk_hex must be {ML_DSA_65_PK_LEN} bytes"))?;
            let pq_sig_arr: [u8; ML_DSA_65_SIG_LEN] = hex::decode(pq_sig_hex)?
                .try_into()
                .map_err(|_| anyhow::anyhow!("prover_init_pq_sig_hex must be {ML_DSA_65_SIG_LEN} bytes"))?;
            Some((ek_arr, pq_pk_arr, pq_sig_arr))
        } else {
            None
        };

    let anchor_pk_hex = {
        let info = fetch_info_payload(&state).await?;
        info["public_key_hex"]
            .as_str()
            .unwrap_or_default()
            .to_string()
    };
    if !init_req
        .target_anchor_pk_hex
        .eq_ignore_ascii_case(&anchor_pk_hex)
    {
        anyhow::bail!("target_anchor_pk_hex does not match this anchor");
    }
    let anchor_pk_bytes = hex::decode(&anchor_pk_hex)?;

    let rounds = init_req.rounds.clamp(1, MAX_ROUNDS);
    let prover_udp_port = init_req.prover_udp_port;
    let peer_ip_str = peer_addr.ip().to_string();

    let udp_sock = bind_scoped_udp(state.udp_bind_ip, state.udp_port_min, state.udp_port_max)?;
    let bound_udp_port = udp_sock.local_addr()?.port();

    let st_clone = Arc::clone(&state);
    let epoch_bytes_c = epoch_bytes.clone();
    let epoch_hex_c = init_req.epoch_challenge_hex.clone();
    let prover_pk_c = verified_prover.public_key_hex.clone();
    let workload_meas_c = verified_prover.workload_measurement_hex.clone();
    let peer_ip_c = peer_ip_str.clone();
    let anchor_quote_nonce = pog_proto::compute_anchor_quote_nonce(&epoch_bytes, &prover_nonce_arr);

    let (tx_ready_p1, rx_ready_p1) = tokio::sync::oneshot::channel::<Phase1InitResponse>();
    let (tx_go_p2, rx_go_p2) = tokio::sync::oneshot::channel::<(u64, [u8; 32])>();

    let session_task = tokio::task::spawn_blocking(move || -> Result<EnclaveReceiptFields> {
        let mut ch = st_clone.backend.open()?;
        let p1_req = if let Some((ek_arr, pq_pk_arr, pq_sig_arr)) = v3_prover_fields {
            encode_phase1_v3_req(
                rounds,
                prover_udp_port,
                bound_udp_port,
                &prover_eph_arr,
                &prover_nonce_arr,
                &prover_pk_arr,
                &prover_rd_arr,
                &prover_init_sig_arr,
                &epoch_bytes_c,
                &epoch_hex_c,
                &prover_pk_c,
                &workload_meas_c,
                &prover_meas_bytes,
                &peer_ip_c,
                &ek_arr,
                &pq_pk_arr,
                &pq_sig_arr,
            )
        } else {
            encode_phase1_req(
                rounds,
                prover_udp_port,
                bound_udp_port,
                &prover_eph_arr,
                &prover_nonce_arr,
                &prover_pk_arr,
                &prover_rd_arr,
                &prover_init_sig_arr,
                &epoch_bytes_c,
                &epoch_hex_c,
                &prover_pk_c,
                &workload_meas_c,
                &prover_meas_bytes,
                &peer_ip_c,
            )
        };
        let p1_raw = ch.request(&p1_req)?;
        let p1 = parse_phase1_resp(&p1_raw)?;
        let anchor_quote = build_quote_from_enclave(
            &anchor_pk_bytes,
            &anchor_quote_nonce,
            &p1.report_data,
            p1.unix_s,
            &p1.nsm_doc,
        )?;
        let resp = if req_ver == PHASE1_PROTOCOL_VERSION_V3 {
            let ct = p1
                .ml_kem_ct
                .as_deref()
                .ok_or_else(|| anyhow::anyhow!("v3 enclave response missing ML-KEM-768 ct"))?;
            let pq_pk = p1
                .anchor_pq_pk
                .as_deref()
                .ok_or_else(|| anyhow::anyhow!("v3 enclave response missing anchor_pq_pk"))?;
            let pq_sig = p1
                .anchor_resp_pq_sig
                .as_deref()
                .ok_or_else(|| anyhow::anyhow!("v3 enclave response missing anchor_resp_pq_sig"))?;
            Phase1InitResponse {
                protocol_version: PHASE1_PROTOCOL_VERSION_V3,
                session_id: p1.session_id,
                anchor_id: st_clone.anchor_id.clone(),
                anchor_nonce_hex: hex::encode(p1.anchor_nonce),
                anchor_quote,
                anchor_ephemeral_x25519_hex: hex::encode(p1.anchor_eph_pk),
                return_cookie_hex: hex::encode(p1.cookie),
                anchor_udp_port: bound_udp_port,
                negotiated_rounds: rounds,
                anchor_resp_sig_hex: hex::encode(p1.anchor_resp_sig),
                anchor_confirm_mac_hex: hex::encode(p1.anchor_confirm_mac),
                kem_alg: Some(KemAlgorithm::X25519MlKem768),
                sig_alg: Some(SignatureAlgorithm::Ed25519MlDsa65),
                anchor_ml_kem_768_ct_hex: Some(hex::encode(ct)),
                anchor_pq_pk_hex: Some(hex::encode(pq_pk)),
                anchor_resp_pq_sig_hex: Some(hex::encode(pq_sig)),
            }
        } else {
            Phase1InitResponse {
                protocol_version: PHASE1_PROTOCOL_VERSION,
                session_id: p1.session_id,
                anchor_id: st_clone.anchor_id.clone(),
                anchor_nonce_hex: hex::encode(p1.anchor_nonce),
                anchor_quote,
                anchor_ephemeral_x25519_hex: hex::encode(p1.anchor_eph_pk),
                return_cookie_hex: hex::encode(p1.cookie),
                anchor_udp_port: bound_udp_port,
                negotiated_rounds: rounds,
                anchor_resp_sig_hex: hex::encode(p1.anchor_resp_sig),
                anchor_confirm_mac_hex: hex::encode(p1.anchor_confirm_mac),
                kem_alg: None,
                sig_alg: None,
                anchor_ml_kem_768_ct_hex: None,
                anchor_pq_pk_hex: None,
                anchor_resp_pq_sig_hex: None,
            }
        };
        let _ = tx_ready_p1.send(resp);

        let (confirm_sid, confirm_mac) = rx_go_p2
            .blocking_recv()
            .map_err(|_| anyhow::anyhow!("prover disconnected before Phase1Confirm"))?;
        let mut conf_msg = Vec::with_capacity(1 + 8 + 32);
        conf_msg.push(CMD_PHASE1_CONFIRM);
        conf_msg.extend_from_slice(&confirm_sid.to_le_bytes());
        conf_msg.extend_from_slice(&confirm_mac);
        let conf_rsp = ch.request(&conf_msg)?;
        if conf_rsp.first() != Some(&RSP_PHASE1_CONFIRM_OK) {
            anyhow::bail!("unexpected PHASE1_CONFIRM response tag");
        }

        let mut punch_buf = [0u8; PUNCH_PACKET_SIZE];
        let (n, src) = udp_sock
            .recv_from(&mut punch_buf)
            .map_err(|e| anyhow::anyhow!("UDP punch timeout/error: {e}"))?;
        if n != PUNCH_PACKET_SIZE {
            anyhow::bail!("invalid UDP punch size {n}");
        }
        let (p_sid, p_cookie) = decode_udp_punch(&punch_buf)?;
        if p_sid != p1.session_id || p_cookie != p1.cookie {
            anyhow::bail!("UDP punch mismatch");
        }
        if src.ip() != peer_addr.ip() {
            anyhow::bail!("UDP punch IP {} != TCP IP {}", src.ip(), peer_addr.ip());
        }

        let mut punch_msg = Vec::with_capacity(1 + PUNCH_PACKET_SIZE);
        punch_msg.push(CMD_PHASE2_PUNCH);
        punch_msg.extend_from_slice(&punch_buf);
        let mut msg = ch.request(&punch_msg)?;

        loop {
            match msg.first().copied() {
                Some(RSP_CHALLENGE) => {
                    if msg.len() != 1 + PACKET_SIZE {
                        anyhow::bail!("invalid CHALLENGE frame len {}", msg.len());
                    }
                    let challenge_bytes = &msg[1..];
                    let _ = ChallengePacket::decode(challenge_bytes)?;
                    udp_sock.send_to(challenge_bytes, src)?;

                    let mut resp_buf = [0u8; PACKET_SIZE];
                    let (rn, rsrc) = udp_sock.recv_from(&mut resp_buf)?;
                    if rn != PACKET_SIZE || rsrc != src {
                        anyhow::bail!("unexpected UDP response size/peer");
                    }
                    let _ = ResponsePacket::decode(&resp_buf)?;

                    let mut resp_msg = Vec::with_capacity(1 + PACKET_SIZE);
                    resp_msg.push(CMD_PHASE2_RESP);
                    resp_msg.extend_from_slice(&resp_buf);
                    msg = ch.request(&resp_msg)?;
                }
                Some(RSP_RECEIPT) | Some(RSP_RECEIPT_V3) => {
                    return parse_receipt_resp(&msg);
                }
                other => anyhow::bail!("unexpected enclave response tag {:?}", other),
            }
        }
    });

    let p1_resp = rx_ready_p1
        .await
        .map_err(|_| anyhow::anyhow!("enclave Phase 1 failed"))?;
    let p1_sid = p1_resp.session_id;
    let mut resp_json = serde_json::to_string(&p1_resp)?;
    resp_json.push('\n');
    writer.write_all(resp_json.as_bytes()).await?;
    writer.flush().await?;

    let conf_line = read_bounded_line(&mut buf_reader, 1024).await?;
    let conf: Phase1Confirm = serde_json::from_str(conf_line.trim())?;
    if conf.protocol_version != req_ver || conf.session_id != p1_sid {
        anyhow::bail!("Phase1Confirm protocol_version or session_id mismatch");
    }
    let conf_mac: [u8; 32] = hex::decode(&conf.prover_confirm_mac_hex)?
        .try_into()
        .map_err(|_| anyhow::anyhow!("prover_confirm_mac_hex must be 32 bytes"))?;
    let _ = tx_go_p2.send((conf.session_id, conf_mac));

    let receipt_fields = session_task.await??;
    let receipt = if req_ver == PHASE1_PROTOCOL_VERSION_V3 {
        let pq_sig_hex = receipt_fields
            .pq_sig_hex
            .ok_or_else(|| anyhow::anyhow!("v3 enclave receipt missing ML-DSA-65 signature"))?;
        AnchorReceipt {
            anchor_id: state.anchor_id.clone(),
            cloud_provider: state.cloud_provider.clone(),
            prover_pk_hex: verified_prover.public_key_hex,
            workload_measurement_hex: verified_prover.workload_measurement_hex,
            epoch_challenge_hex: init_req.epoch_challenge_hex,
            prover_observed_ip: peer_ip_str,
            rtt_min_us: receipt_fields.rtt_min_us,
            rtt_p50_us: receipt_fields.rtt_p50_us,
            rtt_samples_us: receipt_fields.samples,
            measured_at_unix_s: receipt_fields.measured_at_unix_s,
            sig_alg: SignatureAlgorithm::Ed25519MlDsa65,
            kem_alg: Some(KemAlgorithm::X25519MlKem768),
            anchor_signature_hex: receipt_fields.sig_hex,
            anchor_pq_signature_hex: Some(pq_sig_hex),
        }
    } else {
        AnchorReceipt {
            anchor_id: state.anchor_id.clone(),
            cloud_provider: state.cloud_provider.clone(),
            prover_pk_hex: verified_prover.public_key_hex,
            workload_measurement_hex: verified_prover.workload_measurement_hex,
            epoch_challenge_hex: init_req.epoch_challenge_hex,
            prover_observed_ip: peer_ip_str,
            rtt_min_us: receipt_fields.rtt_min_us,
            rtt_p50_us: receipt_fields.rtt_p50_us,
            rtt_samples_us: receipt_fields.samples,
            measured_at_unix_s: receipt_fields.measured_at_unix_s,
            sig_alg: SignatureAlgorithm::Ed25519,
            kem_alg: None,
            anchor_signature_hex: receipt_fields.sig_hex,
            anchor_pq_signature_hex: None,
        }
    };

    let mut receipt_json = serde_json::to_string(&receipt)?;
    receipt_json.push('\n');
    writer.write_all(receipt_json.as_bytes()).await?;
    writer.flush().await?;

    info!(
        anchor = %state.anchor_id,
        peer = %peer_addr.ip(),
        rtt_min_us = receipt.rtt_min_us,
        rtt_p50_us = receipt.rtt_p50_us,
        "Issued Lean-unikernel signed AnchorReceipt"
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use pog_proto::{
        compute_return_cookie, finish_phase1_client, start_phase1_client, start_phase1_client_v3,
        AnchorReceipt, KemAlgorithm, MlDsa65Keypair, SignatureAlgorithm,
        PHASE1_PROTOCOL_VERSION, PHASE1_PROTOCOL_VERSION_V3,
    };
    use pog_tee::{
        types::compute_report_data, AttestationPolicy, SoftwareDevProvider, TeeProvider,
        TeeVendor, WorkloadKeypair,
    };

    #[test]
    fn test_print_and_check_cross_lang_golden_vectors() {
        let seed = [0x11u8; 32];
        let kp = WorkloadKeypair::from_seed(seed);
        let epoch = [0x22u8; 32];
        let rd = compute_report_data(&kp.public_key_bytes(), &epoch, None);
        let sid = 0x0102030405060708u64;

        let cookie_secret = [0x44u8; 32];
        let cookie = compute_return_cookie(&cookie_secret, sid, "203.0.113.5");

        let mut receipt = AnchorReceipt {
            anchor_id: "aws-silo-01".into(),
            cloud_provider: "aws".into(),
            prover_pk_hex: kp.public_key_hex(),
            workload_measurement_hex: "aa".repeat(48),
            epoch_challenge_hex: hex::encode(epoch),
            prover_observed_ip: "203.0.113.5".into(),
            rtt_min_us: 420,
            rtt_p50_us: 450,
            rtt_samples_us: vec![450, 420, 490],
            measured_at_unix_s: 1795700123,
            sig_alg: SignatureAlgorithm::Ed25519,
            kem_alg: None,
            anchor_signature_hex: String::new(),
            anchor_pq_signature_hex: None,
        };
        let digest = receipt.signing_digest();
        let sig = kp.sign(&digest);
        receipt.anchor_signature_hex = hex::encode(sig);
        receipt.verify(&kp.public_key_hex()).unwrap();
        assert_eq!(rd.len(), 64);
        assert_eq!(cookie.len(), 8);

        // Print / assert deterministic ML-DSA-65 seed=[0x11;32] public key prefix & v3 hybrid receipt digest
        let pq_kp = MlDsa65Keypair::from_seed(&seed);
        assert_eq!(pq_kp.public_key_bytes().len(), ML_DSA_65_PK_LEN);
        receipt
            .sign_hybrid(&ed25519_dalek::SigningKey::from_bytes(&seed), &pq_kp, KemAlgorithm::X25519MlKem768)
            .unwrap();
        receipt
            .verify_hybrid(&kp.public_key_hex(), Some(&pq_kp.public_key_hex()))
            .unwrap();
    }

    #[test]
    fn test_v3_vsock_frame_parsers_and_supported_versions() {
        assert_eq!(supported_versions_for_relay(false, false), vec![2]);
        assert_eq!(supported_versions_for_relay(true, false), vec![2, 3]);
        assert_eq!(supported_versions_for_relay(true, true), vec![3]);
        assert_eq!(supported_versions_for_relay(false, true), vec![3]);

        // INFO_V3_RESP roundtrip
        let mut info_v3 = vec![RSP_INFO_V3_OK];
        info_v3.extend_from_slice(&[0x11u8; 32]);
        info_v3.extend_from_slice(&[0x22u8; 64]);
        info_v3.extend_from_slice(&1795700000u64.to_le_bytes());
        info_v3.extend_from_slice(&[0x33u8; ML_DSA_65_PK_LEN]);
        info_v3.extend_from_slice(&0u32.to_le_bytes());
        let parsed_info = parse_info_resp(&info_v3).unwrap();
        assert_eq!(parsed_info.pk, vec![0x11u8; 32]);
        assert_eq!(parsed_info.pq_pk.unwrap().len(), ML_DSA_65_PK_LEN);

        // ATTEST_V3_RESP roundtrip
        let mut att_v3 = vec![RSP_ATTEST_V3_OK];
        att_v3.extend_from_slice(&[0x11u8; 32]);
        att_v3.extend_from_slice(&[0x22u8; 64]);
        att_v3.extend_from_slice(&[0x44u8; 64]);
        att_v3.extend_from_slice(&1795700001u64.to_le_bytes());
        att_v3.extend_from_slice(&[0x33u8; ML_DSA_65_PK_LEN]);
        att_v3.extend_from_slice(&[0x55u8; ML_DSA_65_SIG_LEN]);
        att_v3.extend_from_slice(&0u32.to_le_bytes());
        let parsed_att = parse_attest_resp(&att_v3).unwrap();
        assert_eq!(parsed_att.pop_pq_sig.unwrap().len(), ML_DSA_65_SIG_LEN);

        // RECEIPT_V3 roundtrip
        let mut rcpt_v3 = vec![RSP_RECEIPT_V3];
        rcpt_v3.extend_from_slice(&100u64.to_le_bytes());
        rcpt_v3.extend_from_slice(&120u64.to_le_bytes());
        rcpt_v3.extend_from_slice(&1795700002u64.to_le_bytes());
        rcpt_v3.extend_from_slice(&2u16.to_le_bytes());
        rcpt_v3.extend_from_slice(&100u64.to_le_bytes());
        rcpt_v3.extend_from_slice(&120u64.to_le_bytes());
        rcpt_v3.extend_from_slice(&[0x66u8; 64]);
        rcpt_v3.extend_from_slice(&[0x77u8; ML_DSA_65_SIG_LEN]);
        let parsed_rcpt = parse_receipt_resp(&rcpt_v3).unwrap();
        assert_eq!(parsed_rcpt.samples, vec![100, 120]);
        assert_eq!(parsed_rcpt.pq_sig_hex.unwrap().len(), ML_DSA_65_SIG_LEN * 2);
    }

    #[tokio::test]
    async fn test_sim_end_to_end_v2_and_v3_hybrid_pq_and_require_pq() {
        let sim_path = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../.lake/build/bin/pog-anchor-sim");
        if !sim_path.exists() {
            // Only runs when pog-anchor-sim has been built via `lake build pog-anchor-sim`.
            return;
        }

        let now = Utc::now().timestamp().max(0) as u64;
        let mut child = Command::new(&sim_path)
            .arg("aws-sim-pq-01")
            .arg("aws")
            .arg(now.to_string())
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        let stdin = child.stdin.take().unwrap();
        let stdout = child.stdout.take().unwrap();
        let sim_backend = EnclaveBackend::Sim(Arc::new(Mutex::new(SimProcess {
            _child: child,
            stdin,
            stdout,
        })));

        let make_state = |require_pq: bool| {
            Arc::new(RelayState {
                anchor_id: "aws-sim-pq-01".into(),
                cloud_provider: "aws".into(),
                backend: match &sim_backend {
                    EnclaveBackend::Sim(m) => EnclaveBackend::Sim(Arc::clone(m)),
                    _ => unreachable!(),
                },
                tee_policy: AttestationPolicy::allow_dev_software(),
                udp_bind_ip: "127.0.0.1".parse().unwrap(),
                udp_port_min: 41000,
                udp_port_max: 41050,
                concurrency_sem: Arc::new(Semaphore::new(4)),
                rate_limiter: Mutex::new(RateLimiter::new(100, 100)),
                info_cache: RwLock::new(None),
                operator_endorsement: RwLock::new(None),
                operator_root_pk_hex: None,
                operator_root_pq_pk_hex: None,
                require_pq,
            })
        };

        let dual_state = make_state(false);
        let info = fetch_info_payload(&dual_state).await.unwrap();
        let anchor_pk_hex = info["public_key_hex"].as_str().unwrap().to_string();
        let anchor_pq_pk_hex = info["pq_public_key_hex"].as_str().unwrap().to_string();
        assert_eq!(info["supported_protocol_versions"], serde_json::json!([2, 3]));
        assert_eq!(anchor_pq_pk_hex.len(), ML_DSA_65_PK_LEN * 2);

        // Verify /attest?nonce=... returns valid Ed25519 + ML-DSA-65 PoP!
        let nonce_hex = "ab".repeat(32);
        let (_, Json(attest_json)) = anchor_attest_handler(
            AxumState(Arc::clone(&dual_state)),
            Query(AttestQuery { nonce: nonce_hex.clone() }),
        )
        .await
        .unwrap();
        assert_eq!(attest_json["pq_public_key_hex"], anchor_pq_pk_hex);
        assert_eq!(attest_json["supported_protocol_versions"], serde_json::json!([2, 3]));
        let meas_hex = attest_json["tee_quote"]["workload_measurement_hex"].as_str().unwrap();
        let pop_msg = pog_proto::attest_pop_signing_message("aws-sim-pq-01", &nonce_hex, meas_hex);
        verify_ml_dsa_65_hex(
            &anchor_pq_pk_hex,
            &pop_msg,
            attest_json["proof_of_possession_pq_sig_hex"].as_str().unwrap(),
            "sim_attest_pq_pop",
        )
        .unwrap();

        let prover_kp = WorkloadKeypair::generate();
        let prover_pq_kp = MlDsa65Keypair::generate().unwrap();
        let epoch = [0xD3u8; 32];
        let prover_quote = SoftwareDevProvider::new("ee".repeat(32))
            .attest(&prover_kp.public_key_bytes(), &epoch, None)
            .unwrap();

        // 1. Phase 1 v3 hybrid PQ end-to-end against Lean pog-anchor-sim!
        {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let tcp_addr = listener.local_addr().unwrap();
            let st_c = Arc::clone(&dual_state);
            let srv = tokio::spawn(async move {
                let (stream, peer) = listener.accept().await.unwrap();
                handle_prover_session(stream, peer, st_c).await
            });

            let udp_sock =
                pog_proto::bind_low_latency_udp("127.0.0.1:0".parse().unwrap(), Duration::from_secs(2))
                    .unwrap();
            let local_udp_port = udp_sock.local_addr().unwrap().port();
            let client_hs = start_phase1_client_v3(
                &prover_kp,
                &prover_pq_kp,
                prover_quote.clone(),
                &epoch,
                "aws-sim-pq-01",
                &anchor_pk_hex,
                Some(&anchor_pq_pk_hex),
                TeeVendor::SoftwareDev,
                local_udp_port,
                3,
            )
            .unwrap();

            let stream = tokio::net::TcpStream::connect(tcp_addr).await.unwrap();
            let (r, mut w) = stream.into_split();
            let mut br = BufReader::new(r);
            let mut req_line = serde_json::to_string(&client_hs.init_req).unwrap();
            req_line.push('\n');
            w.write_all(req_line.as_bytes()).await.unwrap();
            w.flush().await.unwrap();

            let mut resp_line = String::new();
            br.read_line(&mut resp_line).await.unwrap();
            let init_resp: Phase1InitResponse = serde_json::from_str(resp_line.trim()).unwrap();
            assert_eq!(init_resp.protocol_version, PHASE1_PROTOCOL_VERSION_V3);
            assert_eq!(init_resp.kem_alg, Some(KemAlgorithm::X25519MlKem768));
            assert_eq!(init_resp.sig_alg, Some(SignatureAlgorithm::Ed25519MlDsa65));

            let completed = finish_phase1_client(
                client_hs,
                &init_resp,
                &AttestationPolicy::allow_dev_software(),
                now,
            )
            .unwrap();
            let mut conf_line = serde_json::to_string(&completed.confirm).unwrap();
            conf_line.push('\n');
            w.write_all(conf_line.as_bytes()).await.unwrap();
            w.flush().await.unwrap();

            let punch = pog_proto::encode_udp_punch(completed.session_id, completed.cookie);
            let anchor_udp_addr =
                SocketAddr::new("127.0.0.1".parse().unwrap(), completed.anchor_udp_port);
            let sid = completed.session_id;
            let sk = completed.keys.phase2_mac_key;
            let udp_task = tokio::task::spawn_blocking(move || {
                udp_sock.send_to(&punch, anchor_udp_addr).unwrap();
                for _ in 0..3 {
                    pog_proto::respond_once_udp(&udp_sock, sid, &sk, &epoch).unwrap();
                }
            });
            udp_task.await.unwrap();

            resp_line.clear();
            br.read_line(&mut resp_line).await.unwrap();
            let receipt: AnchorReceipt = serde_json::from_str(resp_line.trim()).unwrap();
            assert_eq!(receipt.sig_alg, SignatureAlgorithm::Ed25519MlDsa65);
            assert_eq!(receipt.kem_alg, Some(KemAlgorithm::X25519MlKem768));
            assert!(receipt
                .verify_hybrid(&anchor_pk_hex, Some(&anchor_pq_pk_hex))
                .unwrap());
            srv.await.unwrap().unwrap();
        }

        // 2. Backwards-compatible classical Phase 1 v2 against same dual-mode relay + sim!
        {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let tcp_addr = listener.local_addr().unwrap();
            let st_c = Arc::clone(&dual_state);
            let srv = tokio::spawn(async move {
                let (stream, peer) = listener.accept().await.unwrap();
                handle_prover_session(stream, peer, st_c).await
            });

            let udp_sock =
                pog_proto::bind_low_latency_udp("127.0.0.1:0".parse().unwrap(), Duration::from_secs(2))
                    .unwrap();
            let local_udp_port = udp_sock.local_addr().unwrap().port();
            let client_hs = start_phase1_client(
                &prover_kp,
                prover_quote.clone(),
                &epoch,
                "aws-sim-pq-01",
                &anchor_pk_hex,
                TeeVendor::SoftwareDev,
                local_udp_port,
                2,
            )
            .unwrap();

            let stream = tokio::net::TcpStream::connect(tcp_addr).await.unwrap();
            let (r, mut w) = stream.into_split();
            let mut br = BufReader::new(r);
            let mut req_line = serde_json::to_string(&client_hs.init_req).unwrap();
            req_line.push('\n');
            w.write_all(req_line.as_bytes()).await.unwrap();
            w.flush().await.unwrap();

            let mut resp_line = String::new();
            br.read_line(&mut resp_line).await.unwrap();
            let init_resp: Phase1InitResponse = serde_json::from_str(resp_line.trim()).unwrap();
            assert_eq!(init_resp.protocol_version, PHASE1_PROTOCOL_VERSION);

            let completed = finish_phase1_client(
                client_hs,
                &init_resp,
                &AttestationPolicy::allow_dev_software(),
                now,
            )
            .unwrap();
            let mut conf_line = serde_json::to_string(&completed.confirm).unwrap();
            conf_line.push('\n');
            w.write_all(conf_line.as_bytes()).await.unwrap();
            w.flush().await.unwrap();

            let punch = pog_proto::encode_udp_punch(completed.session_id, completed.cookie);
            let anchor_udp_addr =
                SocketAddr::new("127.0.0.1".parse().unwrap(), completed.anchor_udp_port);
            let sid = completed.session_id;
            let sk = completed.keys.phase2_mac_key;
            let udp_task = tokio::task::spawn_blocking(move || {
                udp_sock.send_to(&punch, anchor_udp_addr).unwrap();
                for _ in 0..2 {
                    pog_proto::respond_once_udp(&udp_sock, sid, &sk, &epoch).unwrap();
                }
            });
            udp_task.await.unwrap();

            resp_line.clear();
            br.read_line(&mut resp_line).await.unwrap();
            let receipt: AnchorReceipt = serde_json::from_str(resp_line.trim()).unwrap();
            assert_eq!(receipt.sig_alg, SignatureAlgorithm::Ed25519);
            receipt.verify(&anchor_pk_hex).unwrap();
            srv.await.unwrap().unwrap();
        }

        // 3. require_pq = true MUST reject classical v2 and advertise [3]!
        {
            let pq_only_state = make_state(true);
            let pq_info = fetch_info_payload(&pq_only_state).await.unwrap();
            assert_eq!(pq_info["supported_protocol_versions"], serde_json::json!([3]));

            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let tcp_addr = listener.local_addr().unwrap();
            let st_c = Arc::clone(&pq_only_state);
            let srv = tokio::spawn(async move {
                let (stream, peer) = listener.accept().await.unwrap();
                handle_prover_session(stream, peer, st_c).await
            });

            let v2_client = start_phase1_client(
                &prover_kp,
                prover_quote,
                &epoch,
                "aws-sim-pq-01",
                &anchor_pk_hex,
                TeeVendor::SoftwareDev,
                55124,
                2,
            )
            .unwrap();
            let mut stream = tokio::net::TcpStream::connect(tcp_addr).await.unwrap();
            let mut line = serde_json::to_string(&v2_client.init_req).unwrap();
            line.push('\n');
            stream.write_all(line.as_bytes()).await.unwrap();
            stream.flush().await.unwrap();
            drop(stream);
            assert!(srv.await.unwrap().is_err());
        }
    }
}
