//! Out-of-band Proof of Geography prover running inside the SAME measured workload using the
//! EXACT SAME enclave-held nonexportable Ed25519 key (`prover_kp`).
//!
//! Strictly separates:
//! 1. Production hardware TEE anchor probing (`GeoProofBundle`, excluding `SoftwareDev` AND
//!    excluding any anchor sharing `prover_pk_hex` so the prover NEVER counts as its own anchor).
//! 2. Transparent diagnostic-only RTT observations against the live non-production fleet
//!    (`diagnostic_only: true`, NEVER counted toward `geographic_proof_verified`).

use anyhow::Result;
use chrono::Utc;
use pog_geo::LatLon;
use pog_proto::{
    anchor_handshake_attestation_policy, bind_low_latency_udp, encode_udp_punch,
    finish_phase1_client, respond_once_udp, select_committee, start_phase1_client,
    start_phase1_client_v3, AnchorDescriptor, AnchorGrid, AnchorReceipt, CommitteeConfig,
    DiagnosticAnchorObservation, GeoProofBundle, MlDsa65Keypair, NetworkProofSubmission,
    Phase1ClientState, Phase1InitResponse,
};
use pog_tee::{TeeAttestationQuote, TeeProvider, TeeVendor, WorkloadKeypair};
use std::net::{SocketAddr, UdpSocket};
use std::time::{Duration, Instant};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpStream;

const MAX_CLIENT_LINE_BYTES: u64 = 64 * 1024;
const CLIENT_IO_TIMEOUT: Duration = Duration::from_secs(5);

async fn read_bounded_line_timeout<R: tokio::io::AsyncBufRead + Unpin>(
    reader: &mut R,
    max_bytes: u64,
    timeout: Duration,
    label: &str,
) -> Result<String> {
    let mut line = String::new();
    let n = tokio::time::timeout(timeout, reader.take(max_bytes + 1).read_line(&mut line))
        .await
        .map_err(|_| anyhow::anyhow!("{label} read timeout"))??;
    if n == 0 {
        anyhow::bail!("{label}: peer closed connection cleanly");
    }
    if n as u64 > max_bytes {
        anyhow::bail!("{label}: line exceeded {max_bytes} byte cap");
    }
    Ok(line)
}

pub struct OutOfBandPogResult {
    /// Present ONLY when >= 1 real non-SoftwareDev hardware TEE anchor completed Phase 2 UDP!
    pub production_bundle: Option<GeoProofBundle>,
    /// Multi-operator federated proof submissions (primary + independent partner constellations,
    /// e.g. `proofofgeography.com` + `pog.easyenclave.com`) bound to the SAME enclave key & epoch!
    pub federated_submissions: Vec<NetworkProofSubmission>,
    /// Transparent diagnostic observations (NEVER used as geographic proof).
    pub diagnostic_observations: Vec<DiagnosticAnchorObservation>,
}

/// Run one out-of-band PoG refresh round from inside the enclave across the primary constellation
/// AND any configured independent federated constellations using the SAME enclave key & epoch.
#[allow(clippy::too_many_arguments)]
pub async fn run_out_of_band_pog_refresh(
    primary_network_id: &str,
    grid: &AnchorGrid,
    partner_grids: &[(String, AnchorGrid)],
    keypair: &WorkloadKeypair,
    pq_keypair: &MlDsa65Keypair,
    tee_provider: &dyn TeeProvider,
    claimed_target: LatLon,
) -> OutOfBandPogResult {
    let now = Utc::now().timestamp().max(0) as u64;
    let pk_hex = keypair.public_key_hex();
    let pk_bytes = keypair.public_key_bytes();

    // Shared epoch + hardware TEE quote so primary and all federated partner submissions bind
    // cryptographically to the exact same enclave identity & signed `pog_epoch_challenge_hex`!
    let hour_bucket = now / 3600;
    let mut h = blake3::Hasher::new();
    h.update(b"pog-llm-demo-epoch-v1");
    h.update(&hour_bucket.to_le_bytes());
    let epoch = *h.finalize().as_bytes();
    let shared_quote = tee_provider.attest(&pk_bytes, &epoch, None).ok();

    let mut federated_submissions = Vec::new();

    // 1. Attempt production hardware-only PoG UDP distance-bounding against primary constellation
    //    (auto-upgrading to Phase 1 v3 hybrid PQ when an anchor publishes `pq_public_key_hex`!).
    let hw_anchors: Vec<AnchorDescriptor> = grid
        .anchors
        .iter()
        .filter(|a| {
            a.tee_vendor != TeeVendor::SoftwareDev
                && !a.diagnostic_only
                && !a.public_key_hex.eq_ignore_ascii_case(&pk_hex)
        })
        .cloned()
        .collect();

    let production_bundle = if !hw_anchors.is_empty() {
        if let Some(ref prover_quote) = shared_quote {
            let hw_grid = AnchorGrid {
                version: grid.version.clone(),
                grid_name: grid.grid_name.clone(),
                description: grid.description.clone(),
                anchors: hw_anchors,
            };
            try_probe_hardware_committee(
                &hw_grid,
                keypair,
                pq_keypair,
                prover_quote,
                &epoch,
                claimed_target,
                2_500.0,
                7_500.0,
                now,
            )
            .await
            .ok()
        } else {
            None
        }
    } else {
        None
    };

    if let Some(ref primary_bundle) = production_bundle {
        federated_submissions.push(NetworkProofSubmission {
            network_id: primary_network_id.to_string(),
            bundle: primary_bundle.clone(),
        });
    }

    // 1B. Independently probe every verified federated partner constellation (e.g. pog.easyenclave.com)
    //     using the SAME enclave keypair, epoch challenge, and hardware TEE quote!
    if let Some(ref prover_quote) = shared_quote {
        for (partner_id, pgrid) in partner_grids {
            let partner_hw: Vec<AnchorDescriptor> = pgrid
                .anchors
                .iter()
                .filter(|a| {
                    a.tee_vendor != TeeVendor::SoftwareDev
                        && !a.diagnostic_only
                        && !a.public_key_hex.eq_ignore_ascii_case(&pk_hex)
                })
                .cloned()
                .collect();
            if partner_hw.is_empty() {
                continue;
            }
            let hw_grid = AnchorGrid {
                version: pgrid.version.clone(),
                grid_name: pgrid.grid_name.clone(),
                description: pgrid.description.clone(),
                anchors: partner_hw,
            };
            match try_probe_hardware_committee(
                &hw_grid,
                keypair,
                pq_keypair,
                prover_quote,
                &epoch,
                claimed_target,
                3_500.0,
                12_000.0,
                now,
            )
            .await
            {
                Ok(p_bundle) => {
                    tracing::info!(
                        network_id = %partner_id,
                        receipts = p_bundle.receipts.len(),
                        "Independent federated constellation issued signed PoG receipts"
                    );
                    federated_submissions.push(NetworkProofSubmission {
                        network_id: partner_id.clone(),
                        bundle: p_bundle,
                    });
                }
                Err(e) => {
                    tracing::warn!(
                        network_id = %partner_id,
                        error = %e,
                        "Federated partner constellation probe did not complete"
                    );
                }
            }
        }
    }

    // 2. Separately measure diagnostic-only TCP/RTT observations ONLY against explicitly
    //    non-production / `SoftwareDev` / `diagnostic_only` anchors (NEVER wasting extra raw
    //    TCP hits against production hardware TEEs or mislabeling them as SoftwareDev!).
    let mut candidates: Vec<&AnchorDescriptor> = grid
        .anchors
        .iter()
        .filter(|a| {
            (a.tee_vendor == TeeVendor::SoftwareDev || a.diagnostic_only)
                && !a.public_key_hex.eq_ignore_ascii_case(&pk_hex)
        })
        .collect();
    candidates.sort_by(|a, b| {
        a.location
            .distance_km(claimed_target)
            .partial_cmp(&b.location.distance_km(claimed_target))
            .unwrap_or(std::cmp::Ordering::Equal)
    });
    candidates.truncate(10);

    let mut tasks = Vec::new();
    for a in candidates {
        let a_clone = a.clone();
        tasks.push(tokio::spawn(async move {
            measure_diagnostic_tcp_rtt(&a_clone, now).await
        }));
    }
    let mut diagnostic_observations = Vec::new();
    for t in tasks {
        if let Ok(Some(obs)) = t.await {
            diagnostic_observations.push(obs);
        }
    }
    diagnostic_observations.sort_by(|a, b| {
        a.rtt_min_ms
            .partial_cmp(&b.rtt_min_ms)
            .unwrap_or(std::cmp::Ordering::Equal)
    });

    OutOfBandPogResult {
        production_bundle,
        federated_submissions,
        diagnostic_observations,
    }
}

async fn measure_diagnostic_tcp_rtt(
    anchor: &AnchorDescriptor,
    now: u64,
) -> Option<DiagnosticAnchorObservation> {
    let mut best_ms = f64::INFINITY;
    for _ in 0..3 {
        let t0 = Instant::now();
        if let Ok(Ok(stream)) =
            tokio::time::timeout(Duration::from_millis(1200), TcpStream::connect(&anchor.endpoint_tcp))
                .await
        {
            let ms = t0.elapsed().as_secs_f64() * 1000.0;
            drop(stream);
            if ms < best_ms {
                best_ms = ms;
            }
        }
    }
    if best_ms.is_finite() {
        Some(DiagnosticAnchorObservation {
            anchor_id: anchor.anchor_id.clone(),
            cloud_provider: anchor.cloud_provider.clone(),
            region: anchor.region.clone(),
            city: anchor.city.clone(),
            rtt_min_ms: (best_ms * 100.0).round() / 100.0,
            diagnostic_only: true,
            measured_at_unix_s: now,
        })
    } else {
        None
    }
}

#[allow(clippy::too_many_arguments)]
async fn try_probe_hardware_committee(
    hw_grid: &AnchorGrid,
    keypair: &WorkloadKeypair,
    pq_keypair: &MlDsa65Keypair,
    prover_quote: &TeeAttestationQuote,
    epoch: &[u8; 32],
    target: LatLon,
    required_radius_km: f64,
    max_regional_km: f64,
    now: u64,
) -> Result<GeoProofBundle> {
    let epoch_hex = hex::encode(epoch);
    let pk_hex = keypair.public_key_hex();

    let sel = select_committee(
        hw_grid,
        &pk_hex,
        epoch,
        target,
        &CommitteeConfig {
            committee_size: 16,
            max_regional_km,
            ..CommitteeConfig::default()
        },
    );
    let mut tasks = Vec::new();
    for anchor in sel.selected {
        let Ok(udp_sock) = bind_low_latency_udp("0.0.0.0:0".parse()?, Duration::from_secs(2)) else {
            continue;
        };
        let Ok(local_udp_port) = udp_sock.local_addr().map(|a| a.port()) else {
            continue;
        };
        let client_state_res = if let Some(ref anchor_pq_pk) = anchor.pq_public_key_hex {
            start_phase1_client_v3(
                keypair,
                pq_keypair,
                prover_quote.clone(),
                epoch,
                &anchor.anchor_id,
                &anchor.public_key_hex,
                Some(anchor_pq_pk.as_str()),
                anchor.tee_vendor,
                local_udp_port,
                6,
            )
        } else {
            start_phase1_client(
                keypair,
                prover_quote.clone(),
                epoch,
                &anchor.anchor_id,
                &anchor.public_key_hex,
                anchor.tee_vendor,
                local_udp_port,
                6,
            )
        };
        let Ok(client_state) = client_state_res else {
            continue;
        };
        let aid = anchor.anchor_id.clone();
        tasks.push(tokio::spawn(async move {
            (aid, probe_single_anchor(&anchor, udp_sock, client_state).await)
        }));
    }
    let mut receipts = Vec::new();
    for t in tasks {
        if let Ok((aid, res)) = t.await {
            match res {
                Ok(r) => {
                    tracing::info!(
                        anchor_id = %aid,
                        sig_alg = r.sig_alg.as_str(),
                        rtt_min_us = r.rtt_min_us,
                        "Hardware TEE anchor issued signed PoG UDP receipt"
                    );
                    receipts.push(r);
                }
                Err(e) => {
                    tracing::warn!(anchor_id = %aid, error = %e, "Hardware TEE anchor probe did not complete");
                }
            }
        }
    }
    if receipts.is_empty() {
        anyhow::bail!("no hardware TEE anchors completed Phase 2 UDP burst");
    }

    Ok(GeoProofBundle {
        version: 1,
        epoch_challenge_hex: epoch_hex,
        client_nonce_hex: None,
        target_location: target,
        required_radius_km,
        prover_quote: prover_quote.clone(),
        receipts,
        calibrated_velocity_km_per_s: Some(145_000.0),
        prev_chain_hash_hex: None,
        chain_seq: 1,
        created_at_unix_s: now,
    })
}

async fn probe_single_anchor(
    anchor: &AnchorDescriptor,
    udp_sock: UdpSocket,
    client_state: Phase1ClientState,
) -> Result<AnchorReceipt> {
    let stream = tokio::time::timeout(Duration::from_secs(4), TcpStream::connect(&anchor.endpoint_tcp))
        .await??;
    let peer_ip = stream.peer_addr()?.ip();
    let (reader, mut writer) = stream.into_split();
    let mut buf_reader = BufReader::new(reader);

    let mut req_line = serde_json::to_string(&client_state.init_req)?;
    req_line.push('\n');
    writer.write_all(req_line.as_bytes()).await?;
    writer.flush().await?;

    let resp_line = read_bounded_line_timeout(
        &mut buf_reader,
        MAX_CLIENT_LINE_BYTES,
        CLIENT_IO_TIMEOUT,
        "Phase1InitResponse",
    )
    .await?;
    let init_resp: Phase1InitResponse = serde_json::from_str(resp_line.trim())?;

    // Production hardware TEE Anchors strictly enforce AttestationPolicy::production()!
    let anchor_tee_policy = anchor_handshake_attestation_policy(anchor.tee_vendor, false);
    let now = Utc::now().timestamp().max(0) as u64;
    let epoch_copy = client_state.epoch_bytes.clone();
    let completed = finish_phase1_client(client_state, &init_resp, &anchor_tee_policy, now)?;

    let session_id = completed.session_id;
    let rounds = completed.negotiated_rounds;
    let session_key = completed.keys.phase2_mac_key;
    let anchor_udp_addr = SocketAddr::new(peer_ip, completed.anchor_udp_port);
    let punch = encode_udp_punch(session_id, completed.cookie);

    let mut confirm_line = serde_json::to_string(&completed.confirm)?;
    confirm_line.push('\n');
    writer.write_all(confirm_line.as_bytes()).await?;
    writer.flush().await?;

    let udp_handle = tokio::task::spawn_blocking(move || -> Result<()> {
        udp_sock.send_to(&punch, anchor_udp_addr)?;
        for _ in 0..rounds {
            respond_once_udp(&udp_sock, session_id, &session_key, &epoch_copy)?;
        }
        Ok(())
    });
    udp_handle.await??;

    let receipt_line = read_bounded_line_timeout(
        &mut buf_reader,
        MAX_CLIENT_LINE_BYTES,
        CLIENT_IO_TIMEOUT,
        "AnchorReceipt",
    )
    .await?;
    let receipt: AnchorReceipt = serde_json::from_str(receipt_line.trim())?;
    receipt.verify_hybrid(&anchor.public_key_hex, anchor.pq_public_key_hex.as_deref())?;
    Ok(receipt)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn test_read_bounded_line_timeout_rejects_oversized_and_accepts_valid() {
        let mut ok_reader = BufReader::new(&b"{\"ok\":true}\n"[..]);
        let got = read_bounded_line_timeout(&mut ok_reader, 64, Duration::from_secs(1), "test")
            .await
            .unwrap();
        assert_eq!(got.trim(), "{\"ok\":true}");

        let oversized = [b'A'; 128];
        let mut big_reader = BufReader::new(&oversized[..]);
        let err = read_bounded_line_timeout(&mut big_reader, 64, Duration::from_secs(1), "test")
            .await
            .unwrap_err();
        assert!(err.to_string().contains("exceeded 64 byte cap"));
    }
}
