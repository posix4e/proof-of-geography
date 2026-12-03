# Post-Quantum Cryptography & Crypto-Agility in Proof of Geography

Proof of Geography (`proof-of-geography`) is engineered for **hybrid post-quantum readiness** across transport, key exchange, protocol signatures, and offline verifier SDKs — using **100% pure-Rust NIST FIPS 203 (`ML-KEM-768`) and FIPS 204 (`ML-DSA-65`)** implementations (`fips203` + `fips204`, zero C/CMake, zero `unsafe`) so deterministic static `x86_64-unknown-linux-musl` (`FROM scratch`) and `aarch64-unknown-linux-musl` (AWS Nitro `.eif`) enclave builds remain bit-for-bit reproducible.

---

## 1. Layer-by-Layer Post-Quantum Readiness Matrix

| Layer | Classical Algorithm | Post-Quantum / Hybrid Algorithm | Quantum Threat Mitigated | Status in Codebase |
| :--- | :--- | :--- | :--- | :--- |
| **1. Phase 2 Timed UDP Distance-Bounding** | `BLAKE3-256` keyed MAC (64-byte packets) | **Already PQ-safe** (128-bit post-quantum collision/preimage security under Grover's algorithm) | Symmetric forging / precomputation | **Live everywhere** — zero latency or packet-size overhead (`72.7 ns/op`) |
| **2. Verified LLM TLS 1.3 Transport (`pog-llm-demo`, `pog-cli demo-client` & `pog_openai_verifier.py`)** | `X25519` ECDHE | **`X25519MLKEM768`** (IETF `draft-ietf-tls-ecdhe-mlkem`, TLS NamedGroup `0x11ec`, `post_quantum_first = true`) | **Harvest-Now, Decrypt-Later (HNDL)** against confidential LLM prompts/outputs & EKM channel binding | **Live & enabled by default** (`pog_proto::install_pq_tls_provider()`); enforced via `--require-pq-tls` (Rust CLI) and `require_pq_tls=True` (Python OpenAI verifying transport) |
| **3. Phase 1 Enclave Handshake (`POG-PHASE1-V3`)** | `X25519` + `Ed25519` (`protocol_version = 2`) | **Hybrid `X25519+ML-KEM-768` (FIPS 203)** + **Hybrid `Ed25519+ML-DSA-65` (FIPS 204)** (`protocol_version = 3`) | HNDL against Phase 2 MAC session keys + quantum MITM / key substitution on Anchor↔Prover handshakes | **Live across all 52/52 Hardware TEE Anchors (`v0.3.0`) & `llm.proofofgeography.com` (`16/16` live Phase 1 v3 ML-DSA-65 receipts)**; dual-stack `[2, 3]` by default for rolling compatibility, strict mode via `--require-pq` |
| **4. Registries, Endorsements, Receipts, Leases & SDKs** | `Ed25519` (`sig_alg = "ed25519"`) | **Crypto-agile `sig_alg` & `kem_alg`** (`"ed25519"` or `"ed25519+ml-dsa-65"`, `"x25519"` or `"x25519+ml-kem-768"`) + **built-in NIST FIPS 204 ML-DSA-65 verification** | Long-lived operator root key forgery, offline receipt/lease forgery, silent algorithm downgrade | **Live in production (`/.well-known/pog-network.json` signed `ed25519+ml-dsa-65`, 52/52 hybrid endorsements, Rust + zero-dep TypeScript, Python & Go SDKs)** — pinned ML-DSA-65 root key SHA-256 `1db6582bd599375d2e15eccdf81e4b654960aaf826b47e023aaf5f9ef0e100b0`; fails closed on unknown algorithms or classical-only artifacts under `require_post_quantum` |
| **5. Hardware TEE Silicon Attestation Roots** | AMD SEV-SNP (`P-384`), Intel TDX (`P-256`), AWS Nitro (`P-384`), GCP CS OIDC (`RSA-2048`/`P-256`) | **Vendor-controlled (classical today)** | Quantum forgery of silicon hardware quotes | **External silicon vendor dependency** — cannot be upgraded by PoG alone until AMD, Intel, AWS, and Google ship PQ hardware attestation roots (see §5) |

---

## 2. Hybrid Post-Quantum TLS 1.3 (`X25519MLKEM768`, NamedGroup `0x11ec`)

Both the Paris Verified Confidential Space LLM (`crates/pog-llm-demo`) and the independent verifier client (`pog-cli demo-client`) install `pog_proto::pq_tls::pq_ring_crypto_provider()` as the process-wide `rustls` crypto provider.

* **Wire specification (`draft-ietf-tls-ecdhe-mlkem`):**
  * **NamedGroup:** `0x11ec` (`NamedGroup::X25519MLKEM768`), ordered **first** in `kx_groups` (followed by classical `X25519`, `SECP256R1`, `SECP384R1` for seamless backwards compatibility with legacy browsers/clients).
  * **Client `KeyShareEntry` (1,216 bytes):** `ML-KEM-768 encapsulation_key (1,184 B) || X25519 public_key (32 B)` (`post_quantum_first = true`).
  * **Server `KeyShareEntry` (1,120 bytes):** `ML-KEM-768 ciphertext (1,088 B) || X25519 public_key (32 B)`.
  * **Combined TLS 1.3 Shared Secret (64 bytes):** `ML-KEM-768 shared_secret (32 B) || X25519 shared_secret (32 B)`, fed directly into the RFC 8446 HKDF key schedule — which also protects the per-session RFC 8446 §7.5 Exported Keying Material (`EXPORTER-pog-inference-v1`).
  * **Fallback component:** Implements `SupportedKxGroup::hybrid_component() -> Some((NamedGroup::X25519, ...))` so clients advertising only `X25519` still negotiate cleanly without extra round-trips.
* **Client enforcement & reporting:**
  ```bash
  cargo run --release --bin pog-cli -- demo-client https://llm.proofofgeography.com \
    --prompt "Where are you physically located?" \
    --grid config/public_anchors.json \
    --require-geo-quorum \
    --require-pq-tls
  ```
  `demo-client` reports `client_tls_key_exchange_group: "X25519MLKEM768"` and `client_tls_post_quantum_hybrid: true` directly from its own local `rustls::ClientConnection::negotiated_key_exchange_group()`, and exits non-zero under `--require-pq-tls` if a proxy or server attempts a downgrade to classical `X25519`.

---

## 3. Hybrid Post-Quantum Phase 1 v3 (`POG-PHASE1-V3`)

Classical Phase 1 v2 (`protocol_version = 2`) remains fully supported for rolling upgrades across the live 52-node Constellation. Phase 1 v3 (`protocol_version = 3`) upgrades the untimed TCP / Nitro `AF_VSOCK` handshake to full hybrid PQ key exchange + mutual authentication **without changing the 64-byte timed Phase 2 UDP datagrams**:

1. **Prover → Anchor (`Phase1InitRequest`, `protocol_version = 3`):**
   * Adds `kem_alg: "x25519+ml-kem-768"`, `sig_alg: "ed25519+ml-dsa-65"`, `prover_ml_kem_768_ek_hex` (1,184 B), `prover_pq_pk_hex` (1,952 B), and `prover_init_pq_sig_hex` (3,309 B).
   * Both `prover_init_sig_hex` (Ed25519) and `prover_init_pq_sig_hex` (ML-DSA-65) sign `prover_init_transcript_hash()`, computed under domain separator `POG-PHASE1-PROVER-INIT-V3`, binding `protocol_version = 3`, `kem_alg`, `sig_alg`, `prover_ml_kem_768_ek`, and `prover_pq_pk` alongside the classical v2 fields.
2. **Anchor → Prover (`Phase1InitResponse`, `protocol_version = 3`):**
   * Anchor validates the Prover TEE quote, checks **both** Ed25519 and ML-DSA-65 signatures, rejects low-order/all-zero X25519 keys (RFC 7748 §6.1), performs X25519 ECDH **and** FIPS 203 `ML-KEM-768.Encaps(ek)`, and returns `anchor_ml_kem_768_ct_hex` (1,088 B), `anchor_pq_pk_hex` (1,952 B), and `anchor_resp_pq_sig_hex` (3,309 B) over domain `POG-PHASE1-ANCHOR-RESP-V3`.
   * Both sides derive Phase 2 MAC and confirmation keys via `derive_handshake_keys_v3_hybrid()`:
     * Rejects all-zero X25519 or all-zero ML-KEM-768 shared secrets.
     * `IKM = x25519_shared_secret (32 B) || ml_kem_768_shared_secret (32 B)` (64 bytes).
     * `PRK = BLAKE3::derive_key("POG-PHASE1-SESSION-KEYS-V3-HYBRID", IKM || transcript_hash || anchor_id || prover_pk || anchor_pk || epoch)`.
     * Subkeys derived with domain-separated `BLAKE3::keyed_hash(PRK, ...)`: `phase2_mac_key`, `anchor_confirm_mac`, `prover_confirm_mac`.
3. **Anti-Downgrade & Strict Mode:**
   * Clients initiating v3 **reject** any v2 response or v2 `Phase1Confirm` (`UnsupportedProtocolVersion`).
   * Anchors started with `--require-pq` advertise `supported_protocol_versions: [3]` on `/info` & `/attest` and reject classical `protocol_version = 2` handshakes before binding a UDP socket.
   * Both direct TCP/UDP Anchors and AWS Nitro Enclaves (`AF_VSOCK`) generate their ephemeral `MlDsa65Keypair` strictly inside enclave RAM (`MAX_LINE_BYTES = 64 KiB`, `MAX_VSOCK_FRAME_BYTES = 64 KiB`, `MAX_ENDORSEMENT_BYTES = 24 KiB`).
4. **Phase 2 Timed UDP Distance-Bounding (Unchanged, Zero Latency Overhead):**
   * Once Phase 1 v3 completes, Phase 2 runs the exact same 64-byte UDP `BLAKE3-256` challenge-response burst — **0 extra microseconds** on measured speed-of-light RTTs.

---

## 4. Crypto-Agility, Canonical PQ Digests & Zero-Dependency SDKs

All signed PoG artifacts carry backwards-compatible crypto-agility fields (`#[serde(default)]` in Rust; optional fields defaulting to `"ed25519"` in TS/Python/Go):

| Artifact | New Optional Fields | Hybrid PQ Signing Digest Domain |
| :--- | :--- | :--- |
| `AnchorDescriptor` | `pq_public_key_hex` | Committed inside `SignedNetworkRegistry::hybrid_pq_signing_digest()` |
| `SignedNetworkRegistry` | `sig_alg`, `root_pq_public_key_hex`, `operator_pq_signature_hex` | `POG-NETWORK-REGISTRY-PQ-V1\n` + `signing_digest()` + `sig_alg` + `root_pq_pk` + sorted `anchor_id\|pq_pk` |
| `AnchorEndorsement` | `sig_alg`, `anchor_pq_public_key_hex`, `root_pq_public_key_hex`, `root_pq_signature_hex` | `POG-ANCHOR-ENDORSEMENT-PQ-V1\n` + `signing_digest()` + `sig_alg` + `anchor_pq_pk` + `root_pq_pk` |
| `AnchorReceipt` | `sig_alg`, `kem_alg`, `anchor_pq_signature_hex` | `pog-anchor-receipt-pq-v1\n` + `signing_digest()` + `sig_alg` + `kem_alg` |
| `CoarseJurisdictionLease` | `sig_alg`, `issuer_pq_public_key_hex`, `issuer_pq_signature_hex` | `pog-coarse-jurisdiction-lease-pq-v1\n` + `signing_digest()` + `sig_alg` + `issuer_pq_pk` |

### Fail-Closed Invariants Across Rust, TypeScript, Python, and Go
* **Unknown algorithm strings fail closed:** Any `sig_alg` other than `"ed25519"` / `"ed25519+ml-dsa-65"` or `kem_alg` other than `"x25519"` / `"x25519+ml-kem-768"` is rejected immediately.
* **No silent PQ stripping:** An `"ed25519"` artifact carrying a stray PQ signature is rejected; an `"ed25519+ml-dsa-65"` artifact missing its PQ public key or PQ signature is rejected.
* **Rust `pog-proto` & `pog-cli`:** Verifies FIPS 204 ML-DSA-65 natively in pure Rust. Pass `--require-pq` to `pog-cli verify` or `pog-cli network verify-registry` to require verified hybrid PQ across every receipt/registry (`report.post_quantum_verified == true`).
* **Zero-Dependency TypeScript, Python & Go SDKs (Built-In FIPS 204 ML-DSA-65):** All three client SDKs ship **built-in, zero-dependency NIST FIPS 204 `ML-DSA-65` verification** (`POG-ML-DSA-65-V1` context) across `GeoProofBundle` receipts, `SignedNetworkRegistry`, `AnchorEndorsement`, and `CoarseJurisdictionLease` — cross-verified byte-for-byte against real Rust `fips204 0.5.0` signatures in `sdks/testdata/fixture.json` (`pog-cli export-sdk-fixture`):
  * **TypeScript (`sdks/typescript/src/mldsa65.ts`):** Uses Node 24.7+/25+ OpenSSL 3.5+ native `node:crypto` `ml-dsa-65` automatically with seamless fallback to a pure-TypeScript FIPS 204 verifier (using built-in `shake128`/`shake256`) on Node 20–23.
  * **Python (`sdks/python/pog_verifier/_mldsa65.py`):** 100% Python stdlib (`hashlib.shake_128`/`shake_256`, `hmac.compare_digest`). Plus `sdks/python/pog_openai_verifier.py` reports `tls_key_exchange_group` (`X25519MLKEM768`), enforces `require_pq_tls=True`, and verifies attached `pog_proof_bundle` multi-cloud hardware quorums offline (`anchor_grid=...`, `require_geo_quorum=True`, `require_post_quantum=True`).
  * **Go (`sdks/go/mldsa65.go`):** 100% Go 1.22+ stdlib with self-contained Keccak-f[1600] SHAKE128/SHAKE256 (zero external `go.mod` dependencies), including `VerifyAnchorEndorsement` / `VerifyAnchorEndorsementWithPQ` and `VerifySignedRegistryWithPQ`.
  * Custom verifier callbacks remain supported as an optional override; setting `requirePostQuantum` / `require_post_quantum` / `RequirePostQuantum` fails closed on classical-only artifacts.

### Payload & HTTP Header Sizing Tradeoff
An `ML-DSA-65` signature is **3,309 bytes** (`6,618` hex chars). A 6-anchor hybrid `GeoProofBundle` adds ~40 KB of JSON (~53 KB base64url), which exceeds default `8–16 KB` HTTP header limits on standard proxies/CDNs. For hybrid PQ deployments:
* Deliver full hybrid `GeoProofBundle` objects in the JSON response body (e.g., `/v1/handshake-proof`, `/v1/latest-proof`, `/v1/verify-header`, or `pog-log` `/v1/attestations`), **or**
* Issue a single hybrid-signed **`CoarseJurisdictionLease`** (~10 KB JSON; only **1** ML-DSA-65 signature instead of $K=6$–$16$) when compact per-request transport is required.

---

## 5. Honest Scope: Hardware TEE Silicon Roots

A cryptographically relevant quantum computer (CRQC) running Shor's algorithm could eventually forge classical ECDSA/RSA signatures in **vendor-controlled hardware attestation chains**:
* **AMD SEV-SNP:** `VCEK → ASK → ARK` (ECDSA `P-384` / RSA-4096)
* **Intel TDX DCAP:** PCK certificate chain & QE quote signature (ECDSA `P-256`)
* **AWS Nitro Enclaves:** NSM COSE_Sign1 certificate chain (`P-384` to AWS Nitro Root-G1)
* **GCP Confidential Space:** Google OIDC attestation JWTs (`RS256` / `ES256`)

**What PoG's PQ implementation achieves today:**
1. **Immediate defense against Harvest-Now, Decrypt-Later (HNDL):** Both client↔LLM TLS 1.3 (`X25519MLKEM768`) and Anchor↔Prover Phase 1 v3 (`X25519+ML-KEM-768`) protect session confidentiality and EKM/MAC keys against future quantum decryption of recorded traffic **today**.
2. **Zero-redesign readiness for software & operator keys:** Operator roots, Anchor receipts, coarse leases, and verifier SDKs already verify hybrid `Ed25519+ML-DSA-65` and fail closed on unknown algorithms.
3. **Clean upgrade slot for silicon roots:** Hardware TEE root verification is isolated in `crates/pog-tee`, so when AMD, Intel, AWS, and Google introduce LMS/XMSS/ML-DSA silicon attestation chains, PoG can adopt them without changing Phase 1, Phase 2, bundle formats, or client SDK contracts.
