import PogTdx.Crypto.Base64
import PogTdx.Crypto.Hex
import PogTdx.Crypto.Sha2
import PogTdx.Crypto.Curve25519
import PogTdx.Crypto.Keccak
import PogTdx.Crypto.MlKem768
import PogTdx.Crypto.MlDsa65
import PogTdx.Protocol
import PogTdx.Json
import PogTdx.Imds
import PogTdx.TdxQuote

open PogTdx.Crypto
open PogTdx.Protocol
open PogTdx.Json

private def check (name : String) (ok : Bool) : IO Unit := do
  if !ok then throw (IO.userError s!"FAIL: {name}")

private def putLE64 (b : ByteArray) (off : Nat) (v : UInt64) : ByteArray := Id.run do
  let bytes := u64LE v
  let mut out := b
  for i in [0:8] do
    out := out.set! (off + i) bytes[i]!
  return out

def main : IO Unit := do
  -- 1. Base64 RFC 4648 vectors
  check "b64 empty" (Base64.encode .empty == "")
  check "b64 foobar" (Base64.encode "foobar".toUTF8 == "Zm9vYmFy")
  check "b64 foo" (Base64.encode "foo".toUTF8 == "Zm9v")
  check "b64 fo" (Base64.encode "fo".toUTF8 == "Zm8=")
  check "b64 f" (Base64.encode "f".toUTF8 == "Zg==")
  check "b64 decode fo" (Base64.decode? "Zm8=" == some "fo".toUTF8)
  let rawSample := ByteArray.mk #[0, 1, 2, 254, 255, 42, 99]
  check "b64 roundtrip" (Base64.decode? (Base64.encode rawSample) == some rawSample)

  -- 2. TDX v4 quote offsets & verifyProverQuote
  let seed := ByteArray.mk (Array.replicate 32 (0x11 : UInt8))
  let pk := Curve25519.ed25519PublicKey seed
  let epoch := sha256 "test-epoch".toUTF8
  let rd := computeReportData pk epoch
  let mrtd := sha512 "fake-mrtd".toUTF8 |>.extract 0 48
  let mut quoteBytes := ByteArray.mk (Array.replicate 700 (0 : UInt8))
  quoteBytes := putLE64 quoteBytes tdxQuoteAttributesOff 0
  for i in [0:48] do quoteBytes := quoteBytes.set! (tdxQuoteMrtdOff + i) mrtd[i]!
  for i in [0:64] do quoteBytes := quoteBytes.set! (tdxQuoteReportDataOff + i) rd[i]!
  let parsed := parseTdxQuoteFields? quoteBytes
  check "tdx quote parse" (parsed == some {
    mrtd, reportData := rd, debugDisabled := true, migrationDisabled := true
  })

  let qFields : ProverQuoteFields := {
    vendor := "IntelTdx"
    publicKeyHex := toHex pk
    workloadMeasurementHex := toHex mrtd
    reportDataHex := toHex rd
    nonceHex := toHex epoch
    migrationDisabled := true
    debugDisabled := true
    hasGpuBinding := false
    rawQuoteB64 := Base64.encode quoteBytes
  }
  match verifyProverQuote qFields epoch (toHex epoch) false with
  | .ok () => pure ()
  | .error e => throw (IO.userError s!"verifyProverQuote failed: {e}")

  -- 3. Nested JSON parsing (outer nonce vs inner quote nonce_hex; outer public_key_hex absent)
  let mut reqJson := ("{\"prover_quote\":{\"vendor\":\"IntelTdx\",\"public_key_hex\":\"" ++ toHex pk
    ++ "\",\"workload_measurement_hex\":\"" ++ toHex mrtd
    ++ "\",\"report_data_hex\":\"" ++ toHex rd
    ++ "\",\"nonce_hex\":\"" ++ toHex epoch
    ++ "\",\"migration_disabled\":true,\"debug_disabled\":true,\"gpu_binding\":null,\"raw_quote_b64\":\""
    ++ Base64.encode quoteBytes ++ "\",\"generated_at_unix_s\":1795800000},\"epoch_challenge_hex\":\""
    ++ toHex epoch ++ "\",\"prover_ephemeral_x25519_hex\":\"" ++ toHex pk
    ++ "\",\"prover_udp_port\":55555,\"rounds\":8}").toUTF8
  match parsePhase1RequestV2? reqJson with
  | .ok _ => throw (IO.userError "legacy v1 request MUST fail parsePhase1RequestV2?")
  | .error _ => pure ()

  -- 4. Rust v0.3.0 golden vectors: SHA-384, Azure PCR measurement, Phase1 v2 transcripts & keys, endorsement
  check "sha384 abc" (toHex (sha384 "abc".toUTF8) == "cb00753f45a35e8bb5a03d699ac65007272c32ab0eded1631a8b605a43ff5bed8086072ba1e7cc2358baeca134c825a7")
  let azPcrs : Array (Nat × ByteArray) := #[
    (11, ByteArray.mk (Array.replicate 32 0xbb)),
    (0, ByteArray.mk (Array.replicate 32 0x10)),
    (4, ByteArray.mk (Array.replicate 32 0x44))
  ]
  check "azure pcr meas" (computeAzurePcrWorkloadMeasurement azPcrs == "9f93b733dbceb085a5442d38a08e197c009be96f87b2cf91ff23f7f9627435498799fc70168501e622a0bef0916e282b")

  let v2ReqJson := ("{\"protocol_version\":2,\"target_anchor_id\":\"azure-southcentralus-silo-snp\","
    ++ "\"target_anchor_pk_hex\":\"a09aa5f47a6759802ff955f8dc2d2a14a5c99d23be97f864127ff9383455a4f0\","
    ++ "\"prover_nonce_hex\":\"4444444444444444444444444444444444444444444444444444444444444444\","
    ++ "\"prover_quote\":{\"vendor\":\"SoftwareDev\",\"public_key_hex\":\"d04ab232742bb4ab3a1368bd4615e4e6d0224ab71a016baf8520a332c9778737\","
    ++ "\"workload_measurement_hex\":\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\","
    ++ "\"report_data_hex\":\"6319a89c0111b5cd64d626442a32ef3be5e085efa3a3044cb735d1fee3e92c21fb7870936ae0a1a04a2e1392c3cd84799422585a62bb3726675f8c6ead4dc171\","
    ++ "\"nonce_hex\":\"3333333333333333333333333333333333333333333333333333333333333333\","
    ++ "\"migration_disabled\":true,\"debug_disabled\":true,\"secure_tsc_enabled\":false,\"gpu_binding\":null,"
    ++ "\"raw_quote_b64\":\"eyJ0YWciOiJTT0ZUV0FSRV9ERVZfTk9OX1BST0RVQ1RJT04ifQ==\",\"vendor_cert_chain_pem\":[],\"generated_at_unix_s\":1796365935},"
    ++ "\"epoch_challenge_hex\":\"3333333333333333333333333333333333333333333333333333333333333333\","
    ++ "\"prover_ephemeral_x25519_hex\":\"5555555555555555555555555555555555555555555555555555555555555555\","
    ++ "\"prover_udp_port\":55555,\"rounds\":8,"
    ++ "\"prover_init_sig_hex\":\"94a43833511321e52c6ee8d361a121ddba6fe23261e29d80a4cdd5ff6e952be38924186a36022720dfbac8b3051b956d4f9b303965a655d8fb0fbe42a108d70a\"}").toUTF8
  let parsedV2 ← match parsePhase1RequestV2? v2ReqJson with
    | .ok r => pure r
    | .error e => throw (IO.userError s!"parsePhase1RequestV2? failed: {e}")
  check "v2 vendor" (parsedV2.proverQuote.vendor == "SoftwareDev")
  check "v2 rounds" (parsedV2.rounds == 8)

  let epoch33 := ByteArray.mk (Array.replicate 32 0x33)
  let pNonce44 := ByteArray.mk (Array.replicate 32 0x44)
  let pEph55 := ByteArray.mk (Array.replicate 32 0x55)
  let aNonce66 := ByteArray.mk (Array.replicate 32 0x66)
  let aEph77 := ByteArray.mk (Array.replicate 32 0x77)
  let shared88 := ByteArray.mk (Array.replicate 32 0x88)
  let cookie99 := ByteArray.mk (Array.replicate 8 0x99)
  let proverPkBytes := (ofHex? "d04ab232742bb4ab3a1368bd4615e4e6d0224ab71a016baf8520a332c9778737").get!
  let proverMeasBytes := (ofHex? "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa").get!
  let proverRdBytes := (ofHex? "6319a89c0111b5cd64d626442a32ef3be5e085efa3a3044cb735d1fee3e92c21fb7870936ae0a1a04a2e1392c3cd84799422585a62bb3726675f8c6ead4dc171").get!
  let anchorPkBytes := (ofHex? "a09aa5f47a6759802ff955f8dc2d2a14a5c99d23be97f864127ff9383455a4f0").get!
  let initHash := computeProverInitHashV2 proverPkBytes proverMeasBytes proverRdBytes
    "azure-southcentralus-silo-snp" anchorPkBytes epoch33 pNonce44 pEph55 55555 8
  check "v2 init hash" (toHex initHash == "ada1db8d2ffcf7cf3177f4a275218acf531b670d567403c3eb2345d850c20e24")
  let initSig := (ofHex? parsedV2.proverInitSigHex).get!
  check "v2 init sig verify" (Curve25519.ed25519Verify proverPkBytes initHash initSig)

  let qNonce := computeAnchorQuoteNonceV2 epoch33 pNonce44
  check "v2 quote nonce" (toHex qNonce == "5600420de0a62335e664b4c2de17277e92ee873dceeedb4f4df7a5fba45f0bfb")
  let anchorMeasBytes := ByteArray.mk (Array.replicate 48 0xbb)
  let anchorRdBytes := computeReportData anchorPkBytes qNonce
  let hsHash := computeAnchorRespHashV2 initHash 0x0102030405060708
    "azure-southcentralus-silo-snp" anchorPkBytes anchorMeasBytes anchorRdBytes
    aNonce66 aEph77 cookie99 40000 8
  check "v2 hs hash" (toHex hsHash == "db7e09fa9f8449b46a477cc8b17cdf1b9b074c21eb91735ded1411187edb53db")
  let keys ← match deriveHandshakeKeysV2 shared88 hsHash with
    | .ok k => pure k
    | .error e => throw (IO.userError s!"deriveHandshakeKeysV2 failed: {e}")
  check "v2 phase2 mac key" (toHex keys.phase2MacKey == "76c3f4a1e0b1b2e9f7dc849b9a62bc200a57b6025123a1a0131fa177c0e634fd")
  check "v2 anchor confirm mac" (toHex keys.anchorConfirmMac == "cbd85006c97bafdc7b9c36565aa76b4677370f29bb6fe715a9b3265b0850b683")
  check "v2 prover confirm mac" (toHex keys.proverConfirmMac == "5933cadaae043b676067c60d751ad65a51aa7d00c7ecb65306ac95a9b62fe2e4")

  -- Low-order X25519 key rejection
  match validateX25519PublicKey (ByteArray.mk (Array.replicate 32 0)) with
  | .ok () => throw (IO.userError "zero X25519 point MUST be rejected")
  | .error _ => pure ()

  -- Endorsement verification against Rust golden vector
  let endorsJson := "{\"network_id\":\"pog.easyenclave.com\",\"anchor_id\":\"azure-southcentralus-silo-snp\",\"anchor_public_key_hex\":\"a09aa5f47a6759802ff955f8dc2d2a14a5c99d23be97f864127ff9383455a4f0\",\"lat\":29.4241,\"lon\":-98.4936,\"issued_at_unix_s\":1795894909,\"expires_at_unix_s\":1795981309,\"root_public_key_hex\":\"e734ea6c2b6257de72355e472aa05a4c487e6b463c029ed306df2f01b5636b58\",\"root_signature_hex\":\"fbdf069cd06516f52c81f9570e24b8f0141e4bcead85992575064b0754d42e5c0ff4199e2b9a97eef4a720d3f97b7812cf8e0a154ec4c0c883f093d37395680a\"}".toUTF8
  match verifyEndorsementJson endorsJson "azure-southcentralus-silo-snp"
    "a09aa5f47a6759802ff955f8dc2d2a14a5c99d23be97f864127ff9383455a4f0"
    "e734ea6c2b6257de72355e472aa05a4c487e6b463c029ed306df2f01b5636b58" 1795895000 with
  | .ok _ => pure ()
  | .error e => throw (IO.userError s!"verifyEndorsementJson failed: {e}")

  -- HCL akPub JWK & THIM PEM cert extraction (including \u000a JSON escapes)
  let rdatSample := "{\"keys\":[{\"kid\":\"HCLAkPub\",\"kty\":\"RSA\",\"n\":\"abc\",\"e\":\"AQAB\"}]}".toUTF8
  check "extractHclAkPubJson?" ((PogTdx.extractHclAkPubJson? rdatSample).isSome)
  let thimSample := "{\"vcekCert\":\"-----BEGIN CERTIFICATE-----\\u000aAAA\\u000d\\u000a-----END CERTIFICATE-----\"}".toUTF8
  check "thim u000a decode" (findJsonString? thimSample "vcekCert" == some "-----BEGIN CERTIFICATE-----\nAAA\r\n-----END CERTIFICATE-----")
  let pemText := "-----BEGIN CERTIFICATE-----\nAAA\r\n-----END CERTIFICATE-----\n-----BEGIN CERTIFICATE-----\nBBB\n-----END CERTIFICATE-----\n"
  let parsedPems := PogTdx.Imds.extractPemCerts pemText
  check "extractPemCerts len == 2" (parsedPems.size == 2)
  check "extractPemCerts preserves newlines" (parsedPems[0]! == "-----BEGIN CERTIFICATE-----\nAAA\n-----END CERTIFICATE-----\n")

  -- Signed receipt verification self-check
  let dig := receiptSigningDigest "tdx2-cluck-silo-tdx".toUTF8 "baremetal-tdx".toUTF8
    (toHex pk).toUTF8 (toHex mrtd).toUTF8 (toHex epoch).toUTF8 "10.0.2.2".toUTF8
    1200 1300 #[1200, 1300] 1795800001
  check "receipt digest 32B" (dig.size == 32)
  let sig := signReceipt seed "tdx2-cluck-silo-tdx".toUTF8 "baremetal-tdx".toUTF8
    (toHex pk).toUTF8 (toHex mrtd).toUTF8 (toHex epoch).toUTF8 "10.0.2.2".toUTF8
    1200 1300 #[1200, 1300] 1795800001
  check "receipt sig 64B" (sig.size == 64)

  -- Base64URL unpadded roundtrip, chunked HTTP decoding, AzureCvmHclVtpm + /info JSON
  let urlEnc := Base64.encodeUrl rawSample
  check "b64url no padding" (!urlEnc.contains '=')
  check "b64url roundtrip" (Base64.decode? urlEnc == some rawSample)
  check "chunked decode" (PogTdx.Imds.decodeChunked? "4\r\nWiki\r\n5\r\npedia\r\n0\r\n\r\n".toUTF8 == some "Wikipedia".toUTF8)
  let wa : AzureHclVtpmJson := {
    hclReportB64 := "SENM"
    vtpmQuoteB64 := "UVQ="
    vtpmQuoteSigB64 := "U0c="
    pcrValues := #[(0, toHex (ByteArray.mk (Array.replicate 32 0x10)))]
    akPubJwkJson := "{\"kty\":\"RSA\"}"
  }
  let snpInfo := encodeInfoJson "azure-southcentralus-silo-snp" "azure" (toHex pk) "b1" 40000 {
    vendor := "AmdSevSnp", publicKeyHex := toHex pk, workloadMeasurementHex := toHex mrtd,
    reportDataHex := toHex rd, nonceHex := "6231", migrationDisabled := true,
    debugDisabled := true, rawQuoteB64 := "U05Q", vendorCertChainPem := #["P1", "P2", "P3"],
    workloadAttestation := some wa, generatedAtUnixS := 1795800001
  }
  check "info json amd-sev-snp" (findJsonString? snpInfo.toUTF8 "tee_vendor" == some "AmdSevSnp")
  check "info json azure unikernel" (findJsonString? snpInfo.toUTF8 "unikernel" == some "cluck-silo-os-azure-lean4")
  let qObj := (findJsonObject? snpInfo.toUTF8 "tee_quote").get!
  let waObj := (findJsonObject? qObj "workload_attestation").get!
  check "wa internal tag kind" (findJsonString? waObj "kind" == some "AzureCvmHclVtpm")

  -- 5. Phase 1 v3 PQ (ML-KEM-768 + ML-DSA-65 + hybrid transcript & KDF + JSON)
  let kemD := ByteArray.mk (Array.replicate 32 0x12)
  let kemZ := ByteArray.mk (Array.replicate 32 0x34)
  let kemR := ByteArray.mk (Array.replicate 32 0x56)
  let (ek, dk) ← match MlKem768.keygenInternal kemD kemZ with
    | .ok p => pure p
    | .error e => throw (IO.userError s!"mlkem keygen failed: {e}")
  let (ct, ss1) ← match MlKem768.encapsWithRand ek kemR with
    | .ok p => pure p
    | .error e => throw (IO.userError s!"mlkem encaps failed: {e}")
  let ss2 ← match MlKem768.decapsInternal dk ct with
    | .ok s => pure s
    | .error e => throw (IO.userError s!"mlkem decaps failed: {e}")
  check "tdx mlkem roundtrip" (ss1 == ss2)

  let (dsaPk, dsaSk) ← match MlDsa65.keygenFromSeed (ByteArray.mk (Array.replicate 32 0x11)) with
    | .ok p => pure p
    | .error e => throw (IO.userError s!"mldsa keygen failed: {e}")
  let dsaRnd := ByteArray.mk (Array.replicate 32 0x00)
  let p3InitHash := computeProverInitHashV3 pk mrtd rd "tdx2-cluck-silo-tdx" anchorPkBytes
    epoch33 pNonce44 pEph55 55555 8 ek dsaPk
  let p3Sig ← match MlDsa65.signPog dsaSk p3InitHash dsaRnd with
    | .ok s => pure s
    | .error e => throw (IO.userError s!"mldsa sign failed: {e}")
  check "tdx mldsa verify" (MlDsa65.verifyPog dsaPk p3InitHash p3Sig)
  let p3HsHash := computeAnchorRespHashV3 p3InitHash 0x0102030405060708 "tdx2-cluck-silo-tdx"
    anchorPkBytes anchorMeasBytes anchorRdBytes aNonce66 aEph77 cookie99 40000 8 ct dsaPk
  let p3Keys ← match deriveHandshakeKeysV3 shared88 ss1 p3HsHash with
    | .ok k => pure k
    | .error e => throw (IO.userError s!"deriveHandshakeKeysV3 failed: {e}")
  check "tdx v3 mac key 32B" (p3Keys.phase2MacKey.size == 32)
  let pqInfo := encodeInfoJson "tdx2-cluck-silo-tdx" "baremetal-tdx" (toHex pk) "b1" 40000 {
    vendor := "IntelTdx", publicKeyHex := toHex pk, workloadMeasurementHex := toHex mrtd,
    reportDataHex := toHex rd, nonceHex := "6231", migrationDisabled := true,
    debugDisabled := true, rawQuoteB64 := "U05Q", vendorCertChainPem := #[],
    generatedAtUnixS := 1795800001
  } none (toHex dsaPk) #[2, 3]
  check "tdx pq info json" (findJsonString? pqInfo.toUTF8 "pq_public_key_hex" == some (toHex dsaPk))

  IO.println "pog-tdx-test: ALL TESTS PASSED"
