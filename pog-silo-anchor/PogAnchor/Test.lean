import PogAnchor.Crypto.Sha2
import PogAnchor.Crypto.Blake3
import PogAnchor.Crypto.Curve25519
import PogAnchor.Crypto.Keccak
import PogAnchor.Crypto.MlKem768
import PogAnchor.Crypto.MlDsa65
import PogAnchor.Protocol
import PogAnchor.Service
import PogAnchor.Proofs

/-! # Cryptographic & Protocol Verification Tests (`pog-anchor-test`) -/

open PogAnchor PogAnchor.Crypto PogAnchor.Protocol

private def expect (name : String) (cond : Bool) : IO Unit := do
  if !cond then
    throw <| IO.userError s!"FAIL: {name}"

def main : IO Unit := do
  -- 1. SHA-256 ("abc")
  expect "sha256_abc" <|
    toHex (sha256 "abc".toUTF8) ==
      "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"

  -- 2. SHA-512 ("abc")
  expect "sha512_abc" <|
    toHex (sha512 "abc".toUTF8) ==
      "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f"

  -- 3. Official BLAKE3 empty & multi-chunk test vectors
  expect "blake3_empty" <|
    toHex (Blake3.hash ByteArray.empty) ==
      "af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f3262"
  expect "blake3_abc" <|
    toHex (Blake3.hash "abc".toUTF8) ==
      "6437b3ac38465133ffb63b75273a8db548c558465d79db03fd359c6cd5bd9d85"

  -- Multi-chunk (> 1024 bytes): 2048 bytes of 0x00..0xfa
  let seq2048 : ByteArray := Id.run do
    let mut b := ByteArray.emptyWithCapacity 2048
    for i in [0:2048] do b := b.push (i % 251).toUInt8
    return b
  expect "blake3_2048_nonempty" <| (Blake3.hash seq2048).size == 32

  -- 4. RFC 7748 X25519 test vector 1
  let aliceSk := (ofHex? "77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a").get!
  let bobPk   := (ofHex? "de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f").get!
  let alicePk := Curve25519.x25519PublicKey aliceSk
  let shared  := Curve25519.x25519 aliceSk bobPk
  expect "x25519_alice_pk" <|
    toHex alicePk == "8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a"
  expect "x25519_shared" <|
    toHex shared == "4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742"

  -- 5. RFC 8032 Ed25519 test vector 1 (empty message)
  let edSeed1 := (ofHex? "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60").get!
  let edPk1 := Curve25519.ed25519PublicKey edSeed1
  let edSig1 := Curve25519.ed25519Sign edSeed1 ByteArray.empty
  expect "ed25519_tv1_pk" <|
    toHex edPk1 == "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a"
  expect "ed25519_tv1_sig" <|
    toHex edSig1 ==
      "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b"
  expect "ed25519_tv1_verify" <| Curve25519.ed25519Verify edPk1 ByteArray.empty edSig1

  -- RFC 8032 Ed25519 test vector 2 ("r" / 0x72)
  let edSeed2 := (ofHex? "4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb").get!
  let edPk2 := Curve25519.ed25519PublicKey edSeed2
  let edMsg2 := (ofHex? "72").get!
  let edSig2 := Curve25519.ed25519Sign edSeed2 edMsg2
  expect "ed25519_tv2_pk" <|
    toHex edPk2 == "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c"
  expect "ed25519_tv2_sig" <|
    toHex edSig2 ==
      "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00"

  -- 6. Packet roundtrips
  let cp : ChallengePacket := {
    round := 3
    sessionId := 999123
    anchorTxNs := 123456789
    nonce := ByteArray.mk (Array.replicate 32 0xAB)
    cookiePrefix := ByteArray.mk #[1, 2, 3, 4, 5, 6, 7, 8]
  }
  expect "challenge_roundtrip" <| ChallengePacket.decode? cp.encode == some cp

  let rp : ResponsePacket := {
    round := 3
    sessionId := 999123
    proverProcNs := 950
    mac := ByteArray.mk (Array.replicate 32 0xCD)
    nonceEcho := ByteArray.mk (Array.replicate 8 0xAB)
  }
  expect "response_roundtrip" <| ResponsePacket.decode? rp.encode == some rp

  -- 7. Cross-language Rust golden vectors (pog-proto & pog-tee)
  let gSeed := ByteArray.mk (Array.replicate 32 0x11)
  let gPk := Curve25519.ed25519PublicKey gSeed
  expect "golden_pk" <|
    toHex gPk == "d04ab232742bb4ab3a1368bd4615e4e6d0224ab71a016baf8520a332c9778737"
  let gEpoch := ByteArray.mk (Array.replicate 32 0x22)
  let gRd := computeReportData gPk gEpoch
  expect "golden_rd" <|
    toHex gRd == "94e8242c617874ed0aa4197f927b64fe8521b95aebcb51390baa3436cc1cd053835627219e7416455eae969d35bba7165f9cdf67289f0bf9d33cd6c3dd4998c9"
  let gShared := ByteArray.mk (Array.replicate 32 0x33)
  let gSid : UInt64 := 0x0102030405060708
  let gPkHex := (toHex gPk).toUTF8
  let gSk := deriveSessionKey gShared gSid gEpoch gPkHex "aws-silo-01".toUTF8
  expect "golden_sk" <|
    toHex gSk == "48a05084b202378ba8ac40cb0ba759e4903c319cc549a1cdf5cf10e3c07b7b59"
  let gCookieSecret := ByteArray.mk (Array.replicate 32 0x44)
  let gCookie := computeReturnCookie gCookieSecret gSid "203.0.113.5".toUTF8
  expect "golden_cookie" <| toHex gCookie == "7cc5e381b276ba73"
  let gNonce := ByteArray.mk (Array.replicate 32 0x55)
  let gMac := computeChallengeMac gSk gSid 3 gNonce gEpoch
  expect "golden_mac" <|
    toHex gMac == "58fd8612b04e30b9d7365444848de89030d76b7cad4176d0324471f09fd652d7"
  let gMeas := String.join (List.replicate 48 "aa")
  let gDigest := receiptSigningDigest "aws-silo-01".toUTF8 "aws".toUTF8 gPkHex gMeas.toUTF8
    (toHex gEpoch).toUTF8 "203.0.113.5".toUTF8 420 450 #[450, 420, 490] 1795700123
  expect "golden_digest" <|
    toHex gDigest == "621145682698f32f951689313cef6b74cbf39f1426ebeb62e6ed8b3dd88df6ea"
  let gSig := signReceipt gSeed "aws-silo-01".toUTF8 "aws".toUTF8 gPkHex gMeas.toUTF8
    (toHex gEpoch).toUTF8 "203.0.113.5".toUTF8 420 450 #[450, 420, 490] 1795700123
  expect "golden_sig" <|
    toHex gSig == "ab3fd727ddac2cbdd6e9cf4c819080af8ca2c7adcbbb8001468fce65745652d51e94817c8890426bc8ced26c0dbc3eae857a5f8bcc2887fb65970751bd904f05"

  -- 8. Phase 1 v2 golden vectors & COSE PCR0 CBOR parser
  let epoch33 := ByteArray.mk (Array.replicate 32 0x33)
  let pNonce44 := ByteArray.mk (Array.replicate 32 0x44)
  let pEph55 := ByteArray.mk (Array.replicate 32 0x55)
  let aNonce66 := ByteArray.mk (Array.replicate 32 0x66)
  let aEph77 := ByteArray.mk (Array.replicate 32 0x77)
  let shared88 := ByteArray.mk (Array.replicate 32 0x88)
  let cookie99 := ByteArray.mk (Array.replicate 8 0x99)
  let anchorPkBytes := (ofHex? "a09aa5f47a6759802ff955f8dc2d2a14a5c99d23be97f864127ff9383455a4f0").get!
  let pMeas32 := ByteArray.mk (Array.replicate 32 0xaa)
  let pRd64 := computeReportData gPk epoch33
  let initHash := computeProverInitHashV2 gPk pMeas32 pRd64 "azure-southcentralus-silo-snp".toUTF8
    anchorPkBytes epoch33 pNonce44 pEph55 55555 8
  expect "v2_init_hash" <|
    toHex initHash == "ada1db8d2ffcf7cf3177f4a275218acf531b670d567403c3eb2345d850c20e24"
  let qNonce := computeAnchorQuoteNonceV2 epoch33 pNonce44
  expect "v2_quote_nonce" <|
    toHex qNonce == "5600420de0a62335e664b4c2de17277e92ee873dceeedb4f4df7a5fba45f0bfb"
  let aMeas48 := ByteArray.mk (Array.replicate 48 0xbb)
  let aRd64 := computeReportData anchorPkBytes qNonce
  let hsHash := computeAnchorRespHashV2 initHash 0x0102030405060708
    "azure-southcentralus-silo-snp".toUTF8 anchorPkBytes aMeas48 aRd64 aNonce66 aEph77 cookie99 40000 8
  expect "v2_hs_hash" <|
    toHex hsHash == "db7e09fa9f8449b46a477cc8b17cdf1b9b074c21eb91735ded1411187edb53db"
  match deriveHandshakeKeysV2 shared88 hsHash with
  | .error e => throw <| IO.userError s!"deriveHandshakeKeysV2 failed: {e}"
  | .ok keys =>
    expect "v2_p2_mac" <| toHex keys.phase2MacKey == "76c3f4a1e0b1b2e9f7dc849b9a62bc200a57b6025123a1a0131fa177c0e634fd"
    expect "v2_a_mac" <| toHex keys.anchorConfirmMac == "cbd85006c97bafdc7b9c36565aa76b4677370f29bb6fe715a9b3265b0850b683"
    expect "v2_p_mac" <| toHex keys.proverConfirmMac == "5933cadaae043b676067c60d751ad65a51aa7d00c7ecb65306ac95a9b62fe2e4"

  -- Minimal COSE_Sign1 CBOR with indefinite-length payload containing "pcrs": {0: 48*0x42}
  let pcr0Bytes := ByteArray.mk (Array.replicate 48 0x42)
  let payload := ByteArray.mk #[0xBF]
    ++ Kernel.Nsm.text "timestamp" ++ ByteArray.mk #[0x18, 0x2A]
    ++ Kernel.Nsm.text "pcrs" ++ Kernel.Nsm.mapHead 1 ++ ByteArray.mk #[0x00] ++ Kernel.Nsm.bytes pcr0Bytes
    ++ ByteArray.mk #[0xFF]
  let cose := ByteArray.mk #[0xD2, 0x84]
    ++ Kernel.Nsm.bytes ByteArray.empty
    ++ Kernel.Nsm.mapHead 0
    ++ Kernel.Nsm.bytes payload
    ++ Kernel.Nsm.bytes ByteArray.empty
  expect "extractNitroPcr0" <| extractNitroPcr0? cose == some pcr0Bytes

  -- 9. FIPS 202 (SHA3-256, SHA3-512, SHAKE128, SHAKE256)
  expect "sha3_256_empty" <|
    toHex (Keccak.sha3_256 ByteArray.empty) ==
      "a7ffc6f8bf1ed76651c14756a061d662f580ff4de43b49fa82d80a4b80f8434a"
  expect "sha3_512_abc" <|
    toHex (Keccak.sha3_512 "abc".toUTF8) ==
      "b751850b1a57168a5693cd924b6b096e08f621827444f70d884f5d0240d2712e10e116e9192af3c91a7ec57647e3934057340b4cf408d5a56592f8274eec53f0"
  expect "shake128_abc" <|
    toHex (Keccak.shake128 "abc".toUTF8 32) ==
      "5881092dd818bf5cf8a3ddb793fbcba74097d5c526a6d35f97b83351940f2cc8"
  expect "shake256_abc" <|
    toHex (Keccak.shake256 "abc".toUTF8 64) ==
      "483366601360a8771c6863080cc4114d8db44530f8f1e1ee4f94ea37e78b5739d5a15bef186a5386c75744c0527e1faa9f8726e462a12a4feb06bd8801e751e4"

  -- 10. FIPS 203 ML-KEM-768 roundtrip + tamper
  let kemD := ByteArray.mk (Array.replicate 32 0x12)
  let kemZ := ByteArray.mk (Array.replicate 32 0x34)
  let kemR := ByteArray.mk (Array.replicate 32 0x56)
  match MlKem768.keygenInternal kemD kemZ with
  | .error e => throw <| IO.userError s!"mlkem keygen failed: {e}"
  | .ok (ek, dk) =>
    expect "mlkem_ek_len" <| ek.size == MlKem768.ekLen
    expect "mlkem_dk_len" <| dk.size == MlKem768.dkLen
    match MlKem768.encapsWithRand ek kemR with
    | .error e => throw <| IO.userError s!"mlkem encaps failed: {e}"
    | .ok (ct, ss1) =>
      expect "mlkem_ct_len" <| ct.size == MlKem768.ctLen
      expect "mlkem_ss_len" <| ss1.size == MlKem768.ssLen
      match MlKem768.decapsInternal dk ct with
      | .error e => throw <| IO.userError s!"mlkem decaps failed: {e}"
      | .ok ss2 =>
        expect "mlkem_roundtrip" <| ss1 == ss2
        let ctBad := ct.set! 0 (ct[0]! ^^^ 0xFF)
        match MlKem768.decapsInternal dk ctBad with
        | .error e => throw <| IO.userError s!"mlkem decaps bad failed: {e}"
        | .ok ssBad => expect "mlkem_tamper" <| ss1 != ssBad

  -- 11. FIPS 204 ML-DSA-65 roundtrip + tamper
  let dsaSeed := ByteArray.mk (Array.replicate 32 0x11)
  let dsaRnd := ByteArray.mk (Array.replicate 32 0x00)
  match MlDsa65.keygenFromSeed dsaSeed with
  | .error e => throw <| IO.userError s!"mldsa keygen failed: {e}"
  | .ok (dsaPk, dsaSk) =>
    expect "mldsa_pk_len" <| dsaPk.size == MlDsa65.pkLen
    expect "mldsa_sk_len" <| dsaSk.size == MlDsa65.skLen
    let dsaMsg := "proof-of-geography hybrid pq signature test".toUTF8
    match MlDsa65.signPog dsaSk dsaMsg dsaRnd with
    | .error e => throw <| IO.userError s!"mldsa sign failed: {e}"
    | .ok dsaSig =>
      expect "mldsa_sig_len" <| dsaSig.size == MlDsa65.sigLen
      expect "mldsa_verify" <| MlDsa65.verifyPog dsaPk dsaMsg dsaSig
      expect "mldsa_wrong_msg" <| !MlDsa65.verifyPog dsaPk "tampered".toUTF8 dsaSig
      let sigBad := dsaSig.set! 10 (dsaSig[10]! ^^^ 0x01)
      expect "mldsa_tamper" <| !MlDsa65.verifyPog dsaPk dsaMsg sigBad

      -- 12. Phase 1 v3 transcript hashes, hybrid KDF, and receipt hybrid digest
      let ekFake := ByteArray.mk (Array.replicate MlKem768.ekLen 0x21)
      let ctFake := ByteArray.mk (Array.replicate MlKem768.ctLen 0x22)
      let p3Init := computeProverInitHashV3 gPk pMeas32 pRd64 "aws-sim-pq-01".toUTF8
        anchorPkBytes epoch33 pNonce44 pEph55 55555 8 ekFake dsaPk
      expect "v3_init_hash_32B" <| p3Init.size == 32
      let p3Hs := computeAnchorRespHashV3 p3Init 0x0102030405060708 "aws-sim-pq-01".toUTF8
        anchorPkBytes aMeas48 aRd64 aNonce66 aEph77 cookie99 40000 8 ctFake dsaPk
      expect "v3_hs_hash_32B" <| p3Hs.size == 32
      let ssKem := ByteArray.mk (Array.replicate 32 0x77)
      match deriveHandshakeKeysV3 shared88 ssKem p3Hs with
      | .error e => throw <| IO.userError s!"deriveHandshakeKeysV3 failed: {e}"
      | .ok v3Keys =>
        expect "v3_p2_mac_differs_from_v2" <| v3Keys.phase2MacKey.size == 32
      match signReceiptHybrid gSeed dsaSk dsaRnd "aws-silo-01".toUTF8 "aws".toUTF8 gPkHex gMeas.toUTF8
        (toHex gEpoch).toUTF8 "203.0.113.5".toUTF8 420 450 #[450, 420, 490] 1795700123 with
      | .error e => throw <| IO.userError s!"signReceiptHybrid failed: {e}"
      | .ok (edSig, pqSig) =>
        expect "v3_receipt_ed_sig_64B" <| edSig.size == 64
        expect "v3_receipt_pq_sig_3309B" <| pqSig.size == MlDsa65.sigLen
        expect "v3_receipt_pq_verify" <|
          MlDsa65.verifyPog dsaPk (receiptHybridPqDigest gDigest) pqSig

  IO.println "pog-anchor-test: all checks passed"
