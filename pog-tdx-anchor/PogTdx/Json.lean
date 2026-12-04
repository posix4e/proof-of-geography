import PogTdx.Crypto.Hex
import PogTdx.Crypto.MlDsa65
import PogTdx.Protocol

/-! # Minimal Pure-Lean JSON Parser & Serializer

Top-level-aware JSON field extractors (tracking string quotes, escapes, and nested brace depth)
plus schema-exact encoders for `/info`, `TeeAttestationQuote`, `Phase1InitResponse`, and `AnchorReceipt`.
Avoids `String.fromUTF8!` so it links cleanly on bare-metal `silo-os`. -/

namespace PogTdx.Json

open PogTdx.Crypto
open PogTdx.Protocol

def natToString (n : Nat) : String :=
  if n == 0 then "0" else
  let rec go (k : Nat) (acc : List Char) : List Char :=
    if h : k == 0 then acc
    else
      have : k / 10 < k := Nat.div_lt_self (Nat.pos_of_ne_zero (by simpa using h)) (by decide)
      go (k / 10) (Char.ofNat (0x30 + (k % 10)) :: acc)
  termination_by k
  String.ofList (go n [])

def u64ToString (n : UInt64) : String := natToString n.toNat
def u16ToString (n : UInt16) : String := natToString n.toNat

def jsonEscape (s : String) : String := Id.run do
  let b := s.toUTF8
  let mut out := ""
  for i in [0:b.size] do
    let c := b[i]!
    if c == 0x22 then out := out ++ "\\\""
    else if c == 0x5c then out := out ++ "\\\\"
    else if c == 0x0a then out := out ++ "\\n"
    else if c == 0x0d then out := out ++ "\\r"
    else if c == 0x09 then out := out ++ "\\t"
    else if c >= 0x20 && c <= 0x7e then out := out.push (Char.ofNat c.toNat)
    else out := out.push '?'
  return out

private def skipWs (b : ByteArray) (i : Nat) : Nat := Id.run do
  let mut p := i
  while p < b.size do
    let c := b[p]!
    if c == 0x20 || c == 0x09 || c == 0x0a || c == 0x0d then p := p + 1
    else break
  return p

private def hexDigit? (c : UInt8) : Option Nat :=
  if c >= 0x30 && c <= 0x39 then some (c.toNat - 0x30)
  else if c >= 0x61 && c <= 0x66 then some (c.toNat - 0x61 + 10)
  else if c >= 0x41 && c <= 0x46 then some (c.toNat - 0x41 + 10)
  else none

/-- Read a JSON string literal starting at opening `"` at `pos`; returns `(unescapedAscii, indexAfterClosingQuote)`. -/
private def readJsonString? (b : ByteArray) (pos : Nat) : Option (String × Nat) := Id.run do
  if pos >= b.size || b[pos]! != 0x22 then return none
  let mut p := pos + 1
  let mut out := ""
  while p < b.size do
    let c := b[p]!
    if c == 0x22 then
      return some (out, p + 1)
    else if c == 0x5c then
      if p + 1 >= b.size then return none
      let esc := b[p + 1]!
      if esc == 0x22 || esc == 0x5c || esc == 0x2f then
        out := out.push (Char.ofNat esc.toNat)
        p := p + 2
      else if esc == 0x6e then
        out := out.push '\n'
        p := p + 2
      else if esc == 0x72 then
        out := out.push '\r'
        p := p + 2
      else if esc == 0x74 then
        out := out.push '\t'
        p := p + 2
      else if esc == 0x75 && p + 6 <= b.size then
        match hexDigit? b[p + 2]!, hexDigit? b[p + 3]!, hexDigit? b[p + 4]!, hexDigit? b[p + 5]! with
        | some d3, some d2, some d1, some d0 =>
          let cp := (d3 <<< 12) + (d2 <<< 8) + (d1 <<< 4) + d0
          if cp < 0x80 then
            out := out.push (Char.ofNat cp)
          else
            out := out.push '?'
        | _, _, _, _ =>
          out := out.push '?'
        p := p + 6
      else
        out := out.push (Char.ofNat esc.toNat)
        p := p + 2
    else
      out := out.push (if (c >= 0x20 && c <= 0x7e) || c == 0x0a || c == 0x0d || c == 0x09 then Char.ofNat c.toNat else '?')
      p := p + 1
  return none

/-- Skip any JSON value starting at `pos` (after whitespace), returning index just after it. -/
private def skipJsonValue (b : ByteArray) (pos : Nat) : Option Nat := Id.run do
  let p := skipWs b pos
  if p >= b.size then return none
  let c := b[p]!
  if c == 0x22 then
    match readJsonString? b p with
    | some (_, next) => return some next
    | none => return none
  else if c == 0x7b || c == 0x5b then
    let openCh := c
    let closeCh : UInt8 := if c == 0x7b then 0x7d else 0x5d
    let mut depth := 1
    let mut q := p + 1
    let mut inStr := false
    while q < b.size && depth > 0 do
      let ch := b[q]!
      if inStr then
        if ch == 0x5c then
          q := q + 2
        else if ch == 0x22 then
          inStr := false
          q := q + 1
        else
          q := q + 1
      else
        if ch == 0x22 then
          inStr := true
          q := q + 1
        else if ch == openCh then
          depth := depth + 1
          q := q + 1
        else if ch == closeCh then
          depth := depth - 1
          q := q + 1
        else
          q := q + 1
    if depth == 0 then return some q else return none
  else
    let mut q := p
    while q < b.size do
      let ch := b[q]!
      if ch == 0x2c || ch == 0x7d || ch == 0x5d || ch == 0x20 || ch == 0x09 || ch == 0x0a || ch == 0x0d then
        break
      q := q + 1
    if q > p then return some q else return none

/-- Find the value slice start position (after `:`) for a top-level key inside a JSON object `obj`. -/
private def findTopLevelValueStart? (obj : ByteArray) (targetKey : String) : Option Nat := Id.run do
  let mut p := skipWs obj 0
  if p >= obj.size || obj[p]! != 0x7b then return none
  p := skipWs obj (p + 1)
  while p < obj.size do
    if obj[p]! == 0x7d then return none
    let some (key, afterKey) := readJsonString? obj p | return none
    let q := skipWs obj afterKey
    if q >= obj.size || obj[q]! != 0x3a then return none
    let valStart := skipWs obj (q + 1)
    if key == targetKey then return some valStart
    let some next := skipJsonValue obj valStart | return none
    p := skipWs obj next
    if p < obj.size && obj[p]! == 0x2c then
      p := skipWs obj (p + 1)
    else
      return none
  return none

def findJsonString? (obj : ByteArray) (key : String) : Option String := do
  let v ← findTopLevelValueStart? obj key
  let (s, _) ← readJsonString? obj v
  some s

def findJsonNat? (obj : ByteArray) (key : String) : Option Nat := Id.run do
  let some v := findTopLevelValueStart? obj key | return none
  let some stop := skipJsonValue obj v | return none
  if stop <= v then return none
  let mut acc := 0
  for i in [v:stop] do
    let c := obj[i]!
    if c < 0x30 || c > 0x39 then return none
    acc := acc * 10 + (c.toNat - 0x30)
  return some acc

def findJsonBool? (obj : ByteArray) (key : String) : Option Bool := do
  let v ← findTopLevelValueStart? obj key
  if v + 4 <= obj.size && obj.extract v (v + 4) == "true".toUTF8 then some true
  else if v + 5 <= obj.size && obj.extract v (v + 5) == "false".toUTF8 then some false
  else none

def findJsonObject? (obj : ByteArray) (key : String) : Option ByteArray := do
  let v ← findTopLevelValueStart? obj key
  if v >= obj.size || obj[v]! != 0x7b then none
  let stop ← skipJsonValue obj v
  some (obj.extract v stop)

def findJsonArray? (obj : ByteArray) (key : String) : Option ByteArray := do
  let v ← findTopLevelValueStart? obj key
  if v >= obj.size || obj[v]! != 0x5b then none
  let stop ← skipJsonValue obj v
  some (obj.extract v stop)

/-- Find the first JSON object inside array `arr` whose string field `fieldKey` equals `wantVal`. -/
def findArrayObjectByKey? (arr : ByteArray) (fieldKey wantVal : String) : Option String := Id.run do
  let mut p := skipWs arr 0
  if p >= arr.size || arr[p]! != 0x5b then return none
  p := skipWs arr (p + 1)
  while p < arr.size do
    if arr[p]! == 0x5d then return none
    let some stop := skipJsonValue arr p | return none
    let elem := arr.extract p stop
    if arr[p]! == 0x7b then
      if findJsonString? elem fieldKey == some wantVal then
        return some (bytesToAscii elem)
    p := skipWs arr stop
    if p < arr.size && arr[p]! == 0x2c then
      p := skipWs arr (p + 1)
    else
      break
  return none

/-- Extract a raw numeric token string (e.g. `29.4241` or `-112.074`) for `key`. -/
def findJsonNumberToken? (obj : ByteArray) (key : String) : Option String := Id.run do
  let some v := findTopLevelValueStart? obj key | return none
  let some stop := skipJsonValue obj v | return none
  if stop <= v then return none
  let tok := bytesToAscii (obj.extract v stop)
  return some tok

private def trimAsciiStr (s : String) : String := Id.run do
  let b := s.toUTF8
  let isWs (c : UInt8) : Bool := c == 0x20 || c == 0x09 || c == 0x0a || c == 0x0d
  let mut lo := 0
  let mut hi := b.size
  while lo < hi && isWs b[lo]! do lo := lo + 1
  while hi > lo && isWs b[hi - 1]! do hi := hi - 1
  return bytesToAscii (b.extract lo hi)

def asciiLowerStr (s : String) : String := Id.run do
  let b := s.toUTF8
  let mut out := ByteArray.emptyWithCapacity b.size
  for i in [0:b.size] do
    let c := b[i]!
    out := out.push (if c >= 0x41 && c <= 0x5a then c + 32 else c)
  return bytesToAscii out

private def dropStr (s : String) (n : Nat) : String :=
  let b := s.toUTF8
  bytesToAscii (b.extract (min n b.size) b.size)

/-- Format a JSON decimal number token to 6 fractional digits matching Rust `format!("{:.6}", f)`. -/
def formatDecimal6? (tok : String) : Option String := Id.run do
  let s := trimAsciiStr tok
  if s.isEmpty then return none
  let (neg, unsigned) :=
    if s.startsWith "-" then (true, dropStr s 1) else (false, s)
  if unsigned.isEmpty then return none
  let parts := unsigned.splitOn "."
  if parts.length > 2 then return none
  let intStr := parts[0]!
  let fracStr := if parts.length == 2 then parts[1]! else ""
  if intStr.isEmpty || !intStr.all Char.isDigit || !fracStr.all Char.isDigit then
    return none
  let intVal := intStr.toNat!
  let mut paddedFrac := fracStr
  while paddedFrac.length < 7 do
    paddedFrac := paddedFrac ++ "0"
  let fb := paddedFrac.toUTF8
  let frac6Str := bytesToAscii (fb.extract 0 6)
  let roundByte := fb[6]!
  let mut totalMicros := intVal * 1000000 + frac6Str.toNat!
  if roundByte >= 0x35 then
    totalMicros := totalMicros + 1
  let outInt := totalMicros / 1000000
  let outFrac := totalMicros % 1000000
  let fracDigits := natToString outFrac
  let fracPadded := String.ofList (List.replicate (6 - fracDigits.length) '0') ++ fracDigits
  let signStr := if neg && totalMicros > 0 then "-" else ""
  return some s!"{signStr}{natToString outInt}.{fracPadded}"

def isJsonNull? (obj : ByteArray) (key : String) : Bool :=
  match findTopLevelValueStart? obj key with
  | none => true
  | some v => v + 4 <= obj.size && obj.extract v (v + 4) == "null".toUTF8

/-- Verify an `AnchorEndorsement` JSON payload against a pinned operator root key and return
its canonical JSON string if valid and unexpired. -/
def verifyEndorsementJson
    (raw : ByteArray) (expectedAnchorId expectedAnchorPkHex pinnedRootPkHex : String) (nowUnixS : UInt64)
    (expectedAnchorPqPkHex : String := "") (pinnedRootPqPkHex : String := "") (requirePq : Bool := false) :
    Except String String := do
  let some netId := findJsonString? raw "network_id" | throw "missing network_id"
  let some aid := findJsonString? raw "anchor_id" | throw "missing anchor_id"
  let some apkHex := findJsonString? raw "anchor_public_key_hex" | throw "missing anchor_public_key_hex"
  let some latTok := findJsonNumberToken? raw "lat" | throw "missing lat"
  let some lonTok := findJsonNumberToken? raw "lon" | throw "missing lon"
  let some lat6 := formatDecimal6? latTok | throw "invalid lat"
  let some lon6 := formatDecimal6? lonTok | throw "invalid lon"
  let some issuedAt := findJsonNat? raw "issued_at_unix_s" | throw "missing issued_at_unix_s"
  let some expiresAt := findJsonNat? raw "expires_at_unix_s" | throw "missing expires_at_unix_s"
  let some rootPkHex := findJsonString? raw "root_public_key_hex" | throw "missing root_public_key_hex"
  let some rootSigHex := findJsonString? raw "root_signature_hex" | throw "missing root_signature_hex"

  let sigAlg ← match findJsonString? raw "sig_alg" with
    | none => pure "ed25519"
    | some "ed25519" => pure "ed25519"
    | some "ed25519+ml-dsa-65" => pure "ed25519+ml-dsa-65"
    | some other => throw s!"unsupported endorsement sig_alg '{other}'"

  if aid != expectedAnchorId then
    throw s!"endorsement anchor_id '{aid}' != '{expectedAnchorId}'"
  if asciiLowerStr apkHex != asciiLowerStr expectedAnchorPkHex then
    throw "endorsement anchor_public_key_hex != live key"
  if asciiLowerStr rootPkHex != asciiLowerStr pinnedRootPkHex then
    throw "endorsement root_public_key_hex != pinned root"
  if nowUnixS.toNat > expiresAt then
    throw "endorsement expired"

  let some rootPk := ofHex? rootPkHex | throw "bad root_public_key_hex"
  let some rootSig := ofHex? rootSigHex | throw "bad root_signature_hex"
  let msg := s!"POG-ANCHOR-ENDORSEMENT-V1\n{netId}\n{aid}\n{apkHex}\n{lat6}\n{lon6}\n{issuedAt}\n{expiresAt}\n"
  let digest := sha256 msg.toUTF8
  if !Curve25519.ed25519Verify rootPk digest rootSig then
    throw "endorsement root_signature_hex invalid"

  if sigAlg == "ed25519" then
    if requirePq || !pinnedRootPqPkHex.isEmpty then
      throw "classical ed25519 endorsement rejected when ed25519+ml-dsa-65 is required"
    if !isJsonNull? raw "root_pq_signature_hex" then
      throw "unexpected root_pq_signature_hex when sig_alg is ed25519"
    return "{"
      ++ "\"network_id\":\"" ++ jsonEscape netId ++ "\","
      ++ "\"anchor_id\":\"" ++ jsonEscape aid ++ "\","
      ++ "\"anchor_public_key_hex\":\"" ++ jsonEscape apkHex ++ "\","
      ++ "\"lat\":" ++ latTok ++ ","
      ++ "\"lon\":" ++ lonTok ++ ","
      ++ "\"issued_at_unix_s\":" ++ natToString issuedAt ++ ","
      ++ "\"expires_at_unix_s\":" ++ natToString expiresAt ++ ","
      ++ "\"root_public_key_hex\":\"" ++ jsonEscape rootPkHex ++ "\","
      ++ "\"root_signature_hex\":\"" ++ jsonEscape rootSigHex ++ "\""
      ++ "}"
  else
    let some anchorPqPkHex := findJsonString? raw "anchor_pq_public_key_hex"
      | throw "hybrid endorsement missing anchor_pq_public_key_hex"
    if !expectedAnchorPqPkHex.isEmpty && asciiLowerStr anchorPqPkHex != asciiLowerStr expectedAnchorPqPkHex then
      throw "endorsement anchor_pq_public_key_hex != live pq key"
    let some rootPqPkHex := findJsonString? raw "root_pq_public_key_hex"
      | throw "hybrid endorsement missing root_pq_public_key_hex"
    if !pinnedRootPqPkHex.isEmpty && asciiLowerStr rootPqPkHex != asciiLowerStr pinnedRootPqPkHex then
      throw "endorsement root_pq_public_key_hex != pinned pq root"
    let some rootPqSigHex := findJsonString? raw "root_pq_signature_hex"
      | throw "hybrid endorsement missing root_pq_signature_hex"
    let some rootPqPkBytes := ofHex? rootPqPkHex | throw "bad root_pq_public_key_hex"
    let some rootPqSigBytes := ofHex? rootPqSigHex | throw "bad root_pq_signature_hex"
    let pqDigest := sha256 ("POG-ANCHOR-ENDORSEMENT-PQ-V1\n".toUTF8
      ++ digest
      ++ (s!"ed25519+ml-dsa-65\n{asciiLowerStr anchorPqPkHex}\n{asciiLowerStr rootPqPkHex}\n").toUTF8)
    if !MlDsa65.verifyPog rootPqPkBytes pqDigest rootPqSigBytes then
      throw "endorsement root_pq_signature_hex invalid"
    return "{"
      ++ "\"network_id\":\"" ++ jsonEscape netId ++ "\","
      ++ "\"anchor_id\":\"" ++ jsonEscape aid ++ "\","
      ++ "\"sig_alg\":\"ed25519+ml-dsa-65\","
      ++ "\"anchor_public_key_hex\":\"" ++ jsonEscape apkHex ++ "\","
      ++ "\"anchor_pq_public_key_hex\":\"" ++ jsonEscape anchorPqPkHex ++ "\","
      ++ "\"lat\":" ++ latTok ++ ","
      ++ "\"lon\":" ++ lonTok ++ ","
      ++ "\"issued_at_unix_s\":" ++ natToString issuedAt ++ ","
      ++ "\"expires_at_unix_s\":" ++ natToString expiresAt ++ ","
      ++ "\"root_public_key_hex\":\"" ++ jsonEscape rootPkHex ++ "\","
      ++ "\"root_pq_public_key_hex\":\"" ++ jsonEscape rootPqPkHex ++ "\","
      ++ "\"root_signature_hex\":\"" ++ jsonEscape rootSigHex ++ "\","
      ++ "\"root_pq_signature_hex\":\"" ++ jsonEscape rootPqSigHex ++ "\""
      ++ "}"

structure Phase1RequestV2 where
  protocolVersion : UInt8
  targetAnchorId : String
  targetAnchorPkHex : String
  proverNonceHex : String
  proverQuote : ProverQuoteFields
  epochChallengeHex : String
  proverEphX25519Hex : String
  proverUdpPort : UInt16
  rounds : UInt16
  proverInitSigHex : String
  kemAlg : Option String := none
  sigAlg : Option String := none
  proverMlKem768EkHex : Option String := none
  proverPqPkHex : Option String := none
  proverInitPqSigHex : Option String := none

def parsePhase1Request? (line : ByteArray) (allowV2 : Bool := true) (allowV3 : Bool := true) :
    Except String Phase1RequestV2 := do
  let some ver := findJsonNat? line "protocol_version"
    | throw "missing protocol_version (v1 unsigned handshakes rejected)"
  if ver == phase1Version2.toNat then
    if !allowV2 then
      throw "classical Phase 1 v2 rejected when require_pq is enabled"
    if !isJsonNull? line "prover_ml_kem_768_ek_hex" || !isJsonNull? line "prover_pq_pk_hex" || !isJsonNull? line "prover_init_pq_sig_hex" then
      throw "v2 Phase1InitRequest must not carry v3 PQ fields"
  else if ver == phase1Version3.toNat then
    if !allowV3 then
      throw "unsupported protocol_version 3"
  else
    throw s!"unsupported protocol_version {ver}"

  let some targetAnchorId := findJsonString? line "target_anchor_id" | throw "missing target_anchor_id"
  let some targetAnchorPkHex := findJsonString? line "target_anchor_pk_hex" | throw "missing target_anchor_pk_hex"
  let some proverNonceHex := findJsonString? line "prover_nonce_hex" | throw "missing prover_nonce_hex"
  let some proverInitSigHex := findJsonString? line "prover_init_sig_hex" | throw "missing prover_init_sig_hex"
  let some pqObj := findJsonObject? line "prover_quote" | throw "missing prover_quote"
  let some vendor := findJsonString? pqObj "vendor" | throw "missing prover_quote.vendor"
  let some pkHex := findJsonString? pqObj "public_key_hex" | throw "missing prover_quote.public_key_hex"
  let some measHex := findJsonString? pqObj "workload_measurement_hex" | throw "missing prover_quote.workload_measurement_hex"
  let some rdHex := findJsonString? pqObj "report_data_hex" | throw "missing prover_quote.report_data_hex"
  let some nonceHex := findJsonString? pqObj "nonce_hex" | throw "missing prover_quote.nonce_hex"
  let some migDisabled := findJsonBool? pqObj "migration_disabled" | throw "missing prover_quote.migration_disabled"
  let some dbgDisabled := findJsonBool? pqObj "debug_disabled" | throw "missing prover_quote.debug_disabled"
  let some rawQuoteB64 := findJsonString? pqObj "raw_quote_b64" | throw "missing prover_quote.raw_quote_b64"
  let hasGpu := !isJsonNull? pqObj "gpu_binding"
  let hasWa := !isJsonNull? pqObj "workload_attestation"
  let some epochHex := findJsonString? line "epoch_challenge_hex" | throw "missing epoch_challenge_hex"
  let some ephHex := findJsonString? line "prover_ephemeral_x25519_hex" | throw "missing prover_ephemeral_x25519_hex"
  let some udpPort := findJsonNat? line "prover_udp_port" | throw "missing prover_udp_port"
  let some rounds := findJsonNat? line "rounds" | throw "missing rounds"

  let (kemAlg, sigAlg, ekHex, pqPkHex, pqSigHex) ←
    if ver == phase1Version3.toNat then
      let some ka := findJsonString? line "kem_alg" | throw "v3 missing kem_alg"
      let some sa := findJsonString? line "sig_alg" | throw "v3 missing sig_alg"
      if ka != "x25519+ml-kem-768" || sa != "ed25519+ml-dsa-65" then
        throw s!"unsupported v3 algorithms {ka}/{sa}"
      let some ek := findJsonString? line "prover_ml_kem_768_ek_hex" | throw "v3 missing prover_ml_kem_768_ek_hex"
      let some ppk := findJsonString? line "prover_pq_pk_hex" | throw "v3 missing prover_pq_pk_hex"
      let some psig := findJsonString? line "prover_init_pq_sig_hex" | throw "v3 missing prover_init_pq_sig_hex"
      pure (some ka, some sa, some ek, some ppk, some psig)
    else
      pure (none, none, none, none, none)

  return {
    protocolVersion := ver.toUInt8
    targetAnchorId
    targetAnchorPkHex
    proverNonceHex
    proverQuote := {
      vendor
      publicKeyHex := pkHex
      workloadMeasurementHex := measHex
      reportDataHex := rdHex
      nonceHex
      migrationDisabled := migDisabled
      debugDisabled := dbgDisabled
      hasGpuBinding := hasGpu
      hasWorkloadAttestation := hasWa
      rawQuoteB64
    }
    epochChallengeHex := epochHex
    proverEphX25519Hex := ephHex
    proverUdpPort := udpPort.toUInt16
    rounds := rounds.toUInt16
    proverInitSigHex
    kemAlg
    sigAlg
    proverMlKem768EkHex := ekHex
    proverPqPkHex := pqPkHex
    proverInitPqSigHex := pqSigHex
  }

def parsePhase1RequestV2? (line : ByteArray) : Except String Phase1RequestV2 :=
  parsePhase1Request? line true false

structure Phase1Confirm where
  protocolVersion : UInt8
  sessionId : UInt64
  proverConfirmMacHex : String

def parsePhase1Confirm? (line : ByteArray) : Option Phase1Confirm := do
  let ver ← findJsonNat? line "protocol_version"
  let sid ← findJsonNat? line "session_id"
  let macHex ← findJsonString? line "prover_confirm_mac_hex"
  some {
    protocolVersion := ver.toUInt8
    sessionId := sid.toUInt64
    proverConfirmMacHex := macHex
  }

structure AzureHclVtpmJson where
  hclReportB64 : String
  vtpmQuoteB64 : String
  vtpmQuoteSigB64 : String
  pcrValues : Array (Nat × String)
  akPubJwkJson : String

structure TeeQuoteJson where
  vendor : String := "IntelTdx"
  publicKeyHex : String
  workloadMeasurementHex : String
  reportDataHex : String
  nonceHex : String
  migrationDisabled : Bool
  debugDisabled : Bool
  secureTscEnabled : Bool := true
  rawQuoteB64 : String
  vendorCertChainPem : Array String := #[]
  workloadAttestation : Option AzureHclVtpmJson := none
  generatedAtUnixS : UInt64

private def encodeStringArray (xs : Array String) : String := Id.run do
  let mut s := "["
  for i in [0:xs.size] do
    if i > 0 then s := s ++ ","
    s := s ++ "\"" ++ jsonEscape xs[i]! ++ "\""
  return s ++ "]"

private def encodeAzureHclVtpmJson (wa : AzureHclVtpmJson) : String := Id.run do
  let mut pcrs := "{"
  for i in [0:wa.pcrValues.size] do
    if i > 0 then pcrs := pcrs ++ ","
    let (idx, hexVal) := wa.pcrValues[i]!
    pcrs := pcrs ++ "\"" ++ natToString idx ++ "\":\"" ++ jsonEscape hexVal ++ "\""
  pcrs := pcrs ++ "}"
  return "{"
    ++ "\"kind\":\"AzureCvmHclVtpm\","
    ++ "\"hcl_report_b64\":\"" ++ jsonEscape wa.hclReportB64 ++ "\","
    ++ "\"vtpm_quote_b64\":\"" ++ jsonEscape wa.vtpmQuoteB64 ++ "\","
    ++ "\"vtpm_quote_sig_b64\":\"" ++ jsonEscape wa.vtpmQuoteSigB64 ++ "\","
    ++ "\"pcr_values\":" ++ pcrs ++ ","
    ++ "\"ak_pub_jwk_json\":\"" ++ jsonEscape wa.akPubJwkJson ++ "\""
    ++ "}"

def encodeTeeQuoteJson (q : TeeQuoteJson) : String :=
  let waPart := match q.workloadAttestation with
    | none => ""
    | some wa => "\"workload_attestation\":" ++ encodeAzureHclVtpmJson wa ++ ","
  "{"
    ++ "\"vendor\":\"" ++ jsonEscape q.vendor ++ "\","
    ++ "\"public_key_hex\":\"" ++ jsonEscape q.publicKeyHex ++ "\","
    ++ "\"workload_measurement_hex\":\"" ++ jsonEscape q.workloadMeasurementHex ++ "\","
    ++ "\"report_data_hex\":\"" ++ jsonEscape q.reportDataHex ++ "\","
    ++ "\"nonce_hex\":\"" ++ jsonEscape q.nonceHex ++ "\","
    ++ "\"migration_disabled\":" ++ (if q.migrationDisabled then "true" else "false") ++ ","
    ++ "\"debug_disabled\":" ++ (if q.debugDisabled then "true" else "false") ++ ","
    ++ "\"secure_tsc_enabled\":" ++ (if q.secureTscEnabled then "true" else "false") ++ ","
    ++ "\"gpu_binding\":null,"
    ++ "\"raw_quote_b64\":\"" ++ jsonEscape q.rawQuoteB64 ++ "\","
    ++ "\"vendor_cert_chain_pem\":" ++ encodeStringArray q.vendorCertChainPem ++ ","
    ++ waPart
    ++ "\"generated_at_unix_s\":" ++ u64ToString q.generatedAtUnixS
    ++ "}"

private def encodeNatArray (xs : Array Nat) : String := Id.run do
  let mut s := "["
  for i in [0:xs.size] do
    if i > 0 then s := s ++ ","
    s := s ++ natToString xs[i]!
  return s ++ "]"

def encodeInfoJson (anchorId cloudProvider publicKeyHex bootstrapNonce : String)
    (udpPort : UInt16) (quote : TeeQuoteJson) (endorsementJson : Option String := none)
    (pqPublicKeyHex : String := "") (supportedVersions : Array Nat := #[2]) : String :=
  let unikernelName :=
    if cloudProvider == "azure" then "cluck-silo-os-azure-lean4"
    else "cluck-silo-os-tdx-lean4"
  let endorsVal := endorsementJson.getD "null"
  let pqPart :=
    if pqPublicKeyHex.isEmpty then ""
    else "\"pq_public_key_hex\":\"" ++ jsonEscape pqPublicKeyHex ++ "\","
  "{"
    ++ "\"anchor_id\":\"" ++ jsonEscape anchorId ++ "\","
    ++ "\"cloud_provider\":\"" ++ jsonEscape cloudProvider ++ "\","
    ++ "\"tee_vendor\":\"" ++ jsonEscape quote.vendor ++ "\","
    ++ "\"hardware_tee_device\":true,"
    ++ "\"ephemeral_key_in_ram\":true,"
    ++ "\"public_key_hex\":\"" ++ jsonEscape publicKeyHex ++ "\","
    ++ pqPart
    ++ "\"supported_protocol_versions\":" ++ encodeNatArray supportedVersions ++ ","
    ++ "\"bootstrap_nonce\":\"" ++ jsonEscape bootstrapNonce ++ "\","
    ++ "\"tee_quote\":" ++ encodeTeeQuoteJson quote ++ ","
    ++ "\"operator_endorsement\":" ++ endorsVal ++ ","
    ++ "\"udp_port_range\":[" ++ u16ToString udpPort ++ "," ++ u16ToString udpPort ++ "],"
    ++ "\"hardened\":true,"
    ++ "\"unikernel\":\"" ++ unikernelName ++ "\""
    ++ "}"

def encodeAttestJson (anchorId cloudProvider publicKeyHex callerNonceHex popSigHex : String)
    (quote : TeeQuoteJson) (endorsementJson : Option String := none)
    (pqPublicKeyHex : String := "") (popPqSigHex : String := "")
    (supportedVersions : Array Nat := #[2]) : String :=
  let endorsVal := endorsementJson.getD "null"
  let pqPkPart :=
    if pqPublicKeyHex.isEmpty then ""
    else "\"pq_public_key_hex\":\"" ++ jsonEscape pqPublicKeyHex ++ "\","
  let pqPopPart :=
    if popPqSigHex.isEmpty then ""
    else "\"proof_of_possession_pq_sig_hex\":\"" ++ jsonEscape popPqSigHex ++ "\","
  "{"
    ++ "\"anchor_id\":\"" ++ jsonEscape anchorId ++ "\","
    ++ "\"cloud_provider\":\"" ++ jsonEscape cloudProvider ++ "\","
    ++ "\"tee_vendor\":\"" ++ jsonEscape quote.vendor ++ "\","
    ++ "\"hardware_tee_device\":true,"
    ++ "\"ephemeral_key_in_ram\":true,"
    ++ "\"fresh_caller_nonce\":true,"
    ++ "\"caller_nonce_hex\":\"" ++ jsonEscape callerNonceHex ++ "\","
    ++ "\"public_key_hex\":\"" ++ jsonEscape publicKeyHex ++ "\","
    ++ pqPkPart
    ++ "\"supported_protocol_versions\":" ++ encodeNatArray supportedVersions ++ ","
    ++ "\"proof_of_possession_sig_hex\":\"" ++ jsonEscape popSigHex ++ "\","
    ++ pqPopPart
    ++ "\"tee_quote\":" ++ encodeTeeQuoteJson quote ++ ","
    ++ "\"operator_endorsement\":" ++ endorsVal ++ ","
    ++ "\"hardened\":true"
    ++ "}"

def encodePhase1ResponseV2Json (sessionId : UInt64) (anchorId anchorNonceHex : String)
    (anchorQuote : TeeQuoteJson) (anchorEphHex returnCookieHex : String) (anchorUdpPort negotiatedRounds : UInt16)
    (anchorRespSigHex anchorConfirmMacHex : String) : String :=
  "{"
    ++ "\"protocol_version\":2,"
    ++ "\"session_id\":" ++ u64ToString sessionId ++ ","
    ++ "\"anchor_id\":\"" ++ jsonEscape anchorId ++ "\","
    ++ "\"anchor_nonce_hex\":\"" ++ jsonEscape anchorNonceHex ++ "\","
    ++ "\"anchor_quote\":" ++ encodeTeeQuoteJson anchorQuote ++ ","
    ++ "\"anchor_ephemeral_x25519_hex\":\"" ++ jsonEscape anchorEphHex ++ "\","
    ++ "\"return_cookie_hex\":\"" ++ jsonEscape returnCookieHex ++ "\","
    ++ "\"anchor_udp_port\":" ++ u16ToString anchorUdpPort ++ ","
    ++ "\"negotiated_rounds\":" ++ u16ToString negotiatedRounds ++ ","
    ++ "\"anchor_resp_sig_hex\":\"" ++ jsonEscape anchorRespSigHex ++ "\","
    ++ "\"anchor_confirm_mac_hex\":\"" ++ jsonEscape anchorConfirmMacHex ++ "\""
    ++ "}"

def encodePhase1ResponseV3Json (sessionId : UInt64) (anchorId anchorNonceHex : String)
    (anchorQuote : TeeQuoteJson) (anchorEphHex returnCookieHex : String) (anchorUdpPort negotiatedRounds : UInt16)
    (anchorRespSigHex anchorConfirmMacHex anchorMlKemCtHex anchorPqPkHex anchorRespPqSigHex : String) : String :=
  "{"
    ++ "\"protocol_version\":3,"
    ++ "\"session_id\":" ++ u64ToString sessionId ++ ","
    ++ "\"anchor_id\":\"" ++ jsonEscape anchorId ++ "\","
    ++ "\"anchor_nonce_hex\":\"" ++ jsonEscape anchorNonceHex ++ "\","
    ++ "\"anchor_quote\":" ++ encodeTeeQuoteJson anchorQuote ++ ","
    ++ "\"anchor_ephemeral_x25519_hex\":\"" ++ jsonEscape anchorEphHex ++ "\","
    ++ "\"return_cookie_hex\":\"" ++ jsonEscape returnCookieHex ++ "\","
    ++ "\"anchor_udp_port\":" ++ u16ToString anchorUdpPort ++ ","
    ++ "\"negotiated_rounds\":" ++ u16ToString negotiatedRounds ++ ","
    ++ "\"anchor_resp_sig_hex\":\"" ++ jsonEscape anchorRespSigHex ++ "\","
    ++ "\"anchor_confirm_mac_hex\":\"" ++ jsonEscape anchorConfirmMacHex ++ "\","
    ++ "\"kem_alg\":\"x25519+ml-kem-768\","
    ++ "\"sig_alg\":\"ed25519+ml-dsa-65\","
    ++ "\"anchor_ml_kem_768_ct_hex\":\"" ++ jsonEscape anchorMlKemCtHex ++ "\","
    ++ "\"anchor_pq_pk_hex\":\"" ++ jsonEscape anchorPqPkHex ++ "\","
    ++ "\"anchor_resp_pq_sig_hex\":\"" ++ jsonEscape anchorRespPqSigHex ++ "\""
    ++ "}"

def encodeAnchorReceiptJson
    (anchorId cloudProvider proverPkHex workloadMeasurementHex epochChallengeHex proverObservedIp : String)
    (rttMinUs rttP50Us : UInt64) (samples : Array UInt64)
    (measuredAtUnixS : UInt64) (sigHex : String) : String := Id.run do
  let mut arr := "["
  for i in [0:samples.size] do
    if i > 0 then arr := arr ++ ","
    arr := arr ++ u64ToString samples[i]!
  arr := arr ++ "]"
  return "{"
    ++ "\"anchor_id\":\"" ++ jsonEscape anchorId ++ "\","
    ++ "\"cloud_provider\":\"" ++ jsonEscape cloudProvider ++ "\","
    ++ "\"prover_pk_hex\":\"" ++ jsonEscape proverPkHex ++ "\","
    ++ "\"workload_measurement_hex\":\"" ++ jsonEscape workloadMeasurementHex ++ "\","
    ++ "\"epoch_challenge_hex\":\"" ++ jsonEscape epochChallengeHex ++ "\","
    ++ "\"prover_observed_ip\":\"" ++ jsonEscape proverObservedIp ++ "\","
    ++ "\"rtt_min_us\":" ++ u64ToString rttMinUs ++ ","
    ++ "\"rtt_p50_us\":" ++ u64ToString rttP50Us ++ ","
    ++ "\"rtt_samples_us\":" ++ arr ++ ","
    ++ "\"measured_at_unix_s\":" ++ u64ToString measuredAtUnixS ++ ","
    ++ "\"anchor_signature_hex\":\"" ++ jsonEscape sigHex ++ "\""
    ++ "}"

def encodeAnchorReceiptHybridJson
    (anchorId cloudProvider proverPkHex workloadMeasurementHex epochChallengeHex proverObservedIp : String)
    (rttMinUs rttP50Us : UInt64) (samples : Array UInt64)
    (measuredAtUnixS : UInt64) (edSigHex pqSigHex : String) : String := Id.run do
  let mut arr := "["
  for i in [0:samples.size] do
    if i > 0 then arr := arr ++ ","
    arr := arr ++ u64ToString samples[i]!
  arr := arr ++ "]"
  return "{"
    ++ "\"anchor_id\":\"" ++ jsonEscape anchorId ++ "\","
    ++ "\"cloud_provider\":\"" ++ jsonEscape cloudProvider ++ "\","
    ++ "\"prover_pk_hex\":\"" ++ jsonEscape proverPkHex ++ "\","
    ++ "\"workload_measurement_hex\":\"" ++ jsonEscape workloadMeasurementHex ++ "\","
    ++ "\"epoch_challenge_hex\":\"" ++ jsonEscape epochChallengeHex ++ "\","
    ++ "\"prover_observed_ip\":\"" ++ jsonEscape proverObservedIp ++ "\","
    ++ "\"rtt_min_us\":" ++ u64ToString rttMinUs ++ ","
    ++ "\"rtt_p50_us\":" ++ u64ToString rttP50Us ++ ","
    ++ "\"rtt_samples_us\":" ++ arr ++ ","
    ++ "\"measured_at_unix_s\":" ++ u64ToString measuredAtUnixS ++ ","
    ++ "\"sig_alg\":\"ed25519+ml-dsa-65\","
    ++ "\"kem_alg\":\"x25519+ml-kem-768\","
    ++ "\"anchor_signature_hex\":\"" ++ jsonEscape edSigHex ++ "\","
    ++ "\"anchor_pq_signature_hex\":\"" ++ jsonEscape pqSigHex ++ "\""
    ++ "}"

end PogTdx.Json
