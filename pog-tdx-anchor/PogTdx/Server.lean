import Kernel.Efi
import Kernel.Hw
import Kernel.Quote
import Kernel.Net.Internet
import Kernel.Net.Tcp
import Kernel.Net.Fragment
import Kernel.Net.Wire
import PogTdx.Crypto.Hex
import PogTdx.Crypto.Curve25519
import PogTdx.Crypto.MlKem768
import PogTdx.Crypto.MlDsa65
import PogTdx.Protocol
import PogTdx.Json
import PogTdx.TdxQuote

/-! # Pure Lean 4 Zero-Linux Intel TDX PoG Anchor Server

Runs directly on Ethernet (`Kernel.Net.Wire` / `Kernel.Efi`) + `Kernel.Net.{Internet,Fragment,Tcp}`:
- TCP `7443`: PoG Phase 1 (`Phase1InitRequest` -> hardware TDX quote + X25519 `Phase1InitResponse` -> `AnchorReceipt`)
- UDP `40000`: PoG Phase 2 (`POGP` NAT punch -> `M` timed `POG1` challenges/responses with `Hw.ticks`)
- TCP `7445`: HTTP/1.1 (`/health`, `/ping` 204 CORS + `Timing-Allow-Origin`, 60s-cached `/info`)
Zero Linux OS, zero parent relay, zero Caddy. -/

namespace PogTdx.Server

open Kernel Kernel.Net
open PogTdx.Crypto
open PogTdx.Protocol
open PogTdx.Json

def pogTcpPort : UInt16 := 7443
def httpTcpPort : UInt16 := 7445
def pogUdpPort : UInt16 := 40000

def maxPogClients : Nat := 20
def maxHttpClients : Nat := 20
def maxLineBytes : Nat := 65536
def maxHttpBytes : Nat := 28672
def phase1ReadTimeoutMs : Nat := 4000
def sessionTotalTimeoutMs : Nat := 12000
def httpReadTimeoutMs : Nat := 5000
def infoCacheTtlMs : Nat := 60000

structure AnchorConfig where
  anchorId : String
  cloudProvider : String := "tdx-bare"
  attestMode : AttestMode := .nativeTdx
  gatewayIp : ByteArray := ⟨#[10, 0, 2, 1]⟩
  allowDevProver : Bool := false
  requirePq : Bool := false
  pinnedRootPkHex : String := ""
  pinnedRootPqPkHex : String := ""
  ed25519Seed32 : ByteArray
  ed25519Pk32 : ByteArray
  mlDsaPk1952 : ByteArray
  mlDsaSk4032 : ByteArray
  cookieSecret32 : ByteArray
  bootUnixS : UInt64
  bootMillis : UInt64
  bootTicks : UInt64
  ticksPerSec : UInt64
  quoteAt : UInt64
  azureBoot : Option AzureBootState := none

def currentUnixS (cfg : AnchorConfig) (nowMs : UInt64) : UInt64 :=
  let elapsedS := if nowMs >= cfg.bootMillis then (nowMs - cfg.bootMillis) / 1000 else 0
  cfg.bootUnixS + elapsedS

def ticksToUs (env : AnchorConfig) (deltaTicks : UInt64) : UInt64 :=
  if env.ticksPerSec == 0 then 1 else
  let us := (deltaTicks.toNat * 1000000) / env.ticksPerSec.toNat
  (max 1 us).toUInt64

def formatIpv4 (ip : ByteArray) : String :=
  if ip.size == 4 then
    s!"{ip[0]!.toNat}.{ip[1]!.toNat}.{ip[2]!.toNat}.{ip[3]!.toNat}"
  else
    toHex ip

structure ActiveSession where
  tcpKey : Tcp.Key
  sessionId : UInt64
  protocolVersion : UInt8 := phase1Version2
  isV3 : Bool := false
  sessionKey32 : ByteArray
  proverConfirmMac : ByteArray
  cookie8 : ByteArray
  epochBytes : ByteArray
  epochChallengeHex : String
  proverPkHex : String
  workloadMeasurementHex : String
  proverObservedIp : String
  totalRounds : UInt16
  confirmed : Bool := false
  startedMeasuring : Bool := false
  udpPeer : Option Internet.Peer := none
  udpPort : UInt16 := 0
  round : UInt16 := 0
  nonce32 : ByteArray := .empty
  t0Ticks : UInt64 := 0
  samplesUs : Array UInt64 := #[]
  deriving Inhabited

structure PogClient where
  key : Tcp.Key
  openedAtMs : Nat
  buf : ByteArray := .empty
  phase1Done : Bool := false
  confirmed : Bool := false
  sessionId : Option UInt64 := none
  deriving Inhabited

structure HttpClient where
  key : Tcp.Key
  openedAtMs : Nat
  buf : ByteArray := .empty
  deriving Inhabited

structure CachedInfo where
  generatedAtMs : Nat
  jsonBytes : ByteArray

structure State where
  env : AnchorConfig
  netCfg : Internet.Config
  card : Option Wire.Own := none
  gatewayMac : Option ByteArray := none
  pendingFrames : Array ByteArray := #[]
  txQueue : Array ByteArray := #[]
  fragments : Fragment.Cache := {}
  nextIpId : UInt32 := 0
  tcpPog : Tcp.Endpoint := { listenPort := pogTcpPort }
  tcpHttp : Tcp.Endpoint := { listenPort := httpTcpPort }
  pogClients : Array PogClient := #[]
  httpClients : Array HttpClient := #[]
  sessions : Array ActiveSession := #[]
  infoCache : Option CachedInfo := none
  operatorEndorsementJson : Option String := none
  lastTickMs : Nat := 0
  lastMendMs : Nat := 0

private def queueFrame (s : State) (f : ByteArray) : State :=
  { s with txQueue := s.txQueue.push f }

private def flushTx (s : State) : IO State := do
  if s.txQueue.isEmpty then return s
  match s.card with
  | some own =>
    let own' ← Wire.sendAll own s.txQueue
    return { s with card := some own', txQueue := #[] }
  | none =>
    for f in s.txQueue do Efi.send f
    return { s with txQueue := #[] }

private def freshWord : IO UInt32 := do
  let r ← Platform.random 4
  if r.size < 4 then return 1
  return (r[0]!.toUInt32 <<< 24) ||| (r[1]!.toUInt32 <<< 16) ||| (r[2]!.toUInt32 <<< 8) ||| r[3]!.toUInt32

private def emitTcpEvents (s : State) (events : Array Tcp.Event) : State := Id.run do
  let mut st := s
  for ev in events do
    match ev with
    | .emit peer seg =>
      if let some f := Internet.tcpFrame st.netCfg peer seg then
        st := queueFrame st f
    | _ => pure ()
  return st

private def removePogClient (s : State) (key : Tcp.Key) : State :=
  let removed := s.pogClients.find? (·.key == key)
  let pogClients := s.pogClients.filter (·.key != key)
  let sessions := match removed >>= (·.sessionId) with
    | some sid => s.sessions.filter (·.sessionId != sid)
    | none => s.sessions
  { s with pogClients, sessions }

private def removeHttpClient (s : State) (key : Tcp.Key) : State :=
  { s with httpClients := s.httpClients.filter (·.key != key) }

private def closePog (now : Nat) (s : State) (key : Tcp.Key) : State :=
  let (tcpPog, evs) := s.tcpPog.close now key
  emitTcpEvents { (removePogClient s key) with tcpPog } evs

private def abortPog (s : State) (key : Tcp.Key) : State :=
  let (tcpPog, evs) := s.tcpPog.abort key
  emitTcpEvents { (removePogClient s key) with tcpPog } evs

private def closeHttp (now : Nat) (s : State) (key : Tcp.Key) : State :=
  let (tcpHttp, evs) := s.tcpHttp.close now key
  emitTcpEvents { (removeHttpClient s key) with tcpHttp } evs

private def abortHttp (s : State) (key : Tcp.Key) : State :=
  let (tcpHttp, evs) := s.tcpHttp.abort key
  emitTcpEvents { (removeHttpClient s key) with tcpHttp } evs

private def sendPogAndClose (now : Nat) (s : State) (key : Tcp.Key) (msg : String) : State :=
  let bytes := (msg ++ "\n").toUTF8
  let (tcpPog, ev1) := s.tcpPog.send now key bytes
  let st := emitTcpEvents { s with tcpPog } ev1
  let (tcpPog, ev2) := st.tcpPog.close now key
  emitTcpEvents { (removePogClient st key) with tcpPog } ev2

private def findNewline (b : ByteArray) : Option Nat := Id.run do
  for i in [0:b.size] do
    if b[i]! == 0x0a then return some i
  return none

private def findHttpEnd (b : ByteArray) : Option Nat := Id.run do
  if b.size < 4 then return none
  for i in [0:b.size - 3] do
    if b[i]! == 0x0d && b[i + 1]! == 0x0a && b[i + 2]! == 0x0d && b[i + 3]! == 0x0a then
      return some (i + 4)
  return none

private def generateQuote (s : State) (nonce : ByteArray) (nowUnix : UInt64) :
    IO (State × Except String TeeQuoteJson) := do
  match s.env.attestMode with
  | .nativeTdx =>
    let res ← attestTdx s.env.quoteAt s.env.ed25519Pk32 nonce nowUnix
    return (s, res)
  | .azureSnp | .azureTdx =>
    match s.env.azureBoot with
    | none => return (s, .error "Azure boot attestation state uninitialized")
    | some boot =>
      let res ← attestAzureBoot boot s.env.ed25519Pk32 nonce nowUnix
      return (s, res)

private def getCachedInfo (s : State) (nowMs : Nat) : IO (State × Except String ByteArray) := do
  if let some c := s.infoCache then
    if nowMs < c.generatedAtMs + infoCacheTtlMs then
      return (s, .ok c.jsonBytes)
  let nowUnix := currentUnixS s.env nowMs.toUInt64
  let bucket := nowUnix.toNat / 60
  let nonce := "anchor-bootstrap-" ++ natToString bucket
  let (s, qRes) ← generateQuote s nonce.toUTF8 nowUnix
  match qRes with
  | .error why => return (s, .error why)
  | .ok quote =>
    let versions : Array Nat := if s.env.requirePq then #[3] else #[2, 3]
    let payload := (encodeInfoJson s.env.anchorId s.env.cloudProvider
      (toHex s.env.ed25519Pk32) nonce pogUdpPort quote s.operatorEndorsementJson
      (toHex s.env.mlDsaPk1952) versions).toUTF8
    return ({ s with infoCache := some { generatedAtMs := nowMs, jsonBytes := payload } }, .ok payload)

private def httpResponse (status : String) (contentType : String) (extraHeaders : String)
    (body : ByteArray) : ByteArray :=
  let hdr := "HTTP/1.1 " ++ status ++ "\r\n"
    ++ "Access-Control-Allow-Origin: *\r\n"
    ++ "Timing-Allow-Origin: *\r\n"
    ++ extraHeaders
    ++ (if contentType.isEmpty then "" else "Content-Type: " ++ contentType ++ "\r\n")
    ++ "Content-Length: " ++ natToString body.size ++ "\r\n"
    ++ "Connection: close\r\n\r\n"
  hdr.toUTF8 ++ body

private def extractMethodAndPath (hdr : ByteArray) : String × String := Id.run do
  let mut sp1 := none
  let mut sp2 := none
  for i in [0:hdr.size] do
    let c := hdr[i]!
    if c == 0x0d || c == 0x0a then break
    if c == 0x20 then
      if sp1.isNone then sp1 := some i
      else if sp2.isNone then
        sp2 := some i
        break
  match sp1, sp2 with
  | some a, some b =>
    let meth := bytesToAscii (hdr.extract 0 a)
    let path := if b > a + 1 then bytesToAscii (hdr.extract (a + 1) b) else "/"
    (meth, path)
  | _, _ => ("", "")

private def parseHttpContentLength (hdr : ByteArray) : Nat := Id.run do
  let key := "content-length:".toUTF8
  let lower (c : UInt8) : UInt8 := if c >= 0x41 && c <= 0x5a then c + 32 else c
  if hdr.size < key.size then return 0
  for i in [0:hdr.size - key.size] do
    let mut matched := true
    for j in [0:key.size] do
      if lower hdr[i + j]! != key[j]! then
        matched := false
        break
    if matched then
      let mut p := i + key.size
      while p < hdr.size && (hdr[p]! == 0x20 || hdr[p]! == 0x09) do p := p + 1
      let mut acc : Nat := 0
      while p < hdr.size && hdr[p]! >= 0x30 && hdr[p]! <= 0x39 do
        acc := acc * 10 + (hdr[p]!.toNat - 0x30)
        p := p + 1
      return acc
  return 0

private def extractQueryParam (query key : String) : Option String := Id.run do
  let prefix_ := key ++ "="
  for part in query.splitOn "&" do
    if part.startsWith prefix_ then
      let b := part.toUTF8
      return some (bytesToAscii (b.extract prefix_.length b.size))
  return none

private def handleHttpData (s : State) (nowMs : Nat) (key : Tcp.Key) (bytes : ByteArray) : IO State := do
  let some idx := s.httpClients.findIdx? (·.key == key) | return s
  let c := s.httpClients[idx]!
  let buf := c.buf ++ bytes
  if buf.size > maxHttpBytes then
    return abortHttp s key
  let s := { s with httpClients := s.httpClients.set! idx { c with buf } }
  let some endPos := findHttpEnd buf | return s
  let hdr := buf.extract 0 endPos
  let (meth, rawPath) := extractMethodAndPath hdr
  let contentLen := parseHttpContentLength hdr
  if contentLen > maxHttpBytes then
    return abortHttp s key
  if buf.size < endPos + contentLen then
    return s
  let body := buf.extract endPos (endPos + contentLen)
  let (basePath, queryStr) := match rawPath.splitOn "?" with
    | [p, q] => (p, q)
    | _ => (rawPath, "")
  let (s, resp) ←
    if meth == "GET" && basePath == "/health" then
      pure (s, httpResponse "200 OK" "application/json" "" "{\"status\":\"ok\"}".toUTF8)
    else if meth == "GET" && basePath == "/ping" then
      pure (s, httpResponse "204 No Content" "" "Cache-Control: no-store\r\n" .empty)
    else if meth == "GET" && basePath == "/info" then
      let (s', res) ← getCachedInfo s nowMs
      match res with
      | .ok infoBody => pure (s', httpResponse "200 OK" "application/json" "" infoBody)
      | .error why => do
        Platform.write s!"pog-tdx: /info attest error: {why}\n".toUTF8
        pure (s', httpResponse "503 Service Unavailable" "text/plain" "" ("unavailable: " ++ why).toUTF8)
    else if meth == "GET" && basePath == "/attest" then
      match extractQueryParam queryStr "nonce" with
      | none =>
        pure (s, httpResponse "400 Bad Request" "application/json" "" "{\"error\":\"missing nonce parameter\"}".toUTF8)
      | some rawNonceHex =>
        let trimmed := asciiLowerStr rawNonceHex
        if trimmed.length < 32 || trimmed.length > 128 || trimmed.length % 2 != 0 then
          pure (s, httpResponse "400 Bad Request" "application/json" "" "{\"error\":\"nonce must be 32..=128 even hex chars\"}".toUTF8)
        else
          match ofHex? trimmed with
          | none =>
            pure (s, httpResponse "400 Bad Request" "application/json" "" "{\"error\":\"invalid hex nonce\"}".toUTF8)
          | some nonceBytes =>
            let normNonceHex := toHex nonceBytes
            let nowUnix := currentUnixS s.env nowMs.toUInt64
            let (s', qRes) ← generateQuote s nonceBytes nowUnix
            match qRes with
            | .error why =>
              pure (s', httpResponse "500 Internal Server Error" "application/json" "" ("{\"error\":\"" ++ jsonEscape why ++ "\"}").toUTF8)
            | .ok quote =>
              let popMsg := attestPopMessage s'.env.anchorId normNonceHex quote.workloadMeasurementHex
              let popSig := Curve25519.ed25519Sign s'.env.ed25519Seed32 popMsg
              let dsaRand ← Platform.random 32
              if dsaRand.size != 32 then
                pure (s', httpResponse "500 Internal Server Error" "application/json" "" "{\"error\":\"rng failed\"}".toUTF8)
              else
                match MlDsa65.signPog s'.env.mlDsaSk4032 popMsg dsaRand with
                | .error why =>
                  pure (s', httpResponse "500 Internal Server Error" "application/json" "" ("{\"error\":\"" ++ jsonEscape why ++ "\"}").toUTF8)
                | .ok popPqSig =>
                  let versions : Array Nat := if s'.env.requirePq then #[3] else #[2, 3]
                  let attestJson := encodeAttestJson s'.env.anchorId s'.env.cloudProvider
                    (toHex s'.env.ed25519Pk32) normNonceHex (toHex popSig) quote s'.operatorEndorsementJson
                    (toHex s'.env.mlDsaPk1952) (toHex popPqSig) versions
                  pure (s', httpResponse "200 OK" "application/json" "" attestJson.toUTF8)
    else if meth == "POST" && basePath == "/endorsement" then
      if s.env.pinnedRootPkHex.isEmpty then
        pure (s, httpResponse "403 Forbidden" "application/json" "" "{\"error\":\"pinned root key not configured\"}".toUTF8)
      else
        let nowUnix := currentUnixS s.env nowMs.toUInt64
        match verifyEndorsementJson body s.env.anchorId (toHex s.env.ed25519Pk32) s.env.pinnedRootPkHex nowUnix
            (toHex s.env.mlDsaPk1952) s.env.pinnedRootPqPkHex s.env.requirePq with
        | .error why =>
          pure (s, httpResponse "400 Bad Request" "application/json" "" ("{\"error\":\"" ++ jsonEscape why ++ "\"}").toUTF8)
        | .ok cleanJson =>
          pure ({ s with operatorEndorsementJson := some cleanJson, infoCache := none },
            httpResponse "200 OK" "application/json" "" "{\"status\":\"accepted\"}".toUTF8)
    else
      pure (s, httpResponse "404 Not Found" "text/plain" "" "not found".toUTF8)
  let (tcpHttp, ev1) := s.tcpHttp.send nowMs key resp
  let s := emitTcpEvents { s with tcpHttp } ev1
  return closeHttp nowMs s key

private def handlePogData (s : State) (nowMs : Nat) (key : Tcp.Key) (bytes : ByteArray) : IO State := do
  let some idx := s.pogClients.findIdx? (·.key == key) | return s
  let c := s.pogClients[idx]!
  let buf := c.buf ++ bytes
  if buf.size > maxLineBytes then
    return abortPog s key
  let s := { s with pogClients := s.pogClients.set! idx { c with buf } }
  let some nlPos := findNewline buf | return s
  let line := buf.extract 0 nlPos
  let rest := buf.extract (nlPos + 1) buf.size
  let s := { s with pogClients := s.pogClients.set! idx { c with buf := rest } }

  if c.phase1Done then
    if !c.confirmed then
      let some conf := parsePhase1Confirm? line
        | return sendPogAndClose nowMs s key "{\"error\":\"malformed Phase1Confirm\"}"
      let some sid := c.sessionId
        | return sendPogAndClose nowMs s key "{\"error\":\"missing session\"}"
      let some sIdx := s.sessions.findIdx? (·.sessionId == sid)
        | return sendPogAndClose nowMs s key "{\"error\":\"session not found\"}"
      let sess := s.sessions[sIdx]!
      if conf.protocolVersion != sess.protocolVersion then
        return sendPogAndClose nowMs s key "{\"error\":\"Phase1Confirm protocol_version mismatch\"}"
      if conf.sessionId != sess.sessionId then
        return sendPogAndClose nowMs s key "{\"error\":\"Phase1Confirm session_id mismatch\"}"
      let some macBytes := ofHex? conf.proverConfirmMacHex
        | return sendPogAndClose nowMs s key "{\"error\":\"invalid prover_confirm_mac_hex\"}"
      if !ctEq macBytes sess.proverConfirmMac then
        return sendPogAndClose nowMs s key "{\"error\":\"Phase1Confirm MAC verification failed\"}"
      let pogClients := s.pogClients.set! idx { c with buf := rest, confirmed := true }
      let sessions := s.sessions.set! sIdx { sess with confirmed := true }
      return { s with pogClients, sessions }
    return s

  let req ← match parsePhase1Request? line (!s.env.requirePq) true with
    | .ok r => pure r
    | .error why => return sendPogAndClose nowMs s key ("{\"error\":\"" ++ jsonEscape why ++ "\"}")
  let isV3 := req.protocolVersion == phase1Version3

  if req.targetAnchorId != s.env.anchorId then
    return sendPogAndClose nowMs s key "{\"error\":\"target_anchor_id mismatch\"}"
  let some targetPkBytes := ofHex? (asciiLowerStr req.targetAnchorPkHex)
    | return sendPogAndClose nowMs s key "{\"error\":\"bad target_anchor_pk_hex\"}"
  if !ctEq targetPkBytes s.env.ed25519Pk32 then
    return sendPogAndClose nowMs s key "{\"error\":\"target_anchor_pk_hex mismatch\"}"

  let some epochBytes := ofHex? req.epochChallengeHex
    | return sendPogAndClose nowMs s key "{\"error\":\"bad epoch_challenge_hex\"}"
  if epochBytes.size < 16 || epochBytes.size > 64 then
    return sendPogAndClose nowMs s key "{\"error\":\"epoch_challenge_hex length outside [16, 64]\"}"
  let some proverNonce := ofHex? req.proverNonceHex
    | return sendPogAndClose nowMs s key "{\"error\":\"bad prover_nonce_hex\"}"
  if proverNonce.size != 32 then
    return sendPogAndClose nowMs s key "{\"error\":\"prover_nonce_hex must be 32 bytes\"}"
  let some proverEphPk := ofHex? req.proverEphX25519Hex
    | return sendPogAndClose nowMs s key "{\"error\":\"bad prover_ephemeral_x25519_hex\"}"
  if let .error why := validateX25519PublicKey proverEphPk then
    return sendPogAndClose nowMs s key ("{\"error\":\"" ++ jsonEscape why ++ "\"}")
  let some proverInitSig := ofHex? req.proverInitSigHex
    | return sendPogAndClose nowMs s key "{\"error\":\"bad prover_init_sig_hex\"}"
  if proverInitSig.size != 64 then
    return sendPogAndClose nowMs s key "{\"error\":\"prover_init_sig_hex must be 64 bytes\"}"

  if req.rounds.toNat < 1 || req.rounds.toNat > maxRounds then
    return sendPogAndClose nowMs s key "{\"error\":\"rounds outside allowed range\"}"

  if let .error why := verifyProverQuote req.proverQuote epochBytes req.epochChallengeHex s.env.allowDevProver then
    return sendPogAndClose nowMs s key ("{\"error\":\"" ++ jsonEscape why ++ "\"}")

  let some proverPk := ofHex? req.proverQuote.publicKeyHex
    | return sendPogAndClose nowMs s key "{\"error\":\"bad prover public_key_hex\"}"
  let some proverMeasBytes := ofHex? req.proverQuote.workloadMeasurementHex
    | return sendPogAndClose nowMs s key "{\"error\":\"bad prover workload_measurement_hex\"}"
  let some proverRd64 := ofHex? req.proverQuote.reportDataHex
    | return sendPogAndClose nowMs s key "{\"error\":\"bad prover report_data_hex\"}"
  if proverPk.size != 32 || proverMeasBytes.size < 16 || proverMeasBytes.size > 128 || proverRd64.size != 64 then
    return sendPogAndClose nowMs s key "{\"error\":\"invalid prover quote field lengths\"}"

  let (proverInitHash, proverMlKemEkOpt) ←
    if isV3 then
      let some ekHex := req.proverMlKem768EkHex
        | return sendPogAndClose nowMs s key "{\"error\":\"missing prover_ml_kem_768_ek_hex\"}"
      let some pqPkHex := req.proverPqPkHex
        | return sendPogAndClose nowMs s key "{\"error\":\"missing prover_pq_pk_hex\"}"
      let some pqSigHex := req.proverInitPqSigHex
        | return sendPogAndClose nowMs s key "{\"error\":\"missing prover_init_pq_sig_hex\"}"
      let some proverMlKemEk := ofHex? ekHex
        | return sendPogAndClose nowMs s key "{\"error\":\"bad prover_ml_kem_768_ek_hex\"}"
      let some proverPqPk := ofHex? pqPkHex
        | return sendPogAndClose nowMs s key "{\"error\":\"bad prover_pq_pk_hex\"}"
      let some proverInitPqSig := ofHex? pqSigHex
        | return sendPogAndClose nowMs s key "{\"error\":\"bad prover_init_pq_sig_hex\"}"
      if let .error why := MlKem768.validateEncapsKey proverMlKemEk then
        return sendPogAndClose nowMs s key ("{\"error\":\"" ++ jsonEscape why ++ "\"}")
      let h := computeProverInitHashV3 proverPk proverMeasBytes proverRd64
        req.targetAnchorId s.env.ed25519Pk32 epochBytes proverNonce proverEphPk req.proverUdpPort req.rounds
        proverMlKemEk proverPqPk
      if !Curve25519.ed25519Verify proverPk h proverInitSig then
        return sendPogAndClose nowMs s key "{\"error\":\"prover_init_sig_hex signature invalid\"}"
      if !MlDsa65.verifyPog proverPqPk h proverInitPqSig then
        return sendPogAndClose nowMs s key "{\"error\":\"prover_init_pq_sig_hex signature invalid\"}"
      pure (h, some proverMlKemEk)
    else
      let h := computeProverInitHashV2 proverPk proverMeasBytes proverRd64
        req.targetAnchorId s.env.ed25519Pk32 epochBytes proverNonce proverEphPk req.proverUdpPort req.rounds
      if !Curve25519.ed25519Verify proverPk h proverInitSig then
        return sendPogAndClose nowMs s key "{\"error\":\"prover_init_sig_hex signature invalid\"}"
      pure (h, none)

  let rnd ← Platform.random (if isV3 then 136 else 72)
  if rnd.size < (if isV3 then 136 else 72) then
    return sendPogAndClose nowMs s key "{\"error\":\"rng failed\"}"
  let sessionId := readU64LE rnd 0
  let anchorNonce := rnd.extract 8 40
  let ephSk := rnd.extract 40 72
  let ephPk := Curve25519.x25519PublicKey ephSk
  let shared ← match computeCheckedX25519 ephSk proverEphPk with
    | .ok sh => pure sh
    | .error why => return sendPogAndClose nowMs s key ("{\"error\":\"" ++ jsonEscape why ++ "\"}")

  let proverIp := formatIpv4 key.ip
  let cookie := computeReturnCookie s.env.cookieSecret32 sessionId proverIp.toUTF8
  let anchorQuoteNonce := computeAnchorQuoteNonceV2 epochBytes proverNonce

  let nowUnix := currentUnixS s.env nowMs.toUInt64
  let (s, qRes) ← generateQuote s anchorQuoteNonce nowUnix
  let anchorQuote ← match qRes with
    | .ok q => pure q
    | .error why => return sendPogAndClose nowMs s key ("{\"error\":\"" ++ jsonEscape why ++ "\"}")

  let some anchorMeasBytes := ofHex? anchorQuote.workloadMeasurementHex
    | return sendPogAndClose nowMs s key "{\"error\":\"bad anchor measurement hex\"}"
  let some anchorRd64 := ofHex? anchorQuote.reportDataHex
    | return sendPogAndClose nowMs s key "{\"error\":\"bad anchor report_data hex\"}"

  let negotiatedRounds := req.rounds
  let (keys, p1Json) ←
    if isV3 then
      let kemRand := rnd.extract 72 104
      let dsaRand := rnd.extract 104 136
      let some ek := proverMlKemEkOpt
        | return sendPogAndClose nowMs s key "{\"error\":\"internal ml-kem ek error\"}"
      let (mlKemCt, ssMlKem) ← match MlKem768.encapsWithRand ek kemRand with
        | .ok res => pure res
        | .error why => return sendPogAndClose nowMs s key ("{\"error\":\"" ++ jsonEscape why ++ "\"}")
      let hsHash := computeAnchorRespHashV3 proverInitHash sessionId s.env.anchorId s.env.ed25519Pk32
        anchorMeasBytes anchorRd64 anchorNonce ephPk cookie pogUdpPort negotiatedRounds
        mlKemCt s.env.mlDsaPk1952
      let anchorRespSig := Curve25519.ed25519Sign s.env.ed25519Seed32 hsHash
      let anchorRespPqSig ← match MlDsa65.signPog s.env.mlDsaSk4032 hsHash dsaRand with
        | .ok sig => pure sig
        | .error why => return sendPogAndClose nowMs s key ("{\"error\":\"" ++ jsonEscape why ++ "\"}")
      let k ← match deriveHandshakeKeysV3 shared ssMlKem hsHash with
        | .ok k => pure k
        | .error why => return sendPogAndClose nowMs s key ("{\"error\":\"" ++ jsonEscape why ++ "\"}")
      let js := encodePhase1ResponseV3Json sessionId s.env.anchorId (toHex anchorNonce) anchorQuote
        (toHex ephPk) (toHex cookie) pogUdpPort negotiatedRounds (toHex anchorRespSig) (toHex k.anchorConfirmMac)
        (toHex mlKemCt) (toHex s.env.mlDsaPk1952) (toHex anchorRespPqSig)
      pure (k, js)
    else
      let hsHash := computeAnchorRespHashV2 proverInitHash sessionId s.env.anchorId s.env.ed25519Pk32
        anchorMeasBytes anchorRd64 anchorNonce ephPk cookie pogUdpPort negotiatedRounds
      let anchorRespSig := Curve25519.ed25519Sign s.env.ed25519Seed32 hsHash
      let k ← match deriveHandshakeKeysV2 shared hsHash with
        | .ok k => pure k
        | .error why => return sendPogAndClose nowMs s key ("{\"error\":\"" ++ jsonEscape why ++ "\"}")
      let js := encodePhase1ResponseV2Json sessionId s.env.anchorId (toHex anchorNonce) anchorQuote
        (toHex ephPk) (toHex cookie) pogUdpPort negotiatedRounds (toHex anchorRespSig) (toHex k.anchorConfirmMac)
      pure (k, js)

  let sess : ActiveSession := {
    tcpKey := key
    sessionId
    protocolVersion := req.protocolVersion
    isV3
    sessionKey32 := keys.phase2MacKey
    proverConfirmMac := keys.proverConfirmMac
    cookie8 := cookie
    epochBytes
    epochChallengeHex := req.epochChallengeHex
    proverPkHex := req.proverQuote.publicKeyHex
    workloadMeasurementHex := req.proverQuote.workloadMeasurementHex
    proverObservedIp := proverIp
    totalRounds := negotiatedRounds
    confirmed := false
  }
  let (tcpPog, evs) := s.tcpPog.send nowMs key (p1Json ++ "\n").toUTF8
  let pogClients := s.pogClients.set! idx { c with buf := rest, phase1Done := true, confirmed := false, sessionId := some sessionId }
  let sessions := s.sessions.push sess
  return emitTcpEvents { s with tcpPog, pogClients, sessions } evs

private partial def processPogEvents (s : State) (nowMs : Nat) (events : List Tcp.Event) : IO State := do
  match events with
  | [] => return s
  | ev :: rest =>
    let s ← match ev with
      | .emit peer seg =>
        if let some f := Internet.tcpFrame s.netCfg peer seg then pure (queueFrame s f) else pure s
      | .opened key =>
        if s.pogClients.size >= maxPogClients then
          pure (abortPog s key)
        else
          pure { s with pogClients := s.pogClients.push { key, openedAtMs := nowMs } }
      | .closed key =>
        pure (removePogClient s key)
      | .finished key =>
        pure (closePog nowMs s key)
      | .data key bytes =>
        handlePogData s nowMs key bytes
    processPogEvents s nowMs rest

private partial def processHttpEvents (s : State) (nowMs : Nat) (events : List Tcp.Event) : IO State := do
  match events with
  | [] => return s
  | ev :: rest =>
    let s ← match ev with
      | .emit peer seg =>
        if let some f := Internet.tcpFrame s.netCfg peer seg then pure (queueFrame s f) else pure s
      | .opened key =>
        if s.httpClients.size >= maxHttpClients then
          pure (abortHttp s key)
        else
          pure { s with httpClients := s.httpClients.push { key, openedAtMs := nowMs } }
      | .closed key =>
        pure (removeHttpClient s key)
      | .finished key =>
        pure (closeHttp nowMs s key)
      | .data key bytes =>
        handleHttpData s nowMs key bytes
    processHttpEvents s nowMs rest

private def sendChallengeRound (s : State) (sessIdx : Nat) : IO State := do
  let sess := s.sessions[sessIdx]!
  let some peer := sess.udpPeer | return s
  let nonce32 ← Platform.random 32
  if nonce32.size != 32 then return s
  let t0 ← Hw.ticks
  let pkt : ChallengePacket := {
    round := sess.round
    sessionId := sess.sessionId
    anchorTxNs := 0
    nonce := nonce32
    cookiePrefix := sess.cookie8
  }
  let raw := pkt.encode
  let s := match Internet.udpFrame s.netCfg peer pogUdpPort sess.udpPort raw with
    | some f => queueFrame s f
    | none => s
  let sess' := { sess with nonce32, t0Ticks := t0 }
  return { s with sessions := s.sessions.set! sessIdx sess' }

private def handleUdp (s : State) (nowMs : Nat) (rxTicks : UInt64)
    (peer : Internet.Peer) (srcPort dstPort : UInt16) (payload : ByteArray) : IO State := do
  if dstPort != pogUdpPort then return s
  if let some punch := UdpPunch.decode? payload then
    let some idx := s.sessions.findIdx? (·.sessionId == punch.sessionId) | return s
    let sess := s.sessions[idx]!
    if !sess.confirmed then return s
    if punch.cookie != sess.cookie8 then return s
    if sess.startedMeasuring then return s
    let sess' := { sess with startedMeasuring := true, udpPeer := some peer, udpPort := srcPort, round := 0 }
    return ← sendChallengeRound { s with sessions := s.sessions.set! idx sess' } idx
  else if let some resp := ResponsePacket.decode? payload then
    let some idx := s.sessions.findIdx? (·.sessionId == resp.sessionId) | return s
    let sess := s.sessions[idx]!
    if !sess.startedMeasuring then return s
    if resp.round != sess.round || resp.nonceEcho != sess.nonce32.extract 0 8 then return s
    let expectedMac := computeChallengeMac sess.sessionKey32 sess.sessionId sess.round sess.nonce32 sess.epochBytes
    if resp.mac != expectedMac then
      return sendPogAndClose nowMs s sess.tcpKey "{\"error\":\"BLAKE3-MAC verification failed\"}"
    let deltaTicks := if rxTicks >= sess.t0Ticks then rxTicks - sess.t0Ticks else 1
    let rttUs := ticksToUs s.env deltaTicks
    let samples' := sess.samplesUs.push rttUs
    let nextRound := sess.round.toNat + 1
    if nextRound < sess.totalRounds.toNat then
      let sess' := { sess with round := nextRound.toUInt16, samplesUs := samples' }
      return ← sendChallengeRound { s with sessions := s.sessions.set! idx sess' } idx
    else
      let sorted := sortUInt64 samples'
      let rttMin := sorted[0]!
      let rttP50 := sorted[sorted.size / 2]!
      let nowUnix := currentUnixS s.env nowMs.toUInt64
      if sess.isV3 then
        let dsaRand ← Platform.random 32
        if dsaRand.size != 32 then
          return sendPogAndClose nowMs s sess.tcpKey "{\"error\":\"rng failed\"}"
        match signReceiptHybrid s.env.ed25519Seed32 s.env.mlDsaSk4032 dsaRand
            s.env.anchorId.toUTF8 s.env.cloudProvider.toUTF8
            sess.proverPkHex.toUTF8 sess.workloadMeasurementHex.toUTF8
            sess.epochChallengeHex.toUTF8 sess.proverObservedIp.toUTF8
            rttMin rttP50 samples' nowUnix with
        | .error why =>
          return sendPogAndClose nowMs s sess.tcpKey ("{\"error\":\"" ++ jsonEscape why ++ "\"}")
        | .ok (edSig, pqSig) =>
          let receiptJson := encodeAnchorReceiptHybridJson s.env.anchorId s.env.cloudProvider
            sess.proverPkHex sess.workloadMeasurementHex sess.epochChallengeHex
            sess.proverObservedIp rttMin rttP50 samples' nowUnix (toHex edSig) (toHex pqSig)
          return sendPogAndClose nowMs s sess.tcpKey receiptJson
      else
        let sig := signReceipt s.env.ed25519Seed32 s.env.anchorId.toUTF8 s.env.cloudProvider.toUTF8
          sess.proverPkHex.toUTF8 sess.workloadMeasurementHex.toUTF8
          sess.epochChallengeHex.toUTF8 sess.proverObservedIp.toUTF8
          rttMin rttP50 samples' nowUnix
        let receiptJson := encodeAnchorReceiptJson s.env.anchorId s.env.cloudProvider
          sess.proverPkHex sess.workloadMeasurementHex sess.epochChallengeHex
          sess.proverObservedIp rttMin rttP50 samples' nowUnix (toHex sig)
        return sendPogAndClose nowMs s sess.tcpKey receiptJson
  else
    return s

private def handleFrame (s : State) (nowMs : Nat) (rxTicks : UInt64) (frame : ByteArray) : IO State := do
  let (fragments, event) := s.fragments.receive nowMs s.netCfg frame
  let s := { s with fragments }
  match event with
  | none => return s
  | some (.transmit answer) => return queueFrame s answer
  | some (.fragmentReply peer proto body) =>
    let mut st := s
    for answer in Fragment.ipFrames st.netCfg peer proto body st.nextIpId do
      st := queueFrame st answer
    return { st with nextIpId := st.nextIpId + 1 }
  | some (.udp peer src dst payload) =>
    handleUdp s nowMs rxTicks peer src dst payload
  | some (.tcp peer seg) =>
    if seg.size < 20 then return s
    let dstPort := ((seg[2]!.toUInt16 <<< 8) ||| seg[3]!.toUInt16)
    let isSyn := seg[13]! &&& 0x12 == 2
    let iss ← if isSyn then freshWord else pure 0
    if dstPort == pogTcpPort then
      let (tcpPog, evs) := s.tcpPog.receive nowMs iss peer seg
      processPogEvents { s with tcpPog } nowMs evs.toList
    else if dstPort == httpTcpPort then
      let (tcpHttp, evs) := s.tcpHttp.receive nowMs iss peer seg
      processHttpEvents { s with tcpHttp } nowMs evs.toList
    else
      return s
  | some (.neighbor _) => return s

private def sweepTimeouts (s : State) (nowMs : Nat) : State := Id.run do
  let mut st := s
  let stalePog := st.pogClients.filter fun c =>
    (!c.phase1Done && nowMs >= c.openedAtMs + phase1ReadTimeoutMs) ||
    (nowMs >= c.openedAtMs + sessionTotalTimeoutMs)
  for c in stalePog do
    st := abortPog st c.key
  let staleHttp := st.httpClients.filter fun c =>
    nowMs >= c.openedAtMs + httpReadTimeoutMs
  for c in staleHttp do
    st := abortHttp st c.key
  return st

partial def serve (s : State) (quiet : Nat := 0) : IO UInt32 := do
  let rxTicks ← Hw.ticks
  let nowMs := (← Efi.millis).toNat
  let (s, frame) ←
    if !s.pendingFrames.isEmpty then
      let f := s.pendingFrames[0]!
      let rest := s.pendingFrames.extract 1 s.pendingFrames.size
      pure ({ s with pendingFrames := rest }, f)
    else
      match s.card with
      | some own => do
        let (own', frame) ← Wire.receive own
        pure ({ s with card := some own' }, frame)
      | none => do
        let frame ← Efi.receive
        pure (s, frame)
  let s ← if frame.isEmpty then pure s else handleFrame s nowMs rxTicks frame
  let s ← if nowMs >= s.lastTickMs + 20 then
    let (tcpPog, evPog) := s.tcpPog.tick nowMs
    let (tcpHttp, evHttp) := s.tcpHttp.tick nowMs
    let st := emitTcpEvents { s with tcpPog, tcpHttp, fragments := s.fragments.expire nowMs, lastTickMs := nowMs } (evPog ++ evHttp)
    pure (sweepTimeouts st nowMs)
  else
    pure s
  let s ← if nowMs >= s.lastMendMs + 5000 then
    match s.card with
    | some own => do
      let (own', note) ← Wire.mend own
      if !note.isEmpty then Platform.write s!"pog-tdx: {note}\n".toUTF8
      pure { s with card := some own', lastMendMs := nowMs }
    | none => pure { s with lastMendMs := nowMs }
  else
    pure s
  let s ← flushTx s
  if !frame.isEmpty then
    serve s 0
  else if s.card.isSome && quiet < 20000 then
    Hw.pause
    serve s (quiet + 1)
  else
    Efi.idle
    serve s quiet

end PogTdx.Server
