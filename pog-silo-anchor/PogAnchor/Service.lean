import Demo.Wire
import Kernel.Server
import Kernel.Hw
import PogAnchor.Protocol
import PogAnchor.VsockWire

/-! # PoG Anchor Enclave Service

Pure per-connection distance-bounding state machine + `Kernel.Service` integration.
Captures `Hw.rdtsc` immediately upon receiving `PHASE2_RESP` before any MAC verification
and immediately before returning `CHALLENGE`. -/

namespace PogAnchor

open PogAnchor.Crypto
open PogAnchor.Protocol
open PogAnchor.VsockWire
open Kernel

structure AnchorEnv where
  anchorId : ByteArray
  cloudProvider : ByteArray
  ed25519Seed32 : ByteArray
  ed25519Pk32 : ByteArray
  mlDsaPk1952 : ByteArray
  mlDsaSk4032 : ByteArray
  cookieSecret32 : ByteArray
  bootUnixS : UInt64
  bootTsc : UInt64
  tscKhz : UInt64
  module : Option SecureModule

structure ActiveSession where
  sessionId : UInt64
  sessionKey32 : ByteArray
  proverConfirmMac : ByteArray
  cookie8 : ByteArray
  epochBytes : ByteArray
  epochChallengeHex : ByteArray
  proverPkHex : ByteArray
  workloadMeasurementHex : ByteArray
  proverObservedIp : ByteArray
  totalRounds : UInt16
  isV3 : Bool := false
  deriving BEq

inductive ConnPhase where
  | idle
  | awaitingConfirm (sess : ActiveSession)
  | awaitingPunch (sess : ActiveSession)
  | measuring (sess : ActiveSession) (round : UInt16) (nonce32 : ByteArray) (t0 : UInt64)
      (samples : Array UInt64)
  | done
  deriving BEq

structure ConnState where
  decoder : Demo.Wire.Decoder := {}
  phase : ConnPhase := .idle

def currentUnixS (env : AnchorEnv) (nowTsc : UInt64) : UInt64 :=
  let elapsedTicks := if nowTsc >= env.bootTsc then nowTsc - env.bootTsc else 0
  let denom := env.tscKhz.toNat * 1000
  let elapsedS := if denom == 0 then 0 else elapsedTicks.toNat / denom
  (env.bootUnixS.toNat + elapsedS).toUInt64

def ticksToUs (ticks tscKhz : UInt64) : UInt64 :=
  if tscKhz == 0 then 1 else
  let us := (ticks.toNat * 1000) / tscKhz.toNat
  (max 1 us).toUInt64

private def getRandom (env : AnchorEnv) (n : Nat) : IO (Option ByteArray × AnchorEnv) := do
  match env.module with
  | none =>
    let b ← Platform.random n.toUSize
    return (some b, env)
  | some m =>
    let (res, m') ← m.random n
    return (res, { env with module := some m' })

private def getAttestation (env : AnchorEnv) (nonce reportData : ByteArray) :
    IO (Option ByteArray × AnchorEnv) := do
  match env.module with
  | none => return (some ByteArray.empty, env)
  | some m =>
    let (doc, m') ← m.attest nonce (some reportData) (some env.ed25519Pk32)
    return (doc, { env with module := some m' })

private def makeChallenge (env : AnchorEnv) (sess : ActiveSession) (round : UInt16) :
    IO (Except ByteArray (ByteArray × ByteArray × UInt64 × AnchorEnv)) := do
  let (nonceOpt, env) ← getRandom env 32
  let some nonce32 := nonceOpt
    | return .error (encodeError errNoNsm "random source unavailable")
  let t0 ← Hw.rdtsc
  let pkt : ChallengePacket := {
    round
    sessionId := sess.sessionId
    anchorTxNs := 0
    nonce := nonce32
    cookiePrefix := sess.cookie8
  }
  return .ok (encodeChallengeResp pkt.encode, nonce32, t0, env)

/-- Pure state transition for `PHASE2_RESP` once `t1` has been captured and MAC is checked. -/
inductive Phase2Step where
  | error (payload : ByteArray) (next : ConnPhase)
  | nextChallenge (sess : ActiveSession) (nextRound : UInt16) (samples : Array UInt64)
  | complete (rttMinUs rttP50Us : UInt64) (samples : Array UInt64)
  deriving BEq

def stepPhase2Resp (phase : ConnPhase) (body : ByteArray) (rttUs : UInt64) : Phase2Step :=
  match phase with
  | .measuring sess round nonce32 _t0 samples =>
    match ResponsePacket.decode? body with
    | none => .error (encodeError errMalformed "invalid ResponsePacket") .done
    | some resp =>
      if resp.sessionId != sess.sessionId || resp.round != round ||
         resp.nonceEcho != nonce32.extract 0 8 then
        .error (encodeError errBadState "ResponsePacket session/round/nonce mismatch") .done
      else
        let expectedMac := computeChallengeMac sess.sessionKey32 sess.sessionId round nonce32 sess.epochBytes
        if resp.mac != expectedMac then
          .error (encodeError errBadMac "BLAKE3-MAC verification failed") .done
        else
          let samples' := samples.push rttUs
          let nextRoundNat := round.toNat + 1
          if nextRoundNat < sess.totalRounds.toNat then
            .nextChallenge sess nextRoundNat.toUInt16 samples'
          else
            let sorted := sortUInt64 samples'
            let rttMin := sorted[0]!
            let rttP50 := sorted[sorted.size / 2]!
            .complete rttMin rttP50 samples'
  | _ => .error (encodeError errBadState "unexpected PHASE2_RESP") .done

def handlePayload (env : AnchorEnv) (phase : ConnPhase) (payload : ByteArray) (rxTsc : UInt64) :
    IO (AnchorEnv × ConnPhase × ByteArray) := do
  if payload.isEmpty then
    return (env, .done, encodeError errMalformed "empty payload")
  let cmd := payload[0]!
  let body := payload.extract 1 payload.size

  if cmd == cmdInfoReq || cmd == cmdInfoV3Req then
    let reportData := computeReportData env.ed25519Pk32 body
    let (docOpt, env) ← getAttestation env body reportData
    let some doc := docOpt
      | return (env, phase, encodeError errNoNsm "NSM attestation failed")
    let nowS := currentUnixS env rxTsc
    if cmd == cmdInfoV3Req then
      return (env, phase, encodeInfoV3Resp env.ed25519Pk32 reportData nowS env.mlDsaPk1952 doc)
    else
      return (env, phase, encodeInfoResp env.ed25519Pk32 reportData nowS doc)

  else if cmd == cmdAttestReq || cmd == cmdAttestV3Req then
    let some req := decodeAttestReq? body
      | return (env, phase, encodeError errMalformed "malformed ATTEST_REQ")
    if req.nonceBytes.size < 16 || req.nonceBytes.size > 64 then
      return (env, phase, encodeError errMalformed "invalid nonce size")
    let reportData := computeReportData env.ed25519Pk32 req.nonceBytes
    let (docOpt, env) ← getAttestation env req.nonceBytes reportData
    let some doc := docOpt
      | return (env, phase, encodeError errNoNsm "NSM attestation failed")
    let measBytes ←
      if doc.isEmpty then
        pure (Blake3.hash "silo-os-pog-anchor-sim".toUTF8)
      else
        match extractNitroPcr0? doc with
        | some p => pure p
        | none => return (env, phase, encodeError errNoNsm "NSM doc missing PCR0")
    let popMsg := attestPopMessage env.anchorId req.normNonceHex (toHex measBytes).toUTF8
    let popSig := Curve25519.ed25519Sign env.ed25519Seed32 popMsg
    let nowS := currentUnixS env rxTsc
    if cmd == cmdAttestV3Req then
      let (rndOpt, env) ← getRandom env 32
      let some rnd32 := rndOpt
        | return (env, phase, encodeError errNoNsm "random source unavailable")
      let popPqSig ← match MlDsa65.signPog env.mlDsaSk4032 popMsg rnd32 with
        | .ok s => pure s
        | .error msg => return (env, phase, encodeError errMalformed msg)
      return (env, phase, encodeAttestV3Resp env.ed25519Pk32 reportData popSig nowS env.mlDsaPk1952 popPqSig doc)
    else
      return (env, phase, encodeAttestResp env.ed25519Pk32 reportData popSig nowS doc)

  else if cmd == cmdPhase1Req then
    match phase with
    | .idle =>
      let some req := decodePhase1Req? body
        | return (env, .done, encodeError errMalformed "malformed PHASE1_REQ")
      if req.rounds.toNat < 1 || req.rounds.toNat > maxRounds then
        return (env, .done, encodeError errMalformed "rounds outside 1..=16")
      if req.epochBytes.size < 16 || req.epochBytes.size > 64 then
        return (env, .done, encodeError errMalformed "epoch length outside 16..=64")
      if req.proverMeasBytes.size < 16 || req.proverMeasBytes.size > 128 then
        return (env, .done, encodeError errMalformed "prover measurement length invalid")
      let proverInitHash := computeProverInitHashV2 req.proverPk req.proverMeasBytes req.proverRd
        env.anchorId env.ed25519Pk32 req.epochBytes req.proverNonce req.proverEphPk req.proverUdpPort req.rounds
      if !Curve25519.ed25519Verify req.proverPk proverInitHash req.proverInitSig then
        return (env, .done, encodeError errMalformed "prover_init_sig invalid")
      if let .error msg := validateX25519PublicKey req.proverEphPk then
        return (env, .done, encodeError errMalformed msg)
      let (rndOpt, env) ← getRandom env 72
      let some rnd := rndOpt
        | return (env, .done, encodeError errNoNsm "random source unavailable")
      let sessionId := readU64LE rnd 0
      let anchorNonce := rnd.extract 8 40
      let ephSk := rnd.extract 40 72
      let ephPk := Curve25519.x25519PublicKey ephSk
      let shared ← match computeCheckedX25519 ephSk req.proverEphPk with
        | .ok s => pure s
        | .error msg => return (env, .done, encodeError errMalformed msg)
      let cookie := computeReturnCookie env.cookieSecret32 sessionId req.proverObservedIp
      let anchorQuoteNonce := computeAnchorQuoteNonceV2 req.epochBytes req.proverNonce
      let reportData := computeReportData env.ed25519Pk32 anchorQuoteNonce
      let (docOpt, env) ← getAttestation env anchorQuoteNonce reportData
      let some doc := docOpt
        | return (env, .done, encodeError errNoNsm "NSM attestation failed")
      let anchorMeasBytes ←
        if doc.isEmpty then
          pure (Blake3.hash "silo-os-pog-anchor-sim".toUTF8)
        else
          match extractNitroPcr0? doc with
          | some p => pure p
          | none => return (env, .done, encodeError errNoNsm "NSM doc missing PCR0")
      let hsHash := computeAnchorRespHashV2 proverInitHash sessionId env.anchorId env.ed25519Pk32
        anchorMeasBytes reportData anchorNonce ephPk cookie req.anchorUdpPort req.rounds
      let anchorRespSig := Curve25519.ed25519Sign env.ed25519Seed32 hsHash
      let keys ← match deriveHandshakeKeysV2 shared hsHash with
        | .ok k => pure k
        | .error msg => return (env, .done, encodeError errMalformed msg)
      let sess : ActiveSession := {
        sessionId
        sessionKey32 := keys.phase2MacKey
        proverConfirmMac := keys.proverConfirmMac
        cookie8 := cookie
        epochBytes := req.epochBytes
        epochChallengeHex := req.epochChallengeHex
        proverPkHex := req.proverPkHex
        workloadMeasurementHex := req.workloadMeasurementHex
        proverObservedIp := req.proverObservedIp
        totalRounds := req.rounds
      }
      let nowS := currentUnixS env rxTsc
      return (env, .awaitingConfirm sess, encodePhase1Resp sessionId anchorNonce ephPk cookie reportData
        anchorRespSig keys.anchorConfirmMac nowS doc)
    | _ =>
      return (env, .done, encodeError errBadState "PHASE1_REQ only valid in idle state")

  else if cmd == cmdPhase1V3Req then
    match phase with
    | .idle =>
      let some reqV3 := decodePhase1V3Req? body
        | return (env, .done, encodeError errMalformed "malformed PHASE1_V3_REQ")
      let req := reqV3.base
      if req.rounds.toNat < 1 || req.rounds.toNat > maxRounds then
        return (env, .done, encodeError errMalformed "rounds outside 1..=16")
      if req.epochBytes.size < 16 || req.epochBytes.size > 64 then
        return (env, .done, encodeError errMalformed "epoch length outside 16..=64")
      if req.proverMeasBytes.size < 16 || req.proverMeasBytes.size > 128 then
        return (env, .done, encodeError errMalformed "prover measurement length invalid")
      let proverInitHash := computeProverInitHashV3 req.proverPk req.proverMeasBytes req.proverRd
        env.anchorId env.ed25519Pk32 req.epochBytes req.proverNonce req.proverEphPk req.proverUdpPort req.rounds
        reqV3.proverMlKemEk reqV3.proverPqPk
      if !Curve25519.ed25519Verify req.proverPk proverInitHash req.proverInitSig then
        return (env, .done, encodeError errMalformed "prover_init_sig invalid")
      if !MlDsa65.verifyPog reqV3.proverPqPk proverInitHash reqV3.proverInitPqSig then
        return (env, .done, encodeError errMalformed "prover_init_pq_sig invalid")
      if let .error msg := validateX25519PublicKey req.proverEphPk then
        return (env, .done, encodeError errMalformed msg)
      if let .error msg := MlKem768.validateEncapsKey reqV3.proverMlKemEk then
        return (env, .done, encodeError errMalformed msg)
      let (rndOpt, env) ← getRandom env 136
      let some rnd := rndOpt
        | return (env, .done, encodeError errNoNsm "random source unavailable")
      let sessionId := readU64LE rnd 0
      let anchorNonce := rnd.extract 8 40
      let ephSk := rnd.extract 40 72
      let kemRand := rnd.extract 72 104
      let dsaRand := rnd.extract 104 136
      let ephPk := Curve25519.x25519PublicKey ephSk
      let sharedX25519 ← match computeCheckedX25519 ephSk req.proverEphPk with
        | .ok s => pure s
        | .error msg => return (env, .done, encodeError errMalformed msg)
      let (mlKemCt, ssMlKem) ← match MlKem768.encapsWithRand reqV3.proverMlKemEk kemRand with
        | .ok res => pure res
        | .error msg => return (env, .done, encodeError errMalformed msg)
      let cookie := computeReturnCookie env.cookieSecret32 sessionId req.proverObservedIp
      let anchorQuoteNonce := computeAnchorQuoteNonceV2 req.epochBytes req.proverNonce
      let reportData := computeReportData env.ed25519Pk32 anchorQuoteNonce
      let (docOpt, env) ← getAttestation env anchorQuoteNonce reportData
      let some doc := docOpt
        | return (env, .done, encodeError errNoNsm "NSM attestation failed")
      let anchorMeasBytes ←
        if doc.isEmpty then
          pure (Blake3.hash "silo-os-pog-anchor-sim".toUTF8)
        else
          match extractNitroPcr0? doc with
          | some p => pure p
          | none => return (env, .done, encodeError errNoNsm "NSM doc missing PCR0")
      let hsHash := computeAnchorRespHashV3 proverInitHash sessionId env.anchorId env.ed25519Pk32
        anchorMeasBytes reportData anchorNonce ephPk cookie req.anchorUdpPort req.rounds
        mlKemCt env.mlDsaPk1952
      let anchorRespSig := Curve25519.ed25519Sign env.ed25519Seed32 hsHash
      let anchorRespPqSig ← match MlDsa65.signPog env.mlDsaSk4032 hsHash dsaRand with
        | .ok s => pure s
        | .error msg => return (env, .done, encodeError errMalformed msg)
      let keys ← match deriveHandshakeKeysV3 sharedX25519 ssMlKem hsHash with
        | .ok k => pure k
        | .error msg => return (env, .done, encodeError errMalformed msg)
      let sess : ActiveSession := {
        sessionId
        sessionKey32 := keys.phase2MacKey
        proverConfirmMac := keys.proverConfirmMac
        cookie8 := cookie
        epochBytes := req.epochBytes
        epochChallengeHex := req.epochChallengeHex
        proverPkHex := req.proverPkHex
        workloadMeasurementHex := req.workloadMeasurementHex
        proverObservedIp := req.proverObservedIp
        totalRounds := req.rounds
        isV3 := true
      }
      let nowS := currentUnixS env rxTsc
      return (env, .awaitingConfirm sess, encodePhase1V3Resp sessionId anchorNonce ephPk cookie reportData
        anchorRespSig keys.anchorConfirmMac nowS mlKemCt env.mlDsaPk1952 anchorRespPqSig doc)
    | _ =>
      return (env, .done, encodeError errBadState "PHASE1_V3_REQ only valid in idle state")

  else if cmd == cmdPhase1Confirm then
    match phase with
    | .awaitingConfirm sess =>
      if body.size != 40 then
        return (env, .done, encodeError errMalformed "malformed PHASE1_CONFIRM")
      let sid := readU64LE body 0
      let mac := body.extract 8 40
      if sid != sess.sessionId || !ctEq mac sess.proverConfirmMac then
        return (env, .done, encodeError errBadMac "Phase1Confirm verification failed")
      return (env, .awaitingPunch sess, encodePhase1ConfirmOk)
    | _ =>
      return (env, .done, encodeError errBadState "PHASE1_CONFIRM only valid in awaitingConfirm state")

  else if cmd == cmdPhase2Punch then
    match phase with
    | .awaitingPunch sess =>
      let some punch := UdpPunch.decode? body
        | return (env, .done, encodeError errBadPunch "malformed UDP punch")
      if punch.sessionId != sess.sessionId || punch.cookie != sess.cookie8 then
        return (env, .done, encodeError errBadPunch "UDP punch session_id or cookie mismatch")
      match ← makeChallenge env sess 0 with
      | .error err => return (env, .done, err)
      | .ok (reply, nonce32, t0, env') =>
        return (env', .measuring sess 0 nonce32 t0 #[], reply)
    | _ =>
      return (env, .done, encodeError errBadState "unexpected PHASE2_PUNCH")

  else if cmd == cmdPhase2Resp then
    let rttUs := match phase with
      | .measuring _ _ _ t0 _ =>
        let delta := if rxTsc >= t0 then rxTsc - t0 else 0
        ticksToUs delta env.tscKhz
      | _ => 1
    match stepPhase2Resp phase body rttUs with
    | .error err next =>
      return (env, next, err)
    | .nextChallenge sess nextRound samples =>
      match ← makeChallenge env sess nextRound with
      | .error err => return (env, .done, err)
      | .ok (reply, nonce32, t0, env') =>
        return (env', .measuring sess nextRound nonce32 t0 samples, reply)
    | .complete rttMin rttP50 samples =>
      match phase with
      | .measuring sess _ _ _ _ =>
        let unixS := currentUnixS env rxTsc
        if sess.isV3 then
          let (rndOpt, env) ← getRandom env 32
          let some rnd32 := rndOpt
            | return (env, .done, encodeError errNoNsm "random source unavailable")
          match signReceiptHybrid env.ed25519Seed32 env.mlDsaSk4032 rnd32 env.anchorId env.cloudProvider
            sess.proverPkHex sess.workloadMeasurementHex sess.epochChallengeHex
            sess.proverObservedIp rttMin rttP50 samples unixS with
          | .error msg => return (env, .done, encodeError errMalformed msg)
          | .ok (edSig, pqSig) =>
            return (env, .done, encodeReceiptV3Resp rttMin rttP50 unixS samples edSig pqSig)
        else
          let sig := signReceipt env.ed25519Seed32 env.anchorId env.cloudProvider
            sess.proverPkHex sess.workloadMeasurementHex sess.epochChallengeHex
            sess.proverObservedIp rttMin rttP50 samples unixS
          return (env, .done, encodeReceiptResp rttMin rttP50 unixS samples sig)
      | _ =>
        return (env, .done, encodeError errBadState "internal state error")

  else
    return (env, .done, encodeError errMalformed "unknown command")

def anchorService : Service AnchorEnv ConnState where
  fresh := {}
  receive env conn bytes := do
    -- Capture RX timestamp before parsing/MAC verification.
    let rxTsc ← Hw.rdtsc
    match conn.decoder.feed bytes with
    | .error _ => return (env, none, ByteArray.empty)
    | .ok (decoder, payloads) =>
      let mut env := env
      let mut phase := conn.phase
      let mut out := ByteArray.empty
      for payload in payloads do
        let (env', phase', reply) ← handlePayload env phase payload rxTsc
        env := env'
        phase := phase'
        out := out ++ Demo.Wire.frame reply
      return (env, some { decoder, phase }, out)

end PogAnchor
