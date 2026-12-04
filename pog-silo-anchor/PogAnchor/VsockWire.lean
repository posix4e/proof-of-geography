import PogAnchor.Crypto.Hex
import PogAnchor.Crypto.MlKem768
import PogAnchor.Crypto.MlDsa65

/-! # Binary Wire Protocol Between Parent Relay and Lean Enclave

Framed inside `Demo.Wire`'s 4-byte big-endian length prefix (`maxPayload = 65536`).
Every integer on this internal link is little-endian. -/

namespace PogAnchor.VsockWire

open PogAnchor.Crypto

def cmdInfoReq       : UInt8 := 0x01
def cmdPhase1Req     : UInt8 := 0x02
def cmdPhase2Punch   : UInt8 := 0x03
def cmdPhase2Resp    : UInt8 := 0x04
def cmdAttestReq     : UInt8 := 0x05
def cmdPhase1Confirm : UInt8 := 0x06
def cmdInfoV3Req     : UInt8 := 0x11
def cmdPhase1V3Req   : UInt8 := 0x12
def cmdAttestV3Req   : UInt8 := 0x15

def rspInfoOk          : UInt8 := 0x81
def rspPhase1Ok        : UInt8 := 0x82
def rspChallenge       : UInt8 := 0x83
def rspReceipt         : UInt8 := 0x84
def rspAttestOk        : UInt8 := 0x85
def rspPhase1ConfirmOk : UInt8 := 0x86
def rspInfoV3Ok        : UInt8 := 0x91
def rspPhase1V3Ok      : UInt8 := 0x92
def rspReceiptV3       : UInt8 := 0x94
def rspAttestV3Ok      : UInt8 := 0x95
def rspError           : UInt8 := 0xFF

def errMalformed    : UInt8 := 0x01
def errBadState     : UInt8 := 0x02
def errBadPunch     : UInt8 := 0x03
def errBadMac       : UInt8 := 0x04
def errNoNsm        : UInt8 := 0x05

structure Phase1ReqData where
  rounds : UInt16
  proverUdpPort : UInt16
  anchorUdpPort : UInt16
  proverEphPk : ByteArray
  proverNonce : ByteArray
  proverPk : ByteArray
  proverRd : ByteArray
  proverInitSig : ByteArray
  epochBytes : ByteArray
  epochChallengeHex : ByteArray
  proverPkHex : ByteArray
  workloadMeasurementHex : ByteArray
  proverMeasBytes : ByteArray
  proverObservedIp : ByteArray
  deriving BEq

private def readLenPrefixed2 (b : ByteArray) (pos : Nat) : Option (ByteArray × Nat) :=
  if pos + 2 > b.size then none else
  let len := (readU16LE b pos).toNat
  let next := pos + 2 + len
  if next > b.size then none else
  some (b.extract (pos + 2) next, next)

private def decodePhase1ReqPrefix? (body : ByteArray) : Option (Phase1ReqData × Nat) := do
  -- Fixed prefix: rounds(2) + proverUdpPort(2) + anchorUdpPort(2) + proverEphPk(32)
  --   + proverNonce(32) + proverPk(32) + proverRd(64) + proverInitSig(64) = 230 bytes
  if body.size < 230 then none
  let rounds := readU16LE body 0
  let proverUdpPort := readU16LE body 2
  let anchorUdpPort := readU16LE body 4
  let proverEphPk := body.extract 6 38
  let proverNonce := body.extract 38 70
  let proverPk := body.extract 70 102
  let proverRd := body.extract 102 166
  let proverInitSig := body.extract 166 230
  let (epochBytes, p1) ← readLenPrefixed2 body 230
  let (epochChallengeHex, p2) ← readLenPrefixed2 body p1
  let (proverPkHex, p3) ← readLenPrefixed2 body p2
  let (workloadMeasurementHex, p4) ← readLenPrefixed2 body p3
  let (proverMeasBytes, p5) ← readLenPrefixed2 body p4
  let (proverObservedIp, p6) ← readLenPrefixed2 body p5
  return ({
    rounds
    proverUdpPort
    anchorUdpPort
    proverEphPk
    proverNonce
    proverPk
    proverRd
    proverInitSig
    epochBytes
    epochChallengeHex
    proverPkHex
    workloadMeasurementHex
    proverMeasBytes
    proverObservedIp
  }, p6)

def decodePhase1Req? (body : ByteArray) : Option Phase1ReqData := do
  let (r, p6) ← decodePhase1ReqPrefix? body
  if p6 != body.size then none
  return r

structure Phase1V3ReqData where
  base : Phase1ReqData
  proverMlKemEk : ByteArray
  proverPqPk : ByteArray
  proverInitPqSig : ByteArray
  deriving BEq

def decodePhase1V3Req? (body : ByteArray) : Option Phase1V3ReqData := do
  let (base, p6) ← decodePhase1ReqPrefix? body
  let need := MlKem768.ekLen + MlDsa65.pkLen + MlDsa65.sigLen
  if p6 + need != body.size then none
  let ekEnd := p6 + MlKem768.ekLen
  let pkEnd := ekEnd + MlDsa65.pkLen
  let sigEnd := pkEnd + MlDsa65.sigLen
  return {
    base
    proverMlKemEk := body.extract p6 ekEnd
    proverPqPk := body.extract ekEnd pkEnd
    proverInitPqSig := body.extract pkEnd sigEnd
  }

def encodePhase1Req (r : Phase1ReqData) : ByteArray :=
  u16LE r.rounds
    ++ u16LE r.proverUdpPort
    ++ u16LE r.anchorUdpPort
    ++ r.proverEphPk.extract 0 32
    ++ r.proverNonce.extract 0 32
    ++ r.proverPk.extract 0 32
    ++ r.proverRd.extract 0 64
    ++ r.proverInitSig.extract 0 64
    ++ u16LE r.epochBytes.size.toUInt16 ++ r.epochBytes
    ++ u16LE r.epochChallengeHex.size.toUInt16 ++ r.epochChallengeHex
    ++ u16LE r.proverPkHex.size.toUInt16 ++ r.proverPkHex
    ++ u16LE r.workloadMeasurementHex.size.toUInt16 ++ r.workloadMeasurementHex
    ++ u16LE r.proverMeasBytes.size.toUInt16 ++ r.proverMeasBytes
    ++ u16LE r.proverObservedIp.size.toUInt16 ++ r.proverObservedIp

structure AttestReqData where
  nonceBytes : ByteArray
  normNonceHex : ByteArray
  deriving BEq

def decodeAttestReq? (body : ByteArray) : Option AttestReqData := do
  let (nonceBytes, p1) ← readLenPrefixed2 body 0
  let (normNonceHex, p2) ← readLenPrefixed2 body p1
  if p2 != body.size then none
  return { nonceBytes, normNonceHex }

def encodeError (code : UInt8) (msg : String) : ByteArray :=
  (ByteArray.empty.push rspError |>.push code) ++ msg.toUTF8

def encodeInfoResp (pk32 reportData64 : ByteArray) (unixS : UInt64) (nsmDoc : ByteArray) : ByteArray :=
  (ByteArray.empty.push rspInfoOk)
    ++ pk32.extract 0 32
    ++ reportData64.extract 0 64
    ++ u64LE unixS
    ++ u32LE nsmDoc.size.toUInt32
    ++ nsmDoc

def encodeAttestResp (pk32 reportData64 popSig64 : ByteArray) (unixS : UInt64) (nsmDoc : ByteArray) :
    ByteArray :=
  (ByteArray.empty.push rspAttestOk)
    ++ pk32.extract 0 32
    ++ reportData64.extract 0 64
    ++ popSig64.extract 0 64
    ++ u64LE unixS
    ++ u32LE nsmDoc.size.toUInt32
    ++ nsmDoc

def encodePhase1Resp (sessionId : UInt64) (anchorNonce32 anchorEphPk32 cookie8 reportData64 : ByteArray)
    (anchorRespSig64 anchorConfirmMac32 : ByteArray) (unixS : UInt64) (nsmDoc : ByteArray) : ByteArray :=
  (ByteArray.empty.push rspPhase1Ok)
    ++ u64LE sessionId
    ++ anchorNonce32.extract 0 32
    ++ anchorEphPk32.extract 0 32
    ++ cookie8.extract 0 8
    ++ reportData64.extract 0 64
    ++ anchorRespSig64.extract 0 64
    ++ anchorConfirmMac32.extract 0 32
    ++ u64LE unixS
    ++ u32LE nsmDoc.size.toUInt32
    ++ nsmDoc

def encodePhase1ConfirmOk : ByteArray :=
  ByteArray.empty.push rspPhase1ConfirmOk

def encodeChallengeResp (pkt64 : ByteArray) : ByteArray :=
  (ByteArray.empty.push rspChallenge) ++ pkt64

def encodeReceiptResp (rttMinUs rttP50Us unixS : UInt64) (samples : Array UInt64) (sig64 : ByteArray) :
    ByteArray := Id.run do
  let mut out := (ByteArray.empty.push rspReceipt)
    ++ u64LE rttMinUs
    ++ u64LE rttP50Us
    ++ u64LE unixS
    ++ u16LE samples.size.toUInt16
  for s in samples do
    out := out ++ u64LE s
  return out ++ sig64.extract 0 64

def encodeInfoV3Resp (pk32 reportData64 : ByteArray) (unixS : UInt64) (pqPk1952 nsmDoc : ByteArray) :
    ByteArray :=
  (ByteArray.empty.push rspInfoV3Ok)
    ++ pk32.extract 0 32
    ++ reportData64.extract 0 64
    ++ u64LE unixS
    ++ pqPk1952.extract 0 MlDsa65.pkLen
    ++ u32LE nsmDoc.size.toUInt32
    ++ nsmDoc

def encodeAttestV3Resp (pk32 reportData64 popSig64 : ByteArray) (unixS : UInt64)
    (pqPk1952 popPqSig3309 nsmDoc : ByteArray) : ByteArray :=
  (ByteArray.empty.push rspAttestV3Ok)
    ++ pk32.extract 0 32
    ++ reportData64.extract 0 64
    ++ popSig64.extract 0 64
    ++ u64LE unixS
    ++ pqPk1952.extract 0 MlDsa65.pkLen
    ++ popPqSig3309.extract 0 MlDsa65.sigLen
    ++ u32LE nsmDoc.size.toUInt32
    ++ nsmDoc

def encodePhase1V3Resp (sessionId : UInt64) (anchorNonce32 anchorEphPk32 cookie8 reportData64 : ByteArray)
    (anchorRespSig64 anchorConfirmMac32 : ByteArray) (unixS : UInt64)
    (mlKemCt1088 anchorPqPk1952 anchorRespPqSig3309 nsmDoc : ByteArray) : ByteArray :=
  (ByteArray.empty.push rspPhase1V3Ok)
    ++ u64LE sessionId
    ++ anchorNonce32.extract 0 32
    ++ anchorEphPk32.extract 0 32
    ++ cookie8.extract 0 8
    ++ reportData64.extract 0 64
    ++ anchorRespSig64.extract 0 64
    ++ anchorConfirmMac32.extract 0 32
    ++ u64LE unixS
    ++ mlKemCt1088.extract 0 MlKem768.ctLen
    ++ anchorPqPk1952.extract 0 MlDsa65.pkLen
    ++ anchorRespPqSig3309.extract 0 MlDsa65.sigLen
    ++ u32LE nsmDoc.size.toUInt32
    ++ nsmDoc

def encodeReceiptV3Resp (rttMinUs rttP50Us unixS : UInt64) (samples : Array UInt64)
    (edSig64 pqSig3309 : ByteArray) : ByteArray := Id.run do
  let mut out := (ByteArray.empty.push rspReceiptV3)
    ++ u64LE rttMinUs
    ++ u64LE rttP50Us
    ++ u64LE unixS
    ++ u16LE samples.size.toUInt16
  for s in samples do
    out := out ++ u64LE s
  return out ++ edSig64.extract 0 64 ++ pqSig3309.extract 0 MlDsa65.sigLen

end PogAnchor.VsockWire
