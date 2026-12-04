import PogAnchor.Crypto.Hex
import PogAnchor.Crypto.Sha2
import PogAnchor.Crypto.Blake3
import PogAnchor.Crypto.Curve25519
import PogAnchor.Crypto.MlKem768
import PogAnchor.Crypto.MlDsa65
import Kernel.Nsm

/-! # Proof of Geography Protocol Primitives

Byte-for-byte compatible with `proof-of-geography/crates/pog-proto/src/wire.rs`
and `proof-of-geography/crates/pog-tee/src/types.rs`. -/

namespace PogAnchor.Protocol

open PogAnchor.Crypto

def protocolMagic : ByteArray := "POG1".toUTF8
def punchMagic : ByteArray := "POGP".toUTF8
def protocolVersion : UInt8 := 1
def phase1Version2 : UInt8 := 2
def phase1Version3 : UInt8 := 3
def msgTypeChallenge : UInt8 := 0x01
def msgTypeResponse : UInt8 := 0x02

def packetSize : Nat := 64
def punchPacketSize : Nat := 20
def maxRounds : Nat := 16

structure ChallengePacket where
  round : UInt16
  sessionId : UInt64
  anchorTxNs : UInt64
  nonce : ByteArray
  cookiePrefix : ByteArray
  deriving BEq

structure ResponsePacket where
  round : UInt16
  sessionId : UInt64
  proverProcNs : UInt64
  mac : ByteArray
  nonceEcho : ByteArray
  deriving BEq

structure UdpPunch where
  sessionId : UInt64
  cookie : ByteArray
  deriving BEq

def ChallengePacket.encode (p : ChallengePacket) : ByteArray :=
  protocolMagic
    |>.push protocolVersion
    |>.push msgTypeChallenge
    |>.append (u16LE p.round)
    |>.append (u64LE p.sessionId)
    |>.append (u64LE p.anchorTxNs)
    |>.append (p.nonce.extract 0 32)
    |>.append (p.cookiePrefix.extract 0 8)

def ChallengePacket.decode? (buf : ByteArray) : Option ChallengePacket :=
  if buf.size != packetSize then none
  else if buf.extract 0 4 != protocolMagic then none
  else if buf[4]! != protocolVersion || buf[5]! != msgTypeChallenge then none
  else some {
    round := readU16LE buf 6
    sessionId := readU64LE buf 8
    anchorTxNs := readU64LE buf 16
    nonce := buf.extract 24 56
    cookiePrefix := buf.extract 56 64
  }

def ResponsePacket.encode (p : ResponsePacket) : ByteArray :=
  protocolMagic
    |>.push protocolVersion
    |>.push msgTypeResponse
    |>.append (u16LE p.round)
    |>.append (u64LE p.sessionId)
    |>.append (u64LE p.proverProcNs)
    |>.append (p.mac.extract 0 32)
    |>.append (p.nonceEcho.extract 0 8)

def ResponsePacket.decode? (buf : ByteArray) : Option ResponsePacket :=
  if buf.size != packetSize then none
  else if buf.extract 0 4 != protocolMagic then none
  else if buf[4]! != protocolVersion || buf[5]! != msgTypeResponse then none
  else some {
    round := readU16LE buf 6
    sessionId := readU64LE buf 8
    proverProcNs := readU64LE buf 16
    mac := buf.extract 24 56
    nonceEcho := buf.extract 56 64
  }

def UdpPunch.encode (p : UdpPunch) : ByteArray :=
  punchMagic
    |>.append (u64LE p.sessionId)
    |>.append (p.cookie.extract 0 8)

def UdpPunch.decode? (buf : ByteArray) : Option UdpPunch :=
  if buf.size != punchPacketSize then none
  else if buf.extract 0 4 != punchMagic then none
  else some {
    sessionId := readU64LE buf 4
    cookie := buf.extract 12 20
  }

/-- `SHA-512("pog-tee-bind-v1" || pk32 || nonce)`. -/
def computeReportData (pk32 nonce : ByteArray) : ByteArray :=
  sha512 ("pog-tee-bind-v1".toUTF8 ++ pk32 ++ nonce)

/-- `BLAKE3_keyed(shared32, "pog-session-key-v1" || le64(sessionId) || epoch || proverPkHex || anchorId)`. -/
def deriveSessionKey (shared32 : ByteArray) (sessionId : UInt64)
    (epoch proverPkHex anchorId : ByteArray) : ByteArray :=
  let msg := "pog-session-key-v1".toUTF8
    ++ u64LE sessionId
    ++ epoch
    ++ proverPkHex
    ++ anchorId
  Blake3.keyedHash shared32 msg

/-- `BLAKE3_keyed(cookieSecret32, "pog-cookie-v1" || le64(sessionId) || peerIp)[0..8]`. -/
def computeReturnCookie (cookieSecret32 : ByteArray) (sessionId : UInt64) (peerIp : ByteArray) :
    ByteArray :=
  let digest := Blake3.keyedHash cookieSecret32 ("pog-cookie-v1".toUTF8 ++ u64LE sessionId ++ peerIp)
  digest.extract 0 8

/-- `BLAKE3_keyed(sessionKey32, le64(sessionId) || le16(round) || nonce32 || epoch)`. -/
def computeChallengeMac (sessionKey32 : ByteArray) (sessionId : UInt64) (round : UInt16)
    (nonce32 epoch : ByteArray) : ByteArray :=
  let msg := u64LE sessionId ++ u16LE round ++ nonce32 ++ epoch
  Blake3.keyedHash sessionKey32 msg

/-- Canonical `AnchorReceipt::signing_digest` matching `pog-proto/src/wire.rs` byte-for-byte. -/
def receiptSigningDigest
    (anchorId cloudProvider proverPkHex workloadMeasurementHex epochChallengeHex proverObservedIp : ByteArray)
    (rttMinUs rttP50Us : UInt64)
    (samples : Array UInt64)
    (measuredAtUnixS : UInt64) : ByteArray := Id.run do
  let sep := "|".toUTF8
  let mut buf := "pog-anchor-receipt-v1".toUTF8
    ++ anchorId ++ sep
    ++ cloudProvider ++ sep
    ++ proverPkHex ++ sep
    ++ workloadMeasurementHex ++ sep
    ++ epochChallengeHex ++ sep
    ++ proverObservedIp ++ sep
    ++ u64LE rttMinUs
    ++ u64LE rttP50Us
    ++ u32LE samples.size.toUInt32
  for s in samples do
    buf := buf ++ u64LE s
  buf := buf ++ u64LE measuredAtUnixS
  return sha256 buf

def signReceipt
    (seed32 : ByteArray)
    (anchorId cloudProvider proverPkHex workloadMeasurementHex epochChallengeHex proverObservedIp : ByteArray)
    (rttMinUs rttP50Us : UInt64)
    (samples : Array UInt64)
    (measuredAtUnixS : UInt64) : ByteArray :=
  let digest := receiptSigningDigest anchorId cloudProvider proverPkHex workloadMeasurementHex
    epochChallengeHex proverObservedIp rttMinUs rttP50Us samples measuredAtUnixS
  Curve25519.ed25519Sign seed32 digest

def receiptHybridPqDigest (edDigest32 : ByteArray) : ByteArray :=
  sha256 ("pog-anchor-receipt-pq-v1\n".toUTF8
    ++ edDigest32.extract 0 32
    ++ "ed25519+ml-dsa-65\nx25519+ml-kem-768".toUTF8)

def signReceiptHybrid
    (edSeed32 pqSk rnd32 : ByteArray)
    (anchorId cloudProvider proverPkHex workloadMeasurementHex epochChallengeHex proverObservedIp : ByteArray)
    (rttMinUs rttP50Us : UInt64)
    (samples : Array UInt64)
    (measuredAtUnixS : UInt64) : Except String (ByteArray × ByteArray) := do
  let digest := receiptSigningDigest anchorId cloudProvider proverPkHex workloadMeasurementHex
    epochChallengeHex proverObservedIp rttMinUs rttP50Us samples measuredAtUnixS
  let edSig := Curve25519.ed25519Sign edSeed32 digest
  let pqDigest := receiptHybridPqDigest digest
  let pqSig ← MlDsa65.signPog pqSk pqDigest rnd32
  return (edSig, pqSig)

def sortUInt64 (arr : Array UInt64) : Array UInt64 := Id.run do
  let mut a := arr
  for i in [1:a.size] do
    let key := a[i]!
    let mut j := i
    while j > 0 && a[j - 1]! > key do
      a := a.set! j a[j - 1]!
      j := j - 1
    a := a.set! j key
  return a

def writeLp (b : ByteArray) : ByteArray :=
  u32LE b.size.toUInt32 ++ b

def ctEq (a b : ByteArray) : Bool := Id.run do
  if a.size != b.size then return false
  let mut diff : UInt8 := 0
  for i in [0:a.size] do
    diff := diff ||| (a[i]! ^^^ b[i]!)
  return diff == 0

private def lowOrderX25519Points : Array ByteArray := #[
  ByteArray.mk (Array.replicate 32 0),
  ByteArray.mk (#[0x01] ++ Array.replicate 31 0),
  ByteArray.mk #[0xe0, 0xeb, 0x7a, 0x7c, 0x3b, 0x41, 0xb8, 0xae, 0x16, 0x56, 0xe3, 0xfa, 0xf1, 0x9f, 0xc4, 0x6a,
                 0xda, 0x09, 0x8d, 0xeb, 0x9c, 0x32, 0xb1, 0xfd, 0x86, 0x62, 0x05, 0x16, 0x5f, 0x49, 0xb8, 0x00],
  ByteArray.mk #[0x5f, 0x9c, 0x95, 0xbc, 0xa3, 0x50, 0x8c, 0x24, 0xb1, 0xd0, 0xb1, 0x55, 0x9c, 0x83, 0xef, 0x5b,
                 0x04, 0x44, 0x5c, 0xc4, 0x58, 0x1c, 0x8e, 0x86, 0xd8, 0x22, 0x4e, 0xdd, 0xd0, 0x9f, 0x11, 0x57],
  ByteArray.mk (#[0xec] ++ Array.replicate 30 0xff ++ #[0x7f]),
  ByteArray.mk (#[0xed] ++ Array.replicate 30 0xff ++ #[0x7f]),
  ByteArray.mk (#[0xee] ++ Array.replicate 30 0xff ++ #[0x7f])
]

def validateX25519PublicKey (pk : ByteArray) : Except String Unit := do
  if pk.size != 32 then throw "X25519 public key must be 32 bytes"
  let masked := pk.set! 31 (pk[31]! &&& 0x7f)
  for bad in lowOrderX25519Points do
    if ctEq masked bad then
      throw "rejected low-order X25519 public key"

def computeCheckedX25519 (sk peerPk : ByteArray) : Except String ByteArray := do
  if sk.size != 32 then throw "X25519 secret key must be 32 bytes"
  validateX25519PublicKey peerPk
  let shared := Curve25519.x25519 sk peerPk
  if ctEq shared (ByteArray.mk (Array.replicate 32 0)) then
    throw "rejected all-zero X25519 shared secret"
  return shared

def computeAnchorQuoteNonceV2 (epochBytes proverNonce32 : ByteArray) : ByteArray :=
  sha256 (writeLp "POG-PHASE1-ANCHOR-QUOTE-NONCE-V2".toUTF8 ++ writeLp epochBytes ++ proverNonce32.extract 0 32)

def computeProverInitHashV2
    (proverPk32 proverMeasBytes proverRd64 : ByteArray)
    (targetAnchorId : ByteArray) (targetAnchorPk32 epochBytes proverNonce32 proverEph32 : ByteArray)
    (proverUdpPort rounds : UInt16) : ByteArray :=
  let buf := writeLp "POG-PHASE1-PROVER-INIT-V2".toUTF8
    |>.push phase1Version2
    |>.append (writeLp "prover".toUTF8)
    |>.append (writeLp "anchor".toUTF8)
    |>.append (proverPk32.extract 0 32)
    |>.append (writeLp proverMeasBytes)
    |>.append (proverRd64.extract 0 64)
    |>.append (writeLp targetAnchorId)
    |>.append (targetAnchorPk32.extract 0 32)
    |>.append (writeLp epochBytes)
    |>.append (proverNonce32.extract 0 32)
    |>.append (proverEph32.extract 0 32)
    |>.append (u16LE proverUdpPort)
    |>.append (u16LE rounds)
  sha256 buf

def computeAnchorRespHashV2
    (proverInitHash32 : ByteArray) (sessionId : UInt64)
    (anchorId : ByteArray) (anchorPk32 anchorMeasBytes anchorRd64 anchorNonce32 anchorEph32 cookie8 : ByteArray)
    (anchorUdpPort negotiatedRounds : UInt16) : ByteArray :=
  let buf := writeLp "POG-PHASE1-ANCHOR-RESP-V2".toUTF8
    |>.push phase1Version2
    |>.append (writeLp "anchor".toUTF8)
    |>.append (writeLp "prover".toUTF8)
    |>.append (proverInitHash32.extract 0 32)
    |>.append (u64LE sessionId)
    |>.append (writeLp anchorId)
    |>.append (anchorPk32.extract 0 32)
    |>.append (writeLp anchorMeasBytes)
    |>.append (anchorRd64.extract 0 64)
    |>.append (anchorNonce32.extract 0 32)
    |>.append (anchorEph32.extract 0 32)
    |>.append (cookie8.extract 0 8)
    |>.append (u16LE anchorUdpPort)
    |>.append (u16LE negotiatedRounds)
  sha256 buf

structure HandshakeSessionKeysV2 where
  handshakeTranscriptHash : ByteArray
  phase2MacKey : ByteArray
  anchorConfirmMac : ByteArray
  proverConfirmMac : ByteArray
  deriving BEq

def deriveHandshakeKeysV2 (shared32 hsHash32 : ByteArray) : Except String HandshakeSessionKeysV2 := do
  if shared32.size != 32 || hsHash32.size != 32 then
    throw "shared secret and handshake hash must be 32 bytes"
  if ctEq shared32 (ByteArray.mk (Array.replicate 32 0)) then
    throw "rejected all-zero X25519 shared secret"
  let masterKey := Blake3.keyedHash shared32 ("POG-PHASE1-SESSION-KEYS-V2".toUTF8 ++ hsHash32)
  let phase2MacKey := Blake3.keyedHash masterKey ("POG-KEY-PHASE2-MAC-V2".toUTF8 ++ hsHash32)
  let anchorConfirmMac := Blake3.keyedHash masterKey ("POG-PHASE1-ANCHOR-CONFIRM-V2".toUTF8 ++ hsHash32)
  let proverConfirmMac := Blake3.keyedHash masterKey ("POG-PHASE1-PROVER-CONFIRM-V2".toUTF8 ++ hsHash32)
  return { handshakeTranscriptHash := hsHash32, phase2MacKey, anchorConfirmMac, proverConfirmMac }

def computeProverInitHashV3
    (proverPk32 proverMeasBytes proverRd64 : ByteArray)
    (targetAnchorId : ByteArray) (targetAnchorPk32 epochBytes proverNonce32 proverEph32 : ByteArray)
    (proverUdpPort rounds : UInt16)
    (proverMlKemEk proverPqPk : ByteArray) : ByteArray :=
  let buf := writeLp "POG-PHASE1-PROVER-INIT-V3".toUTF8
    |>.push phase1Version3
    |>.append (writeLp "prover".toUTF8)
    |>.append (writeLp "anchor".toUTF8)
    |>.append (proverPk32.extract 0 32)
    |>.append (writeLp proverMeasBytes)
    |>.append (proverRd64.extract 0 64)
    |>.append (writeLp targetAnchorId)
    |>.append (targetAnchorPk32.extract 0 32)
    |>.append (writeLp epochBytes)
    |>.append (proverNonce32.extract 0 32)
    |>.append (proverEph32.extract 0 32)
    |>.append (u16LE proverUdpPort)
    |>.append (u16LE rounds)
    |>.append (writeLp "x25519+ml-kem-768".toUTF8)
    |>.append (writeLp "ed25519+ml-dsa-65".toUTF8)
    |>.append (proverMlKemEk.extract 0 MlKem768.ekLen)
    |>.append (proverPqPk.extract 0 MlDsa65.pkLen)
  sha256 buf

def computeAnchorRespHashV3
    (proverInitHash32 : ByteArray) (sessionId : UInt64)
    (anchorId : ByteArray) (anchorPk32 anchorMeasBytes anchorRd64 anchorNonce32 anchorEph32 cookie8 : ByteArray)
    (anchorUdpPort negotiatedRounds : UInt16)
    (anchorMlKemCt anchorPqPk : ByteArray) : ByteArray :=
  let buf := writeLp "POG-PHASE1-ANCHOR-RESP-V3".toUTF8
    |>.push phase1Version3
    |>.append (writeLp "anchor".toUTF8)
    |>.append (writeLp "prover".toUTF8)
    |>.append (proverInitHash32.extract 0 32)
    |>.append (u64LE sessionId)
    |>.append (writeLp anchorId)
    |>.append (anchorPk32.extract 0 32)
    |>.append (writeLp anchorMeasBytes)
    |>.append (anchorRd64.extract 0 64)
    |>.append (anchorNonce32.extract 0 32)
    |>.append (anchorEph32.extract 0 32)
    |>.append (cookie8.extract 0 8)
    |>.append (u16LE anchorUdpPort)
    |>.append (u16LE negotiatedRounds)
    |>.append (writeLp "x25519+ml-kem-768".toUTF8)
    |>.append (writeLp "ed25519+ml-dsa-65".toUTF8)
    |>.append (anchorMlKemCt.extract 0 MlKem768.ctLen)
    |>.append (anchorPqPk.extract 0 MlDsa65.pkLen)
  sha256 buf

def deriveHandshakeKeysV3 (sharedX25519 ssMlKem hsHash32 : ByteArray) : Except String HandshakeSessionKeysV2 := do
  if sharedX25519.size != 32 || ssMlKem.size != 32 || hsHash32.size != 32 then
    throw "shared secrets and handshake hash must be 32 bytes"
  let zeros := ByteArray.mk (Array.replicate 32 0)
  if ctEq sharedX25519 zeros then
    throw "rejected all-zero X25519 shared secret"
  if ctEq ssMlKem zeros then
    throw "rejected all-zero ML-KEM-768 shared secret"
  let masterKey := Blake3.hash ("POG-PHASE1-HYBRID-KEM-V3".toUTF8 ++ ssMlKem ++ sharedX25519 ++ hsHash32)
  let phase2MacKey := Blake3.keyedHash masterKey ("POG-PHASE2-MAC-KEY-V3".toUTF8 ++ hsHash32)
  let anchorConfirmMac := Blake3.keyedHash masterKey ("POG-PHASE1-ANCHOR-CONFIRM-V3".toUTF8 ++ hsHash32)
  let proverConfirmMac := Blake3.keyedHash masterKey ("POG-PHASE1-PROVER-CONFIRM-V3".toUTF8 ++ hsHash32)
  return { handshakeTranscriptHash := hsHash32, phase2MacKey, anchorConfirmMac, proverConfirmMac }

def attestPopMessage (anchorId normNonceHex measurementHex : ByteArray) : ByteArray :=
  let nl := "\n".toUTF8
  "POG-ATTEST-POP-V1\n".toUTF8 ++ anchorId ++ nl ++ normNonceHex ++ nl ++ measurementHex ++ nl

private def findMapBstrByUintKey : (fuel : Nat) → Kernel.Nsm.Cursor → (left : Option Nat) → Nat → Option ByteArray
  | 0, _, _, _ => none
  | _ + 1, _, some 0, _ => none
  | fuel + 1, c, left, targetKey =>
    if c.pos ≥ c.input.size then none else
    if c.input[c.pos]! == 0xFF then none else
    match c.head? with
    | some (0, k, vc) =>
      if k == targetKey then
        match vc.string? 2 with
        | some (val, _) => some val
        | none => none
      else
        match vc.skip? with
        | none => none
        | some next => findMapBstrByUintKey fuel next (left.map (· - 1)) targetKey
    | _ =>
      match c.skip? with
      | none => none
      | some vc =>
        match vc.skip? with
        | none => none
        | some next => findMapBstrByUintKey fuel next (left.map (· - 1)) targetKey

private def findPcrsInDocMap : (fuel : Nat) → Kernel.Nsm.Cursor → (left : Option Nat) → Option ByteArray
  | 0, _, _ => none
  | _ + 1, _, some 0 => none
  | fuel + 1, c, left =>
    if c.pos ≥ c.input.size then none else
    if c.input[c.pos]! == 0xFF then none else
    match c.string? 3 with
    | none => none
    | some (name, vc) =>
      if name == "pcrs".toUTF8 then
        if vc.pos ≥ vc.input.size then none
        else if vc.input[vc.pos]! == 0xBF then
          findMapBstrByUintKey (vc.input.size + 1) { vc with pos := vc.pos + 1 } none 0
        else
          match vc.head? with
          | some (5, entries, mapCursor) =>
            findMapBstrByUintKey (vc.input.size + 1) mapCursor (some entries) 0
          | _ => none
      else
        match vc.skip? with
        | none => none
        | some next => findPcrsInDocMap fuel next (left.map (· - 1))

/-- Extract PCR0 (48 bytes) from a COSE_Sign1 NSM attestation document payload. -/
def extractNitroPcr0? (document : ByteArray) : Option ByteArray := do
  if document.size > Kernel.Nsm.maxResponse then none
  let c : Kernel.Nsm.Cursor := { input := document, pos := 0 }
  let c := if document.size > 0 && document[0]! == 0xD2 then { c with pos := 1 } else c
  let (major, members, c) ← c.head?
  if major != 4 || members != 4 then none
  let c ← c.skip?
  let c ← c.skip?
  let (payload, _) ← c.string? 2
  let p : Kernel.Nsm.Cursor := { input := payload, pos := 0 }
  if payload.size == 0 then none
  if payload[0]! == 0xBF then findPcrsInDocMap (payload.size + 1) { p with pos := 1 } none
  else
    let (major, entries, p) ← p.head?
    if major != 5 then none
    findPcrsInDocMap (payload.size + 1) p (some entries)

end PogAnchor.Protocol
