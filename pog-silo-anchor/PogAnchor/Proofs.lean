import PogAnchor.Protocol
import PogAnchor.Service

/-! # Formal Proofs for the PoG Anchor Protocol and State Machine

Checked by `lake build` using only Lean's three standard axioms (no `sorry`). -/

namespace PogAnchor.Proofs

open PogAnchor.Protocol
open PogAnchor.VsockWire

theorem u16LE_size (n : UInt16) : (PogAnchor.Crypto.u16LE n).size = 2 := by
  simp [PogAnchor.Crypto.u16LE, ByteArray.size]

theorem u64LE_size (n : UInt64) : (PogAnchor.Crypto.u64LE n).size = 8 := by
  simp [PogAnchor.Crypto.u64LE, ByteArray.size]

theorem protocolMagic_size : protocolMagic.size = 4 := by decide
theorem punchMagic_size : punchMagic.size = 4 := by decide

theorem challenge_encode_size (p : ChallengePacket)
    (hn : p.nonce.size ≥ 32) (hc : p.cookiePrefix.size ≥ 8) :
    (ChallengePacket.encode p).size = packetSize := by
  simp [ChallengePacket.encode, packetSize]
  have h16 : (PogAnchor.Crypto.u16LE p.round).size = 2 := u16LE_size p.round
  have h64a : (PogAnchor.Crypto.u64LE p.sessionId).size = 8 := u64LE_size p.sessionId
  have h64b : (PogAnchor.Crypto.u64LE p.anchorTxNs).size = 8 := u64LE_size p.anchorTxNs
  have hExt1 : (p.nonce.extract 0 32).size = 32 := by
    simp [ByteArray.size_extract]; omega
  have hExt2 : (p.cookiePrefix.extract 0 8).size = 8 := by
    simp [ByteArray.size_extract]; omega
  have hMagic := protocolMagic_size
  omega

theorem response_encode_size (p : ResponsePacket)
    (hm : p.mac.size ≥ 32) (he : p.nonceEcho.size ≥ 8) :
    (ResponsePacket.encode p).size = packetSize := by
  simp [ResponsePacket.encode, packetSize]
  have h16 : (PogAnchor.Crypto.u16LE p.round).size = 2 := u16LE_size p.round
  have h64a : (PogAnchor.Crypto.u64LE p.sessionId).size = 8 := u64LE_size p.sessionId
  have h64b : (PogAnchor.Crypto.u64LE p.proverProcNs).size = 8 := u64LE_size p.proverProcNs
  have hExt1 : (p.mac.extract 0 32).size = 32 := by
    simp [ByteArray.size_extract]; omega
  have hExt2 : (p.nonceEcho.extract 0 8).size = 8 := by
    simp [ByteArray.size_extract]; omega
  have hMagic := protocolMagic_size
  omega

theorem punch_encode_size (p : UdpPunch) (hc : p.cookie.size ≥ 8) :
    (UdpPunch.encode p).size = punchPacketSize := by
  simp [UdpPunch.encode, punchPacketSize]
  have h64 : (PogAnchor.Crypto.u64LE p.sessionId).size = 8 := u64LE_size p.sessionId
  have hExt : (p.cookie.extract 0 8).size = 8 := by
    simp [ByteArray.size_extract]; omega
  have hMagic := punchMagic_size
  omega

/-- A receipt can only be produced from `.measuring` on the final round after MAC check passes. -/
theorem receipt_only_on_final_round
    (phase : ConnPhase) (body : ByteArray) (rttUs rMin rP50 : UInt64) (samples : Array UInt64)
    (h : stepPhase2Resp phase body rttUs = .complete rMin rP50 samples) :
    ∃ sess round nonce32 t0 prevSamples,
      phase = .measuring sess round nonce32 t0 prevSamples ∧
      round.toNat + 1 ≥ sess.totalRounds.toNat := by
  cases phase with
  | idle => simp [stepPhase2Resp] at h
  | awaitingConfirm _ => simp [stepPhase2Resp] at h
  | awaitingPunch _ => simp [stepPhase2Resp] at h
  | done => simp [stepPhase2Resp] at h
  | measuring sess round nonce32 t0 prevSamples =>
    simp [stepPhase2Resp] at h
    split at h
    · simp at h
    · split at h
      · simp at h
      · split at h
        · simp at h
        · split at h
          · simp at h
          · exact ⟨sess, round, nonce32, t0, prevSamples, rfl, by omega⟩

/-- Once a session reaches `.done`, no further Phase 2 response can advance or complete it. -/
theorem done_is_terminal (body : ByteArray) (rttUs : UInt64) :
    ∃ msg, stepPhase2Resp .done body rttUs = .error msg .done := by
  exact ⟨_, rfl⟩

end PogAnchor.Proofs
