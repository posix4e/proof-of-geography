import PogAnchor.Crypto.Hex

/-! # Pure Lean 4 Keccak-f[1600] & NIST FIPS 202 (SHA3-256, SHA3-512, SHAKE128, SHAKE256)

Standalone pure-Lean implementation using `UInt64` lane arithmetic for compatibility with
both hosted Lean (`pog-anchor-sim`, `pog-anchor-test`) and `silo-os`/`cluck` minimal bare-metal runtime. -/

namespace PogAnchor.Crypto.Keccak

private def rc : Array UInt64 := #[
  0x0000000000000001, 0x0000000000008082, 0x800000000000808a, 0x8000000080008000,
  0x000000000000808b, 0x0000000080000001, 0x8000000080008081, 0x8000000000008009,
  0x000000000000008a, 0x0000000000000088, 0x0000000080008009, 0x000000008000000a,
  0x000000008000808b, 0x800000000000008b, 0x8000000000008089, 0x8000000000008003,
  0x8000000000008002, 0x8000000000000080, 0x000000000000800a, 0x800000008000000a,
  0x8000000080008081, 0x8000000000008080, 0x0000000080000001, 0x8000000080008008
]

private def rhoOffsets : Array UInt64 := #[
   0,  1, 62, 28, 27,
  36, 44,  6, 55, 20,
   3, 10, 43, 25, 39,
  41, 45, 15, 21,  8,
  18,  2, 61, 56, 14
]

private def piTargets : Array Nat := #[
   0, 10, 20,  5, 15,
  16,  1, 11, 21,  6,
   7, 17,  2, 12, 22,
  23,  8, 18,  3, 13,
  14, 24,  9, 19,  4
]

@[inline] private def rotl64 (x n : UInt64) : UInt64 :=
  if n == 0 then x else (x <<< n) ||| (x >>> (64 - n))

def keccakF1600 (st : Array UInt64) : Array UInt64 := Id.run do
  let mut a := st
  let mut c := Array.replicate 5 (0 : UInt64)
  let mut d := Array.replicate 5 (0 : UInt64)
  let mut b := Array.replicate 25 (0 : UInt64)
  for r in [0:24] do
    -- θ
    for x in [0:5] do
      c := c.set! x (a[x]! ^^^ a[x + 5]! ^^^ a[x + 10]! ^^^ a[x + 15]! ^^^ a[x + 20]!)
    for x in [0:5] do
      let xp := (x + 1) % 5
      let xm := (x + 4) % 5
      d := d.set! x (c[xm]! ^^^ rotl64 c[xp]! 1)
    for y in [0:5] do
      let base := 5 * y
      for x in [0:5] do
        a := a.set! (base + x) (a[base + x]! ^^^ d[x]!)
    -- ρ and π
    for idx in [0:25] do
      b := b.set! piTargets[idx]! (rotl64 a[idx]! rhoOffsets[idx]!)
    -- χ
    for y in [0:5] do
      let base := 5 * y
      for x in [0:5] do
        let b0 := b[base + x]!
        let b1 := b[base + (x + 1) % 5]!
        let b2 := b[base + (x + 2) % 5]!
        a := a.set! (base + x) (b0 ^^^ ((~~~ b1) &&& b2))
    -- ι
    a := a.set! 0 (a[0]! ^^^ rc[r]!)
  return a

private def xorBlock (st : Array UInt64) (buf : ByteArray) (off len : Nat) : Array UInt64 := Id.run do
  let mut a := st
  let fullWords := len / 8
  for w in [0:fullWords] do
    a := a.set! w (a[w]! ^^^ readU64LE buf (off + 8 * w))
  let rem := len % 8
  if rem > 0 then
    let mut word : UInt64 := 0
    for k in [0:rem] do
      word := word ||| (buf[off + 8 * fullWords + k]!.toUInt64 <<< (8 * k).toUInt64)
    a := a.set! fullWords (a[fullWords]! ^^^ word)
  return a

private def xorByte (st : Array UInt64) (byteIdx : Nat) (val : UInt8) : Array UInt64 :=
  let wordIdx := byteIdx / 8
  let shift := (8 * (byteIdx % 8)).toUInt64
  st.set! wordIdx (st[wordIdx]! ^^^ (val.toUInt64 <<< shift))

private def readBlock (st : Array UInt64) (rate : Nat) : ByteArray := Id.run do
  let words := rate / 8
  let mut out := ByteArray.emptyWithCapacity rate
  for w in [0:words] do
    out := out ++ u64LE st[w]!
  return out

private def absorbAll (rate : Nat) (domainSep : UInt8) (msg : ByteArray) : Array UInt64 := Id.run do
  let mut st := Array.replicate 25 (0 : UInt64)
  let mut off := 0
  while off + rate ≤ msg.size do
    st := xorBlock st msg off rate
    st := keccakF1600 st
    off := off + rate
  let rem := msg.size - off
  if rem > 0 then
    st := xorBlock st msg off rem
  st := xorByte st rem domainSep
  st := xorByte st (rate - 1) 0x80
  return keccakF1600 st

def sponge (rate : Nat) (domainSep : UInt8) (msg : ByteArray) (outLen : Nat) : ByteArray := Id.run do
  let mut st := absorbAll rate domainSep msg
  let mut out := ByteArray.emptyWithCapacity outLen
  let mut first := true
  while out.size < outLen do
    if !first then
      st := keccakF1600 st
    first := false
    let blk := readBlock st rate
    let take := min rate (outLen - out.size)
    out := out ++ blk.extract 0 take
  return out

def sha3_256 (msg : ByteArray) : ByteArray :=
  sponge 136 0x06 msg 32

def sha3_512 (msg : ByteArray) : ByteArray :=
  sponge 72 0x06 msg 64

def shake128 (msg : ByteArray) (outLen : Nat) : ByteArray :=
  sponge 168 0x1F msg outLen

def shake256 (msg : ByteArray) (outLen : Nat) : ByteArray :=
  sponge 136 0x1F msg outLen

structure XofState where
  st : Array UInt64
  rate : Nat
  squeezedFirst : Bool := false

def XofState.init128 (seed : ByteArray) : XofState :=
  { st := absorbAll 168 0x1F seed, rate := 168, squeezedFirst := false }

def XofState.init256 (seed : ByteArray) : XofState :=
  { st := absorbAll 136 0x1F seed, rate := 136, squeezedFirst := false }

def XofState.squeezeBlock (x : XofState) : ByteArray × XofState :=
  let st' := if x.squeezedFirst then keccakF1600 x.st else x.st
  (readBlock st' x.rate, { x with st := st', squeezedFirst := true })

end PogAnchor.Crypto.Keccak
