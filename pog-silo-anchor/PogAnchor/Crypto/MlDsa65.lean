import PogAnchor.Crypto.Keccak
import PogAnchor.Crypto.Hex

/-! # Pure Lean 4 NIST FIPS 204 ML-DSA-65

Implements ML-DSA-65 (`PK_LEN = 1952`, `SK_LEN = 4032`, `SIG_LEN = 3309`, `c_tilde = 48B`)
matching final NIST FIPS 204 (including `(k, l)` domain separation in `KeyGen_internal`,
`(0x00 || len(ctx) || ctx || msg)` pure ML-DSA domain prefix, and strict hint unpack checks).
Uses `UInt64` modular arithmetic over `q = 8380417` for `silo-os`/`cluck` compatibility. -/

namespace PogAnchor.Crypto.MlDsa65

open PogAnchor.Crypto
open PogAnchor.Crypto.Keccak

def pkLen : Nat := 1952
def skLen : Nat := 4032
def sigLen : Nat := 3309
def pogContext : ByteArray := "POG-ML-DSA-65-V1".toUTF8

private def q : UInt64 := 8380417
private def halfQ : UInt64 := 4190208
private def invScale : UInt64 := 8347681 -- 256^-1 mod 8380417
private def kDim : Nat := 6
private def lDim : Nat := 5
private def tau : Nat := 49
private def gamma1 : UInt64 := 524288 -- 2^19
private def gamma2 : UInt64 := 261888 -- (q - 1) / 32
private def twoGamma2 : UInt64 := 523776
private def beta : UInt64 := 196 -- tau * eta (49 * 4)
private def omega : Nat := 55
private def cTildeLen : Nat := 48
private def eta : UInt64 := 4

@[inline] private def addQ (a b : UInt64) : UInt64 :=
  let s := a + b
  if s >= q then s - q else s

@[inline] private def subQ (a b : UInt64) : UInt64 :=
  if a >= b then a - b else a + q - b

@[inline] private def mulQ (a b : UInt64) : UInt64 :=
  (a * b) % q

@[inline] private def absCentered (a : UInt64) : UInt64 :=
  if a > halfQ then q - a else a

private def bitRev8 (x : Nat) : Nat :=
  ((x &&& 1) <<< 7) |||
  (((x >>> 1) &&& 1) <<< 6) |||
  (((x >>> 2) &&& 1) <<< 5) |||
  (((x >>> 3) &&& 1) <<< 4) |||
  (((x >>> 4) &&& 1) <<< 3) |||
  (((x >>> 5) &&& 1) <<< 2) |||
  (((x >>> 6) &&& 1) <<< 1) |||
  ((x >>> 7) &&& 1)

private def powModQ (base exp : Nat) : UInt64 := Id.run do
  let mut res : UInt64 := 1
  let mut b : UInt64 := (base.toUInt64) % q
  let mut e := exp
  while e > 0 do
    if (e &&& 1) == 1 then
      res := mulQ res b
    b := mulQ b b
    e := e >>> 1
  return res

private def zetas : Array UInt64 := Id.run do
  let mut arr := Array.replicate 256 (0 : UInt64)
  for i in [0:256] do
    arr := arr.set! i (powModQ 1753 (bitRev8 i))
  return arr

abbrev Poly := Array UInt64 -- length 256

private def zeroPoly : Poly := Array.replicate 256 (0 : UInt64)

private def polyAdd (a b : Poly) : Poly := Id.run do
  let mut out := zeroPoly
  for i in [0:256] do
    out := out.set! i (addQ a[i]! b[i]!)
  return out

private def polySub (a b : Poly) : Poly := Id.run do
  let mut out := zeroPoly
  for i in [0:256] do
    out := out.set! i (subQ a[i]! b[i]!)
  return out

private def polyPointwise (a b : Poly) : Poly := Id.run do
  let mut out := zeroPoly
  for i in [0:256] do
    out := out.set! i (mulQ a[i]! b[i]!)
  return out

private def ntt (wIn : Poly) : Poly := Id.run do
  let mut w := wIn
  let mut m := 0
  let mut len := 128
  while len >= 1 do
    let mut start := 0
    while start < 256 do
      m := m + 1
      let z := zetas[m]!
      for j in [start:start + len] do
        let t := mulQ z w[j + len]!
        let wj := w[j]!
        w := w.set! (j + len) (subQ wj t)
        w := w.set! j (addQ wj t)
      start := start + 2 * len
    len := len / 2
  return w

private def invNtt (wIn : Poly) : Poly := Id.run do
  let mut w := wIn
  let mut m := 256
  let mut len := 1
  while len < 256 do
    let mut start := 0
    while start < 256 do
      m := m - 1
      let z := zetas[m]!
      for j in [start:start + len] do
        let t := w[j]!
        let wjLen := w[j + len]!
        w := w.set! j (addQ t wjLen)
        w := w.set! (j + len) (mulQ z (subQ wjLen t))
      start := start + 2 * len
    len := len * 2
  for j in [0:256] do
    w := w.set! j (mulQ w[j]! invScale)
  return w

private def polyInfNorm (a : Poly) : UInt64 := Id.run do
  let mut mx : UInt64 := 0
  for i in [0:256] do
    let v := absCentered a[i]!
    if v > mx then mx := v
  return mx

private def power2Round (r : UInt64) : UInt64 × UInt64 :=
  let r0u := r &&& 8191 -- mod 2^13
  if r0u > 4096 then
    let r0 := q + r0u - 8192
    let r1 := (r + 8192 - r0u) >>> 13
    (r1, r0)
  else
    let r1 := (r - r0u) >>> 13
    (r1, r0u)

private def decompose (r : UInt64) : UInt64 × UInt64 :=
  let r0Mod := r % twoGamma2
  if r0Mod > gamma2 then
    let r0Neg := twoGamma2 - r0Mod
    let sum := r + r0Neg
    if sum == q - 1 then
      (0, q - r0Neg - 1)
    else
      (sum / twoGamma2, q - r0Neg)
  else
    let diff := r - r0Mod
    if diff == q - 1 then
      (0, if r0Mod == 0 then q - 1 else r0Mod - 1)
    else
      (diff / twoGamma2, r0Mod)

@[inline] private def highBits (r : UInt64) : UInt64 :=
  (decompose r).1

@[inline] private def lowBits (r : UInt64) : UInt64 :=
  (decompose r).2

@[inline] private def makeHint (z r : UInt64) : Bool :=
  highBits r != highBits (addQ r z)

@[inline] private def useHint (h : Bool) (r : UInt64) : UInt64 :=
  let (r1, r0) := decompose r
  if !h then r1
  else if r0 > 0 && r0 <= gamma2 then (r1 + 1) % 16
  else (r1 + 15) % 16

private def rejNttPoly (rho : ByteArray) (j i : UInt8) : Poly := Id.run do
  let mut xof := XofState.init128 (rho.push j |>.push i)
  let mut a := zeroPoly
  let mut cnt := 0
  let mut buf := ByteArray.empty
  let mut pos := 0
  while cnt < 256 do
    if pos + 3 > buf.size then
      let (blk, xof') := xof.squeezeBlock
      xof := xof'
      buf := buf.extract pos buf.size ++ blk
      pos := 0
    let b0 := buf[pos]!.toUInt64
    let b1 := buf[pos + 1]!.toUInt64
    let b2 := (buf[pos + 2]! &&& 0x7f).toUInt64
    pos := pos + 3
    let val := b0 + (b1 <<< 8) + (b2 <<< 16)
    if val < q then
      a := a.set! cnt val
      cnt := cnt + 1
  return a

private def expandA (rho : ByteArray) : Array (Array Poly) := Id.run do
  let mut mat : Array (Array Poly) := #[]
  for i in [0:kDim] do
    let mut row : Array Poly := #[]
    for j in [0:lDim] do
      row := row.push (rejNttPoly rho j.toUInt8 i.toUInt8)
    mat := mat.push row
  return mat

private def rejBoundedPoly (rhoPrime : ByteArray) (nonce : UInt16) : Poly := Id.run do
  let mut xof := XofState.init256 (rhoPrime ++ u16LE nonce)
  let mut a := zeroPoly
  let mut cnt := 0
  let mut buf := ByteArray.empty
  let mut pos := 0
  while cnt < 256 do
    if pos >= buf.size then
      let (blk, xof') := xof.squeezeBlock
      xof := xof'
      buf := blk
      pos := 0
    let byte := buf[pos]!
    pos := pos + 1
    let z0 := (byte &&& 0x0f).toUInt64
    let z1 := (byte >>> 4).toUInt64
    if z0 < 9 then
      a := a.set! cnt (subQ eta z0)
      cnt := cnt + 1
    if z1 < 9 && cnt < 256 then
      a := a.set! cnt (subQ eta z1)
      cnt := cnt + 1
  return a

private def sampleInBall (cTilde : ByteArray) : Poly := Id.run do
  let mut xof := XofState.init256 cTilde
  let (blk0, xof') := xof.squeezeBlock
  xof := xof'
  let mut signs := readU64LE blk0 0
  let mut buf := blk0
  let mut pos := 8
  let mut c := zeroPoly
  for i in [256 - tau : 256] do
    let mut j := 256
    while j > i do
      if pos >= buf.size then
        let (blk, xof'') := xof.squeezeBlock
        xof := xof''
        buf := blk
        pos := 0
      let b := buf[pos]!.toNat
      pos := pos + 1
      if b <= i then
        j := b
    let cj := c[j]!
    c := c.set! i cj
    c := c.set! j (if (signs &&& 1) == 1 then q - 1 else 1)
    signs := signs >>> 1
  return c

private def simpleBitPack (w : Poly) (bitsPerCoeff : Nat) : ByteArray := Id.run do
  let totalBytes := 32 * bitsPerCoeff
  let mut out := ByteArray.mk (Array.replicate totalBytes 0)
  for i in [0:256] do
    let v := w[i]!
    for b in [0:bitsPerCoeff] do
      if ((v >>> b.toUInt64) &&& 1) == 1 then
        let bitPos := i * bitsPerCoeff + b
        let byteIdx := bitPos / 8
        let bitOff := (bitPos % 8).toUInt8
        out := out.set! byteIdx (out[byteIdx]! ||| ((1 : UInt8) <<< bitOff))
  return out

private def simpleBitUnpack (bytes : ByteArray) (off bitsPerCoeff : Nat) : Poly := Id.run do
  let mut out := zeroPoly
  for i in [0:256] do
    let mut v : UInt64 := 0
    for b in [0:bitsPerCoeff] do
      let bitPos := i * bitsPerCoeff + b
      let byteIdx := off + bitPos / 8
      let bitOff := (bitPos % 8).toUInt8
      let bit := ((bytes[byteIdx]! >>> bitOff) &&& 1).toUInt64
      v := v ||| (bit <<< b.toUInt64)
    out := out.set! i v
  return out

private def bitPackCentered (w : Poly) (bound : UInt64) (_bitsPerCoeff : Nat) : Poly := Id.run do
  let mut mapped := zeroPoly
  for i in [0:256] do
    mapped := mapped.set! i (subQ bound w[i]!)
  return mapped

private def packEtaPoly (w : Poly) : ByteArray :=
  simpleBitPack (bitPackCentered w eta 4) 4

private def unpackEtaPoly (bytes : ByteArray) (off : Nat) : Poly := Id.run do
  let raw := simpleBitUnpack bytes off 4
  let mut out := zeroPoly
  for i in [0:256] do
    out := out.set! i (subQ eta raw[i]!)
  return out

private def packT0Poly (w : Poly) : ByteArray :=
  simpleBitPack (bitPackCentered w 4096 13) 13

private def unpackT0Poly (bytes : ByteArray) (off : Nat) : Poly := Id.run do
  let raw := simpleBitUnpack bytes off 13
  let mut out := zeroPoly
  for i in [0:256] do
    out := out.set! i (subQ 4096 raw[i]!)
  return out

private def packZPoly (w : Poly) : ByteArray :=
  simpleBitPack (bitPackCentered w gamma1 20) 20

private def unpackZPoly (bytes : ByteArray) (off : Nat) : Poly := Id.run do
  let raw := simpleBitUnpack bytes off 20
  let mut out := zeroPoly
  for i in [0:256] do
    out := out.set! i (subQ gamma1 raw[i]!)
  return out

private def expandMask (rhoPrime : ByteArray) (kappa : Nat) : Array Poly := Id.run do
  let mut y : Array Poly := #[]
  for r in [0:lDim] do
    let bytes := shake256 (rhoPrime ++ u16LE (kappa + r).toUInt16) 640
    y := y.push (unpackZPoly bytes 0)
  return y

private def w1Encode (w1 : Array Poly) : ByteArray := Id.run do
  let mut out := ByteArray.emptyWithCapacity (kDim * 128)
  for i in [0:kDim] do
    out := out ++ simpleBitPack w1[i]! 4
  return out

private def hintBitPack (h : Array (Array Bool)) : ByteArray := Id.run do
  let mut out := ByteArray.mk (Array.replicate (omega + kDim) 0)
  let mut idx := 0
  for i in [0:kDim] do
    for j in [0:256] do
      if h[i]![j]! then
        out := out.set! idx j.toUInt8
        idx := idx + 1
    out := out.set! (omega + i) idx.toUInt8
  return out

private def hintBitUnpack? (y : ByteArray) (off : Nat) : Option (Array (Array Bool)) := do
  let mut h : Array (Array Bool) := #[]
  for _ in [0:kDim] do
    h := h.push (Array.replicate 256 false)
  let mut idx := 0
  for i in [0:kDim] do
    let limit := y[off + omega + i]!.toNat
    if limit < idx || limit > omega then none
    let first := idx
    while idx < limit do
      let pos := y[off + idx]!.toNat
      if idx > first && y[off + idx - 1]!.toNat >= pos then none
      h := h.set! i (h[i]!.set! pos true)
      idx := idx + 1
  for j in [idx:omega] do
    if y[off + j]! != 0 then none
  return h

private def matVecMulNtt (aHat : Array (Array Poly)) (vHat : Array Poly) : Array Poly := Id.run do
  let mut out : Array Poly := #[]
  for i in [0:kDim] do
    let mut acc := zeroPoly
    for j in [0:lDim] do
      acc := polyAdd acc (polyPointwise aHat[i]![j]! vHat[j]!)
    out := out.push acc
  return out

/-- Deterministic FIPS 204 `ML-DSA-65.KeyGen_internal(xi32)` returning `(pk_1952, sk_4032)`. -/
def keygenFromSeed (seed32 : ByteArray) : Except String (ByteArray × ByteArray) := do
  if seed32.size != 32 then
    throw "ML-DSA-65 seed must be 32 bytes"
  let expanded := shake256 (seed32.push kDim.toUInt8 |>.push lDim.toUInt8) 128
  let rho := expanded.extract 0 32
  let rhoPrime := expanded.extract 32 96
  let kKey := expanded.extract 96 128

  let aHat := expandA rho
  let mut s1 : Array Poly := #[]
  for r in [0:lDim] do
    s1 := s1.push (rejBoundedPoly rhoPrime r.toUInt16)
  let mut s2 : Array Poly := #[]
  for r in [0:kDim] do
    s2 := s2.push (rejBoundedPoly rhoPrime (lDim + r).toUInt16)

  let mut s1Hat : Array Poly := #[]
  for r in [0:lDim] do
    s1Hat := s1Hat.push (ntt s1[r]!)
  let as1Hat := matVecMulNtt aHat s1Hat
  let mut t1 : Array Poly := #[]
  let mut t0 : Array Poly := #[]
  for i in [0:kDim] do
    let ti := polyAdd (invNtt as1Hat[i]!) s2[i]!
    let mut t1i := zeroPoly
    let mut t0i := zeroPoly
    for j in [0:256] do
      let (hi, lo) := power2Round ti[j]!
      t1i := t1i.set! j hi
      t0i := t0i.set! j lo
    t1 := t1.push t1i
    t0 := t0.push t0i

  let mut pk := rho
  for i in [0:kDim] do
    pk := pk ++ simpleBitPack t1[i]! 10
  let tr := shake256 pk 64

  let mut sk := rho ++ kKey ++ tr
  for i in [0:lDim] do
    sk := sk ++ packEtaPoly s1[i]!
  for i in [0:kDim] do
    sk := sk ++ packEtaPoly s2[i]!
  for i in [0:kDim] do
    sk := sk ++ packT0Poly t0[i]!
  return (pk, sk)

private def buildPrefixedMsg (ctx msg : ByteArray) : Except String ByteArray := do
  if ctx.size > 255 then
    throw "ML-DSA-65 context exceeds 255 bytes"
  return ((ByteArray.empty.push 0x00).push ctx.size.toUInt8) ++ ctx ++ msg

/-- FIPS 204 `ML-DSA-65.Sign` (`M' = 0x00 || len(ctx) || ctx || msg`) using `rnd32` (32B random or zeros). -/
def signWithContext (sk msg ctx rnd32 : ByteArray) : Except String ByteArray := do
  if sk.size != skLen then
    throw s!"ML-DSA-65 secret key must be {skLen} bytes"
  if rnd32.size != 32 then
    throw "ML-DSA-65 signing randomness must be 32 bytes"
  let mPrime ← buildPrefixedMsg ctx msg

  let rho := sk.extract 0 32
  let kKey := sk.extract 32 64
  let tr := sk.extract 64 128
  let mut off := 128
  let mut s1Hat : Array Poly := #[]
  for _ in [0:lDim] do
    s1Hat := s1Hat.push (ntt (unpackEtaPoly sk off))
    off := off + 128
  let mut s2Hat : Array Poly := #[]
  for _ in [0:kDim] do
    s2Hat := s2Hat.push (ntt (unpackEtaPoly sk off))
    off := off + 128
  let mut t0Hat : Array Poly := #[]
  for _ in [0:kDim] do
    t0Hat := t0Hat.push (ntt (unpackT0Poly sk off))
    off := off + 416

  let aHat := expandA rho
  let mu := shake256 (tr ++ mPrime) 64
  let rhoPrime := shake256 (kKey ++ rnd32 ++ mu) 64

  let mut kappa : Nat := 0
  while kappa < 65535 do
    let y := expandMask rhoPrime kappa
    kappa := kappa + lDim
    let mut yHat : Array Poly := #[]
    for r in [0:lDim] do
      yHat := yHat.push (ntt y[r]!)
    let ayHat := matVecMulNtt aHat yHat
    let mut w : Array Poly := #[]
    let mut w1 : Array Poly := #[]
    for i in [0:kDim] do
      let wi := invNtt ayHat[i]!
      w := w.push wi
      let mut w1i := zeroPoly
      for j in [0:256] do
        w1i := w1i.set! j (highBits wi[j]!)
      w1 := w1.push w1i

    let cTilde := shake256 (mu ++ w1Encode w1) cTildeLen
    let cHat := ntt (sampleInBall cTilde)

    let mut z : Array Poly := #[]
    let mut zOk := true
    for r in [0:lDim] do
      let cs1 := invNtt (polyPointwise cHat s1Hat[r]!)
      let zr := polyAdd y[r]! cs1
      if polyInfNorm zr >= gamma1 - beta then
        zOk := false
      z := z.push zr
    if !zOk then continue

    let mut r0Ok := true
    let mut cs2All : Array Poly := #[]
    for i in [0:kDim] do
      let cs2 := invNtt (polyPointwise cHat s2Hat[i]!)
      cs2All := cs2All.push cs2
      let wMinusCs2 := polySub w[i]! cs2
      let mut r0Max : UInt64 := 0
      for j in [0:256] do
        let v := absCentered (lowBits wMinusCs2[j]!)
        if v > r0Max then r0Max := v
      if r0Max >= gamma2 - beta then
        r0Ok := false
    if !r0Ok then continue

    let mut ct0Ok := true
    let mut hints : Array (Array Bool) := #[]
    let mut hintWeight : Nat := 0
    for i in [0:kDim] do
      let ct0 := invNtt (polyPointwise cHat t0Hat[i]!)
      if polyInfNorm ct0 >= gamma2 then
        ct0Ok := false
      let wMinusCs2 := polySub w[i]! cs2All[i]!
      let target := polyAdd wMinusCs2 ct0
      let mut hi := Array.replicate 256 false
      for j in [0:256] do
        let negCt0 := subQ 0 ct0[j]!
        if makeHint negCt0 target[j]! then
          hi := hi.set! j true
          hintWeight := hintWeight + 1
      hints := hints.push hi
    if !ct0Ok || hintWeight > omega then continue

    let mut sig := cTilde
    for r in [0:lDim] do
      sig := sig ++ packZPoly z[r]!
    sig := sig ++ hintBitPack hints
    return sig

  throw "ML-DSA-65 signing loop exceeded iteration bound"

/-- FIPS 204 `ML-DSA-65.Verify` (`M' = 0x00 || len(ctx) || ctx || msg`). -/
def verifyWithContext (pk msg sig ctx : ByteArray) : Bool := Id.run do
  if pk.size != pkLen || sig.size != sigLen || ctx.size > 255 then
    return false
  let mPrime := ((ByteArray.empty.push 0x00).push ctx.size.toUInt8) ++ ctx ++ msg

  let rho := pk.extract 0 32
  let mut t1ShiftedHat : Array Poly := #[]
  for i in [0:kDim] do
    let t1 := simpleBitUnpack pk (32 + 320 * i) 10
    let mut shifted := zeroPoly
    for j in [0:256] do
      shifted := shifted.set! j ((t1[j]! <<< 13) % q)
    t1ShiftedHat := t1ShiftedHat.push (ntt shifted)

  let cTilde := sig.extract 0 cTildeLen
  let mut z : Array Poly := #[]
  for r in [0:lDim] do
    let zr := unpackZPoly sig (cTildeLen + 640 * r)
    if polyInfNorm zr >= gamma1 - beta then
      return false
    z := z.push zr
  let some hints := hintBitUnpack? sig (cTildeLen + 640 * lDim)
    | return false

  let tr := shake256 pk 64
  let mu := shake256 (tr ++ mPrime) 64
  let cHat := ntt (sampleInBall cTilde)
  let aHat := expandA rho

  let mut zHat : Array Poly := #[]
  for r in [0:lDim] do
    zHat := zHat.push (ntt z[r]!)
  let azHat := matVecMulNtt aHat zHat

  let mut w1Prime : Array Poly := #[]
  for i in [0:kDim] do
    let ct1 := polyPointwise cHat t1ShiftedHat[i]!
    let wApprox := invNtt (polySub azHat[i]! ct1)
    let mut w1i := zeroPoly
    let hi := hints[i]!
    for j in [0:256] do
      w1i := w1i.set! j (useHint hi[j]! wApprox[j]!)
    w1Prime := w1Prime.push w1i

  let cTildePrime := shake256 (mu ++ w1Encode w1Prime) cTildeLen
  if cTilde.size != cTildePrime.size then return false
  let mut diff : UInt8 := 0
  for i in [0:cTilde.size] do
    diff := diff ||| (cTilde[i]! ^^^ cTildePrime[i]!)
  return diff == 0

def signPog (sk msg rnd32 : ByteArray) : Except String ByteArray :=
  signWithContext sk msg pogContext rnd32

def verifyPog (pk msg sig : ByteArray) : Bool :=
  verifyWithContext pk msg sig pogContext

end PogAnchor.Crypto.MlDsa65
