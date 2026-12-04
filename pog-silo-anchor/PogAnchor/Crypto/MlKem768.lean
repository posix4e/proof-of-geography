import PogAnchor.Crypto.Keccak
import PogAnchor.Crypto.Hex

/-! # Pure Lean 4 NIST FIPS 203 ML-KEM-768

Implements ML-KEM-768 (`EK_LEN = 1184`, `DK_LEN = 2400`, `CT_LEN = 1088`, `SS_LEN = 32`)
matching final NIST FIPS 203 (including `k = 3` domain separator in `K-PKE.KeyGen` and the
encapsulation key modulus check `< 3329`). Uses `UInt32` modular arithmetic over `q = 3329`
for compatibility with `silo-os`/`cluck` minimal bare-metal runtimes. -/

namespace PogAnchor.Crypto.MlKem768

open PogAnchor.Crypto
open PogAnchor.Crypto.Keccak

def ekLen : Nat := 1184
def dkLen : Nat := 2400
def ctLen : Nat := 1088
def ssLen : Nat := 32

private def q : UInt32 := 3329
private def invScale : UInt32 := 3303 -- 128^-1 mod 3329

private def bitRev7 (x : Nat) : Nat :=
  ((x &&& 1) <<< 6) |||
  (((x >>> 1) &&& 1) <<< 5) |||
  (((x >>> 2) &&& 1) <<< 4) |||
  (((x >>> 3) &&& 1) <<< 3) |||
  (((x >>> 4) &&& 1) <<< 2) |||
  (((x >>> 5) &&& 1) <<< 1) |||
  ((x >>> 6) &&& 1)

private def powModQ (base exp : Nat) : UInt32 := Id.run do
  let mut res : UInt32 := 1
  let mut b : UInt32 := (base % 3329).toUInt32
  let mut e := exp
  while e > 0 do
    if (e &&& 1) == 1 then
      res := (res * b) % q
    b := (b * b) % q
    e := e >>> 1
  return res

private def zetas : Array UInt32 := Id.run do
  let mut arr := Array.replicate 128 (0 : UInt32)
  for i in [0:128] do
    arr := arr.set! i (powModQ 17 (bitRev7 i))
  return arr

private def gammas : Array UInt32 := Id.run do
  let mut arr := Array.replicate 128 (0 : UInt32)
  for i in [0:128] do
    arr := arr.set! i (powModQ 17 (2 * bitRev7 i + 1))
  return arr

abbrev Poly := Array UInt32 -- length 256

private def zeroPoly : Poly := Array.replicate 256 (0 : UInt32)

private def polyAdd (a b : Poly) : Poly := Id.run do
  let mut out := zeroPoly
  for i in [0:256] do
    out := out.set! i ((a[i]! + b[i]!) % q)
  return out

private def polySub (a b : Poly) : Poly := Id.run do
  let mut out := zeroPoly
  for i in [0:256] do
    out := out.set! i ((a[i]! + q - b[i]!) % q)
  return out

private def ntt (fIn : Poly) : Poly := Id.run do
  let mut f := fIn
  let mut idx := 1
  let mut len := 128
  while len >= 2 do
    let mut start := 0
    while start < 256 do
      let zeta := zetas[idx]!
      idx := idx + 1
      for j in [start:start + len] do
        let t := (zeta * f[j + len]!) % q
        let fj := f[j]!
        f := f.set! (j + len) ((fj + q - t) % q)
        f := f.set! j ((fj + t) % q)
      start := start + 2 * len
    len := len / 2
  return f

private def invNtt (fIn : Poly) : Poly := Id.run do
  let mut f := fIn
  let mut idx := 127
  let mut len := 2
  while len <= 128 do
    let mut start := 0
    while start < 256 do
      let zeta := zetas[idx]!
      idx := idx - 1
      for j in [start:start + len] do
        let t := f[j]!
        let fjLen := f[j + len]!
        f := f.set! j ((t + fjLen) % q)
        f := f.set! (j + len) ((zeta * (fjLen + q - t)) % q)
      start := start + 2 * len
    len := len * 2
  for j in [0:256] do
    f := f.set! j ((f[j]! * invScale) % q)
  return f

private def multiplyNtts (a b : Poly) : Poly := Id.run do
  let mut c := zeroPoly
  for i in [0:128] do
    let a0 := a[2 * i]!
    let a1 := a[2 * i + 1]!
    let b0 := b[2 * i]!
    let b1 := b[2 * i + 1]!
    let gamma := gammas[i]!
    let c0 := (a0 * b0 + ((a1 * b1) % q) * gamma) % q
    let c1 := (a0 * b1 + a1 * b0) % q
    c := c.set! (2 * i) c0
    c := c.set! (2 * i + 1) c1
  return c

@[inline] private def compress (d : Nat) (x : UInt32) : UInt32 :=
  let mask := ((1 : UInt32) <<< d.toUInt32) - 1
  (((x <<< (d + 1).toUInt32) + q) / 6658) &&& mask

@[inline] private def decompress (d : Nat) (y : UInt32) : UInt32 :=
  ((y * q) + ((1 : UInt32) <<< (d - 1).toUInt32)) >>> d.toUInt32

private def byteEncode (d : Nat) (f : Poly) : ByteArray := Id.run do
  let mut out := ByteArray.mk (Array.replicate (32 * d) 0)
  for i in [0:256] do
    let v := f[i]!
    for b in [0:d] do
      if ((v >>> b.toUInt32) &&& 1) == 1 then
        let bitPos := i * d + b
        let byteIdx := bitPos / 8
        let bitOff := (bitPos % 8).toUInt8
        out := out.set! byteIdx (out[byteIdx]! ||| ((1 : UInt8) <<< bitOff))
  return out

private def byteDecode (d : Nat) (bytes : ByteArray) (off : Nat) : Poly := Id.run do
  let mut out := zeroPoly
  for i in [0:256] do
    let mut v : UInt32 := 0
    for b in [0:d] do
      let bitPos := i * d + b
      let byteIdx := off + bitPos / 8
      let bitOff := (bitPos % 8).toUInt8
      let bit := ((bytes[byteIdx]! >>> bitOff) &&& 1).toUInt32
      v := v ||| (bit <<< b.toUInt32)
    out := out.set! i v
  return out

private def sampleNtt (seed : ByteArray) (j i : UInt8) : Poly := Id.run do
  let mut xof := XofState.init128 (seed.push j |>.push i)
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
    let b0 := buf[pos]!.toUInt32
    let b1 := buf[pos + 1]!.toUInt32
    let b2 := buf[pos + 2]!.toUInt32
    pos := pos + 3
    let d1 := b0 + ((b1 &&& 0x0f) <<< 8)
    let d2 := (b1 >>> 4) + (b2 <<< 4)
    if d1 < q then
      a := a.set! cnt d1
      cnt := cnt + 1
    if d2 < q && cnt < 256 then
      a := a.set! cnt d2
      cnt := cnt + 1
  return a

private def samplePolyCbd2 (sigma : ByteArray) (nByte : UInt8) : Poly := Id.run do
  let b := shake256 (sigma.push nByte) 128
  let mut f := zeroPoly
  for i in [0:256] do
    let bitBase := 4 * i
    let byteIdx := bitBase / 8
    let shift := (bitBase % 8).toUInt8
    let nib := (b[byteIdx]! >>> shift) &&& 0x0f
    let a := (nib &&& 1).toUInt32 + ((nib >>> 1) &&& 1).toUInt32
    let bVal := ((nib >>> 2) &&& 1).toUInt32 + ((nib >>> 3) &&& 1).toUInt32
    f := f.set! i ((a + q - bVal) % q)
  return f

private def polyVecDot (u v : Array Poly) : Poly := Id.run do
  let mut acc := zeroPoly
  for i in [0:3] do
    acc := polyAdd acc (multiplyNtts u[i]! v[i]!)
  return acc

private def kpkeKeyGen (d : ByteArray) : ByteArray × ByteArray := Id.run do
  let gs := sha3_512 (d.push 3)
  let rho := gs.extract 0 32
  let sigma := gs.extract 32 64
  let mut sHat : Array Poly := #[]
  let mut eHat : Array Poly := #[]
  let mut nCnt : UInt8 := 0
  for _ in [0:3] do
    sHat := sHat.push (ntt (samplePolyCbd2 sigma nCnt))
    nCnt := nCnt + 1
  for _ in [0:3] do
    eHat := eHat.push (ntt (samplePolyCbd2 sigma nCnt))
    nCnt := nCnt + 1
  let mut ekPke := ByteArray.empty
  for i in [0:3] do
    let mut row : Array Poly := #[]
    for j in [0:3] do
      row := row.push (sampleNtt rho j.toUInt8 i.toUInt8)
    let tHat := polyAdd (polyVecDot row sHat) eHat[i]!
    ekPke := ekPke ++ byteEncode 12 tHat
  ekPke := ekPke ++ rho
  let mut dkPke := ByteArray.empty
  for i in [0:3] do
    dkPke := dkPke ++ byteEncode 12 sHat[i]!
  return (ekPke, dkPke)

private def kpkeEncrypt (ek m r : ByteArray) : ByteArray := Id.run do
  let mut tHat : Array Poly := #[]
  for i in [0:3] do
    tHat := tHat.push (byteDecode 12 ek (384 * i))
  let rho := ek.extract 1152 1184
  let mut nCnt : UInt8 := 0
  let mut yHat : Array Poly := #[]
  for _ in [0:3] do
    yHat := yHat.push (ntt (samplePolyCbd2 r nCnt))
    nCnt := nCnt + 1
  let mut e1 : Array Poly := #[]
  for _ in [0:3] do
    e1 := e1.push (samplePolyCbd2 r nCnt)
    nCnt := nCnt + 1
  let e2 := samplePolyCbd2 r nCnt

  let mut c1 := ByteArray.empty
  for i in [0:3] do
    let mut col : Array Poly := #[]
    for j in [0:3] do
      col := col.push (sampleNtt rho i.toUInt8 j.toUInt8)
    let u := polyAdd (invNtt (polyVecDot col yHat)) e1[i]!
    let mut uc := zeroPoly
    for idx in [0:256] do
      uc := uc.set! idx (compress 10 u[idx]!)
    c1 := c1 ++ byteEncode 10 uc

  let muPoly := byteDecode 1 m 0
  let mut mu := zeroPoly
  for idx in [0:256] do
    mu := mu.set! idx (decompress 1 muPoly[idx]!)
  let v := polyAdd (polyAdd (invNtt (polyVecDot tHat yHat)) e2) mu
  let mut vc := zeroPoly
  for idx in [0:256] do
    vc := vc.set! idx (compress 4 v[idx]!)
  let c2 := byteEncode 4 vc
  return c1 ++ c2

private def kpkeDecrypt (dkPke ct : ByteArray) : ByteArray := Id.run do
  let mut u : Array Poly := #[]
  for i in [0:3] do
    let uc := byteDecode 10 ct (320 * i)
    let mut ud := zeroPoly
    for idx in [0:256] do
      ud := ud.set! idx (decompress 10 uc[idx]!)
    u := u.push (ntt ud)
  let vc := byteDecode 4 ct 960
  let mut v := zeroPoly
  for idx in [0:256] do
    v := v.set! idx (decompress 4 vc[idx]!)
  let mut sHat : Array Poly := #[]
  for i in [0:3] do
    sHat := sHat.push (byteDecode 12 dkPke (384 * i))
  let w := polySub v (invNtt (polyVecDot sHat u))
  let mut mPoly := zeroPoly
  for idx in [0:256] do
    mPoly := mPoly.set! idx (compress 1 w[idx]!)
  return byteEncode 1 mPoly

/-- FIPS 203 §7.2 encapsulation key input validation: 1184 bytes and every 12-bit coeff < 3329. -/
def validateEncapsKey (ek : ByteArray) : Except String Unit := do
  if ek.size != ekLen then
    throw s!"ML-KEM-768 encapsulation key must be {ekLen} bytes (got {ek.size})"
  for i in [0:3] do
    let poly := byteDecode 12 ek (384 * i)
    for idx in [0:256] do
      if poly[idx]! ≥ q then
        throw "ML-KEM-768 encapsulation key coefficient >= q"

/-- Deterministic FIPS 203 `ML-KEM.KeyGen_internal(d, z)`. `d` and `z` must be 32 bytes each. -/
def keygenInternal (d z : ByteArray) : Except String (ByteArray × ByteArray) := do
  if d.size != 32 || z.size != 32 then
    throw "ML-KEM-768 keygen requires 32-byte d and z seeds"
  let (ek, dkPke) := kpkeKeyGen d
  let h := sha3_256 ek
  let dk := dkPke ++ ek ++ h ++ z
  return (ek, dk)

/-- Deterministic FIPS 203 `ML-KEM.Encaps(ek, m)` returning `(ciphertext_1088, shared_secret_32)`. -/
def encapsWithRand (ek rand32 : ByteArray) : Except String (ByteArray × ByteArray) := do
  validateEncapsKey ek
  if rand32.size != 32 then
    throw "ML-KEM-768 encaps randomness must be 32 bytes"
  let h := sha3_256 ek
  let kr := sha3_512 (rand32 ++ h)
  let ss := kr.extract 0 32
  let r := kr.extract 32 64
  let ct := kpkeEncrypt ek rand32 r
  return (ct, ss)

/-- FIPS 203 `ML-KEM.Decaps_internal(dk, c)` with constant-time implicit rejection. -/
def decapsInternal (dk ct : ByteArray) : Except String ByteArray := do
  if dk.size != dkLen then
    throw s!"ML-KEM-768 decapsulation key must be {dkLen} bytes"
  if ct.size != ctLen then
    throw s!"ML-KEM-768 ciphertext must be {ctLen} bytes"
  let dkPke := dk.extract 0 1152
  let ek := dk.extract 1152 2336
  let h := dk.extract 2336 2368
  let z := dk.extract 2368 2400
  let mPrime := kpkeDecrypt dkPke ct
  let krPrime := sha3_512 (mPrime ++ h)
  let kPrime := krPrime.extract 0 32
  let rPrime := krPrime.extract 32 64
  let kBar := shake256 (z ++ ct) 32
  let cPrime := kpkeEncrypt ek mPrime rPrime
  let mut diff : UInt8 := 0
  for i in [0:ctLen] do
    diff := diff ||| (ct[i]! ^^^ cPrime[i]!)
  let mask : UInt8 := if diff == 0 then 0xFF else 0x00
  let mut out := ByteArray.emptyWithCapacity 32
  for i in [0:32] do
    out := out.push ((kPrime[i]! &&& mask) ||| (kBar[i]! &&& (~~~ mask)))
  return out

end PogAnchor.Crypto.MlKem768
