import PogAnchor.Crypto.Hex
import PogAnchor.Crypto.Sha2

/-! # Pure Lean 4 Curve25519 (X25519 + Ed25519)

Implemented using `Nat` modular arithmetic over `p = 2^255 - 19` and `L = 2^252 + ...`
(using only `+`, `-`, `*`, `%`, `/`, `shiftRight`, `land` from `silo-os`'s `Runtime.Big`). -/

namespace PogAnchor.Crypto.Curve25519

/-- Field prime `p = 2^255 - 19`. -/
def p : Nat := (1 <<< 255) - 19

/-- Ed25519 group order `L = 2^252 + 27742317777372353535851937790883648493`. -/
def L : Nat := (1 <<< 252) + 27742317777372353535851937790883648493

@[inline] private def fadd (a b : Nat) : Nat := (a + b) % p
@[inline] private def fsub (a b : Nat) : Nat := (a + p - (b % p)) % p
@[inline] private def fmul (a b : Nat) : Nat := (a * b) % p
@[inline] private def fsq (a : Nat) : Nat := (a * a) % p

private partial def powMod (base exp mod : Nat) : Nat :=
  let rec go (b e acc : Nat) : Nat :=
    if e == 0 then acc
    else
      let acc' := if (e &&& 1) == 1 then (acc * b) % mod else acc
      go ((b * b) % mod) (e >>> 1) acc'
  go (base % mod) exp 1

private def finv (a : Nat) : Nat := powMod a (p - 2) p

/-! ## X25519 (RFC 7748) -/

def clampScalarBytes (k : ByteArray) : ByteArray := Id.run do
  let mut out := ByteArray.emptyWithCapacity 32
  for i in [0:32] do
    let mut b := if i < k.size then k[i]! else 0
    if i == 0 then b := b &&& 0xf8
    if i == 31 then b := (b &&& 0x7f) ||| 0x40
    out := out.push b
  return out

private def decodeUCoord (u : ByteArray) : Nat :=
  let masked := Id.run do
    let mut out := ByteArray.emptyWithCapacity 32
    for i in [0:32] do
      let mut b := if i < u.size then u[i]! else 0
      if i == 31 then b := b &&& 0x7f
      out := out.push b
    return out
  (decodeNatLE masked) % p

def x25519 (scalar uCoord : ByteArray) : ByteArray := Id.run do
  let k := decodeNatLE (clampScalarBytes scalar)
  let u := decodeUCoord uCoord
  let a24 : Nat := 121665
  let mut x1 := u
  let mut x2 : Nat := 1
  let mut z2 : Nat := 0
  let mut x3 := u
  let mut z3 : Nat := 1
  let mut swap : Nat := 0
  for idx in [0:255] do
    let t := 254 - idx
    let kt := (k >>> t) &&& 1
    if swap != kt then
      let tx := x2; x2 := x3; x3 := tx
      let tz := z2; z2 := z3; z3 := tz
    swap := kt
    let a := fadd x2 z2
    let aa := fsq a
    let b := fsub x2 z2
    let bb := fsq b
    let e := fsub aa bb
    let c := fadd x3 z3
    let d := fsub x3 z3
    let da := fmul d a
    let cb := fmul c b
    x3 := fsq (fadd da cb)
    z3 := fmul x1 (fsq (fsub da cb))
    x2 := fmul aa bb
    z2 := fmul e (fadd aa (fmul a24 e))
  if swap != 0 then
    let tx := x2; x2 := x3; x3 := tx
    let tz := z2; z2 := z3; z3 := tz
  let res := fmul x2 (finv z2)
  return encodeNatLE res 32

def x25519Basepoint : ByteArray :=
  (ByteArray.emptyWithCapacity 32).push 9 |>.append (ByteArray.mk (Array.replicate 31 0))

def x25519PublicKey (sk : ByteArray) : ByteArray :=
  x25519 sk x25519Basepoint

/-! ## Ed25519 (RFC 8032) -/

/-- `d = -121665 * 121666^(-1) mod p`. -/
private def edD : Nat := fmul (p - 121665) (finv 121666)

/-- `2 * d mod p`. -/
private def ed2D : Nat := fmul 2 edD

/-- Square root of `-1 mod p`: `2^((p - 1) / 4) mod p`. -/
private def modpSqrtM1 : Nat := powMod 2 ((p - 1) / 4) p

/-- Basepoint `By = 4 * 5^(-1) mod p`, `Bx` positive even root. -/
private def baseBy : Nat := fmul 4 (finv 5)

private def recoverX (y : Nat) (sign : Nat) : Option Nat :=
  if y ≥ p then none else
  let y2 := fsq y
  let x2 := fmul (fsub y2 1) (finv (fadd (fmul edD y2) 1))
  if x2 == 0 then
    if sign == 1 then none else some 0
  else
    let x := powMod x2 ((p + 3) / 8) p
    let x := if fsq x != x2 then fmul x modpSqrtM1 else x
    if fsq x != x2 then none
    else
      if (x &&& 1) != sign then some (p - x) else some x

private def baseBx : Nat :=
  (recoverX baseBy 0).getD 0

structure ExtPoint where
  x : Nat
  y : Nat
  z : Nat
  t : Nat

private def neutralPoint : ExtPoint := ⟨0, 1, 1, 0⟩
private def basePoint : ExtPoint := ⟨baseBx, baseBy, 1, fmul baseBx baseBy⟩

private def pointAdd (p1 p2 : ExtPoint) : ExtPoint :=
  let a := fmul (fsub p1.y p1.x) (fsub p2.y p2.x)
  let b := fmul (fadd p1.y p1.x) (fadd p2.y p2.x)
  let c := fmul (fmul p1.t ed2D) p2.t
  let d := fmul (fmul 2 p1.z) p2.z
  let e := fsub b a
  let f := fsub d c
  let g := fadd d c
  let h := fadd b a
  ⟨fmul e f, fmul g h, fmul f g, fmul e h⟩

private def pointDouble (pt : ExtPoint) : ExtPoint :=
  let a := fsq pt.x
  let b := fsq pt.y
  let c := fmul 2 (fsq pt.z)
  let h := fadd a b
  let e := fsub h (fsq (fadd pt.x pt.y))
  let g := fsub a b
  let f := fadd c g
  ⟨fmul e f, fmul g h, fmul f g, fmul e h⟩

private def scalarMul (pt : ExtPoint) (s : Nat) : ExtPoint := Id.run do
  let mut q := neutralPoint
  let mut cur := pt
  let mut k := s
  while k > 0 do
    if (k &&& 1) == 1 then
      q := pointAdd q cur
    cur := pointDouble cur
    k := k >>> 1
  return q

private def encodePoint (pt : ExtPoint) : ByteArray :=
  let zi := finv pt.z
  let x := fmul pt.x zi
  let y := fmul pt.y zi
  let encoded := y + ((x &&& 1) <<< 255)
  encodeNatLE encoded 32

private def decodePoint? (b : ByteArray) : Option ExtPoint := do
  if b.size != 32 then none
  let raw := decodeNatLE b
  let sign := raw >>> 255
  let y := raw &&& ((1 <<< 255) - 1)
  let x ← recoverX y sign
  return ⟨x, y, 1, fmul x y⟩

private def secretExpand (seed32 : ByteArray) : Nat × ByteArray :=
  let h := sha512 seed32
  let a := decodeNatLE (clampScalarBytes (h.extract 0 32))
  let prefixBytes := h.extract 32 64
  (a, prefixBytes)

def ed25519PublicKey (seed32 : ByteArray) : ByteArray :=
  let (a, _) := secretExpand seed32
  encodePoint (scalarMul basePoint a)

def ed25519Sign (seed32 msg : ByteArray) : ByteArray :=
  let (a, prefixBytes) := secretExpand seed32
  let aBytes := encodePoint (scalarMul basePoint a)
  let r := (decodeNatLE (sha512 (prefixBytes ++ msg))) % L
  let rBytes := encodePoint (scalarMul basePoint r)
  let k := (decodeNatLE (sha512 (rBytes ++ aBytes ++ msg))) % L
  let s := (r + k * a) % L
  rBytes ++ encodeNatLE s 32

def ed25519Verify (pk32 msg sig64 : ByteArray) : Bool :=
  if pk32.size != 32 || sig64.size != 64 then false else
  match decodePoint? pk32 with
  | none => false
  | some aPt =>
    let rBytes := sig64.extract 0 32
    let s := decodeNatLE (sig64.extract 32 64)
    if s ≥ L then false else
    match decodePoint? rBytes with
    | none => false
    | some rPt =>
      let k := (decodeNatLE (sha512 (rBytes ++ pk32 ++ msg))) % L
      let lhs := scalarMul basePoint s
      let rhs := pointAdd rPt (scalarMul aPt k)
      encodePoint lhs == encodePoint rhs

end PogAnchor.Crypto.Curve25519
