/-! # Byte, Little-Endian, and Hex Helpers -/

namespace PogAnchor.Crypto

private def hexChar (n : UInt8) : Char :=
  Char.ofNat (if n < 10 then 0x30 + n.toNat else 0x57 + n.toNat)

def toHex (b : ByteArray) : String := Id.run do
  let mut out := ""
  for i in [0:b.size] do
    let v := b[i]!
    out := out.push (hexChar (v >>> 4))
    out := out.push (hexChar (v &&& 0x0f))
  return out

def bytesToAscii (b : ByteArray) : String := Id.run do
  let mut out := ""
  for i in [0:b.size] do
    let v := b[i]!
    let c := if v >= 0x20 && v <= 0x7e then Char.ofNat v.toNat else '?'
    out := out.push c
  return out

private def fromHexNibble (c : UInt8) : Option UInt8 :=
  if c >= 0x30 && c <= 0x39 then some (c - 0x30)
  else if c >= 0x61 && c <= 0x66 then some (c - 0x61 + 10)
  else if c >= 0x41 && c <= 0x46 then some (c - 0x41 + 10)
  else none

def ofHex? (s : String) : Option ByteArray := do
  let bytes := s.toUTF8
  if bytes.size % 2 != 0 then none
  let mut out := ByteArray.emptyWithCapacity (bytes.size / 2)
  for i in [0:bytes.size / 2] do
    let hi ← fromHexNibble bytes[2 * i]!
    let lo ← fromHexNibble bytes[2 * i + 1]!
    out := out.push ((hi <<< 4) ||| lo)
  return out

def u16LE (n : UInt16) : ByteArray :=
  ByteArray.empty |>.push n.toUInt8 |>.push (n >>> 8).toUInt8

def u32LE (n : UInt32) : ByteArray :=
  ByteArray.empty
    |>.push n.toUInt8
    |>.push (n >>> 8).toUInt8
    |>.push (n >>> 16).toUInt8
    |>.push (n >>> 24).toUInt8

def u64LE (n : UInt64) : ByteArray :=
  ⟨#[n.toUInt8, (n >>> 8).toUInt8, (n >>> 16).toUInt8, (n >>> 24).toUInt8,
     (n >>> 32).toUInt8, (n >>> 40).toUInt8, (n >>> 48).toUInt8, (n >>> 56).toUInt8]⟩

def readU16LE (b : ByteArray) (off : Nat) : UInt16 :=
  (b[off]!).toUInt16 ||| ((b[off + 1]!).toUInt16 <<< 8)

def readU32LE (b : ByteArray) (off : Nat) : UInt32 :=
  (b[off]!).toUInt32
    ||| ((b[off + 1]!).toUInt32 <<< 8)
    ||| ((b[off + 2]!).toUInt32 <<< 16)
    ||| ((b[off + 3]!).toUInt32 <<< 24)

def readU64LE (b : ByteArray) (off : Nat) : UInt64 := Id.run do
  let mut acc : UInt64 := 0
  for i in [0:8] do
    acc := acc ||| ((b[off + i]!).toUInt64 <<< (8 * i).toUInt64)
  return acc

def readU32BE (b : ByteArray) (off : Nat) : UInt32 :=
  ((b[off]!).toUInt32 <<< 24)
    ||| ((b[off + 1]!).toUInt32 <<< 16)
    ||| ((b[off + 2]!).toUInt32 <<< 8)
    ||| (b[off + 3]!).toUInt32

def readU64BE (b : ByteArray) (off : Nat) : UInt64 := Id.run do
  let mut acc : UInt64 := 0
  for i in [0:8] do
    acc := (acc <<< 8) ||| (b[off + i]!).toUInt64
  return acc

def u32BE (n : UInt32) : ByteArray :=
  ByteArray.empty
    |>.push (n >>> 24).toUInt8
    |>.push (n >>> 16).toUInt8
    |>.push (n >>> 8).toUInt8
    |>.push n.toUInt8

def u64BE (n : UInt64) : ByteArray := Id.run do
  let mut out := ByteArray.emptyWithCapacity 8
  for i in [0:8] do
    out := out.push (n >>> (8 * (7 - i)).toUInt64).toUInt8
  return out

def decodeNatLE (b : ByteArray) : Nat := Id.run do
  let mut acc : Nat := 0
  for i in [0:b.size] do
    acc := acc + (b[i]!).toNat * (1 <<< (8 * i))
  return acc

def encodeNatLE (n : Nat) (len : Nat) : ByteArray := Id.run do
  let mut out := ByteArray.emptyWithCapacity len
  let mut v := n
  for _ in [0:len] do
    out := out.push (v % 256).toUInt8
    v := v / 256
  return out

end PogAnchor.Crypto
