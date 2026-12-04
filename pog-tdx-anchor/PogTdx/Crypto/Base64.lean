/-! # Pure Lean 4 Standard Base64 (RFC 4648)

Avoids `String.fromUTF8!` so it links cleanly on `silo-os` minimal bare-metal runtime. -/

namespace PogTdx.Crypto.Base64

private def b64Chars : ByteArray :=
  "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/".toUTF8

private def b64UrlChars : ByteArray :=
  "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_".toUTF8

private def encodeWith (alphabet : ByteArray) (pad : Bool) (data : ByteArray) : String := Id.run do
  let mut out := ""
  let n := data.size
  let mut i := 0
  while i < n do
    let b0 := data[i]!.toNat
    let has1 := i + 1 < n
    let has2 := i + 2 < n
    let b1 := if has1 then data[i + 1]!.toNat else 0
    let b2 := if has2 then data[i + 2]!.toNat else 0
    let c0 := b0 >>> 2
    let c1 := ((b0 &&& 0x03) <<< 4) ||| (b1 >>> 4)
    let c2 := ((b1 &&& 0x0f) <<< 2) ||| (b2 >>> 6)
    let c3 := b2 &&& 0x3f
    out := out.push (Char.ofNat alphabet[c0]!.toNat)
    out := out.push (Char.ofNat alphabet[c1]!.toNat)
    if has1 then out := out.push (Char.ofNat alphabet[c2]!.toNat)
    else if pad then out := out.push '='
    if has2 then out := out.push (Char.ofNat alphabet[c3]!.toNat)
    else if pad then out := out.push '='
    i := i + 3
  return out

def encode (data : ByteArray) : String :=
  encodeWith b64Chars true data

def encodeUrl (data : ByteArray) : String :=
  encodeWith b64UrlChars false data

private def decodeChar (c : UInt8) : Option Nat :=
  if c >= 0x41 && c <= 0x5a then some (c.toNat - 0x41) -- A-Z
  else if c >= 0x61 && c <= 0x7a then some (c.toNat - 0x61 + 26) -- a-z
  else if c >= 0x30 && c <= 0x39 then some (c.toNat - 0x30 + 52) -- 0-9
  else if c == 0x2b then some 62 -- +
  else if c == 0x2f then some 63 -- /
  else if c == 0x2d then some 62 -- '-' urlsafe tolerance
  else if c == 0x5f then some 63 -- '_' urlsafe tolerance
  else none

private def isWs (c : UInt8) : Bool :=
  c == 0x20 || c == 0x0a || c == 0x0d || c == 0x09

def decode? (s : String) : Option ByteArray := do
  let raw := s.toUTF8
  let mut clean := ByteArray.emptyWithCapacity (raw.size + 2)
  for i in [0:raw.size] do
    let b := raw[i]!
    if !isWs b then clean := clean.push b
  if clean.size == 0 then return .empty
  -- Tolerate unpadded base64url (e.g. Azure IMDS /acc/tdquote)
  while clean.size % 4 != 0 do
    if clean.size % 4 == 1 then none
    clean := clean.push 0x3d
  let n := clean.size
  let pad :=
    if clean[n - 1]! == 0x3d then
      if clean[n - 2]! == 0x3d then 2 else 1
    else 0
  let mut out := ByteArray.emptyWithCapacity ((n / 4) * 3 - pad)
  let mut i := 0
  while i < n do
    let v0 ← decodeChar clean[i]!
    let v1 ← decodeChar clean[i + 1]!
    let c2 := clean[i + 2]!
    let c3 := clean[i + 3]!
    let isLast := i + 4 == n
    if c2 == 0x3d then
      if !isLast || c3 != 0x3d then none
      out := out.push (((v0 <<< 2) ||| (v1 >>> 4)) &&& 0xff).toUInt8
    else if c3 == 0x3d then
      if !isLast then none
      let v2 ← decodeChar c2
      out := out.push (((v0 <<< 2) ||| (v1 >>> 4)) &&& 0xff).toUInt8
      out := out.push (((v1 <<< 4) ||| (v2 >>> 2)) &&& 0xff).toUInt8
    else
      let v2 ← decodeChar c2
      let v3 ← decodeChar c3
      out := out.push (((v0 <<< 2) ||| (v1 >>> 4)) &&& 0xff).toUInt8
      out := out.push (((v1 <<< 4) ||| (v2 >>> 2)) &&& 0xff).toUInt8
      out := out.push (((v2 <<< 6) ||| v3) &&& 0xff).toUInt8
    i := i + 4
  return out

end PogTdx.Crypto.Base64
