import PogAnchor.Crypto.Hex

/-! # Pure Lean 4 BLAKE3 (Standard & Keyed Hash)

Full single-threaded BLAKE3 hash & 256-bit keyed MAC over `UInt32` words.
On the PoG Phase 2 fast path (`computeChallengeMac`), inputs fit inside a single chunk,
taking only one 64-byte compression call. -/

namespace PogAnchor.Crypto.Blake3

private def iv : Array UInt32 := #[
  0x6A09E667, 0xBB67AE85, 0x3C6EF372, 0xA54FF53A,
  0x510E527F, 0x9B05688C, 0x1F83D9AB, 0x5BE0CD19]

private def flagChunkStart : UInt32 := 1
private def flagChunkEnd   : UInt32 := 2
private def flagParent     : UInt32 := 4
private def flagRoot       : UInt32 := 8
private def flagKeyedHash  : UInt32 := 16

private def msgPerm : Array Nat := #[2, 6, 3, 10, 7, 0, 4, 13, 1, 11, 12, 5, 9, 14, 15, 8]

@[inline] private def rotr32 (x n : UInt32) : UInt32 :=
  (x >>> n) ||| (x <<< (32 - n))

@[inline] private def g (s : Array UInt32) (a b c d : Nat) (mx my : UInt32) : Array UInt32 :=
  let sa := s[a]! + s[b]! + mx
  let sd := rotr32 (s[d]! ^^^ sa) 16
  let sc := s[c]! + sd
  let sb := rotr32 (s[b]! ^^^ sc) 12
  let sa2 := sa + sb + my
  let sd2 := rotr32 (sd ^^^ sa2) 8
  let sc2 := sc + sd2
  let sb2 := rotr32 (sb ^^^ sc2) 7
  s.set! a sa2 |>.set! b sb2 |>.set! c sc2 |>.set! d sd2

private def round (s m : Array UInt32) : Array UInt32 :=
  let s := g s 0 4 8 12 m[0]! m[1]!
  let s := g s 1 5 9 13 m[2]! m[3]!
  let s := g s 2 6 10 14 m[4]! m[5]!
  let s := g s 3 7 11 15 m[6]! m[7]!
  let s := g s 0 5 10 15 m[8]! m[9]!
  let s := g s 1 6 11 12 m[10]! m[11]!
  let s := g s 2 7 8 13 m[12]! m[13]!
  g s 3 4 9 14 m[14]! m[15]!

private def permute (m : Array UInt32) : Array UInt32 := Id.run do
  let mut out := Array.replicate 16 (0 : UInt32)
  for i in [0:16] do
    out := out.set! i m[msgPerm[i]!]!
  return out

private def compress (cv m : Array UInt32) (counter : UInt64) (blockLen flags : UInt32) : Array UInt32 := Id.run do
  let mut s : Array UInt32 := #[
    cv[0]!, cv[1]!, cv[2]!, cv[3]!, cv[4]!, cv[5]!, cv[6]!, cv[7]!,
    iv[0]!, iv[1]!, iv[2]!, iv[3]!,
    counter.toUInt32, (counter >>> 32).toUInt32, blockLen, flags
  ]
  let mut msg := m
  for r in [0:7] do
    s := round s msg
    if r < 6 then
      msg := permute msg
  for i in [0:8] do
    let si := s[i]!
    let si8 := s[i + 8]!
    s := s.set! i (si ^^^ si8)
    s := s.set! (i + 8) (si8 ^^^ cv[i]!)
  return s

private def blockWords (msg : ByteArray) (off len : Nat) : Array UInt32 := Id.run do
  let mut buf := ByteArray.emptyWithCapacity 64
  for i in [0:64] do
    if i < len then buf := buf.push msg[off + i]! else buf := buf.push 0
  let mut w := Array.replicate 16 (0 : UInt32)
  for i in [0:16] do
    w := w.set! i (readU32LE buf (4 * i))
  return w

private def wordsToBytes32 (w : Array UInt32) : ByteArray := Id.run do
  let mut out := ByteArray.emptyWithCapacity 32
  for i in [0:8] do
    out := out ++ u32LE w[i]!
  return out

private def chunkCv (keyWords : Array UInt32) (baseFlags : UInt32) (msg : ByteArray)
    (chunkOff chunkLen : Nat) (chunkIdx : UInt64) (isRoot : Bool) : Array UInt32 := Id.run do
  let mut cv := keyWords
  let numBlocks := if chunkLen == 0 then 1 else (chunkLen + 63) / 64
  for b in [0:numBlocks] do
    let blockOff := chunkOff + b * 64
    let blockLen := min 64 (chunkOff + chunkLen - blockOff)
    let m := blockWords msg blockOff blockLen
    let mut bFlags := baseFlags
    if b == 0 then bFlags := bFlags ||| flagChunkStart
    if b + 1 == numBlocks then
      bFlags := bFlags ||| flagChunkEnd
      if isRoot then bFlags := bFlags ||| flagRoot
    let out := compress cv m chunkIdx blockLen.toUInt32 bFlags
    cv := out.extract 0 8
  return cv

private def parentCv (keyWords leftCv rightCv : Array UInt32) (baseFlags : UInt32) (isRoot : Bool) :
    Array UInt32 :=
  let m := Id.run do
    let mut arr := Array.replicate 16 (0 : UInt32)
    for i in [0:8] do
      arr := arr.set! i leftCv[i]!
      arr := arr.set! (i + 8) rightCv[i]!
    return arr
  let pFlags := baseFlags ||| flagParent ||| (if isRoot then flagRoot else 0)
  (compress keyWords m 0 64 pFlags).extract 0 8

private def hashCore (keyWords : Array UInt32) (baseFlags : UInt32) (msg : ByteArray) : ByteArray := Id.run do
  if msg.size ≤ 1024 then
    let cv := chunkCv keyWords baseFlags msg 0 msg.size 0 true
    return wordsToBytes32 cv
  let numChunks := (msg.size + 1023) / 1024
  let mut stack : Array (Array UInt32) := #[]
  for idx in [0:numChunks - 1] do
    let off := idx * 1024
    let cv := chunkCv keyWords baseFlags msg off 1024 idx.toUInt64 false
    let mut newCv := cv
    let mut totalChunks := idx + 1
    while (totalChunks &&& 1) == 0 do
      let left := stack[stack.size - 1]!
      stack := stack.pop
      newCv := parentCv keyWords left newCv baseFlags false
      totalChunks := totalChunks >>> 1
    stack := stack.push newCv
  let lastIdx := numChunks - 1
  let lastOff := lastIdx * 1024
  let lastLen := msg.size - lastOff
  let mut cur := chunkCv keyWords baseFlags msg lastOff lastLen lastIdx.toUInt64 false
  while stack.size > 0 do
    let left := stack[stack.size - 1]!
    stack := stack.pop
    let isRoot := stack.isEmpty
    cur := parentCv keyWords left cur baseFlags isRoot
  return wordsToBytes32 cur

def hash (msg : ByteArray) : ByteArray :=
  hashCore iv 0 msg

def keyedHash (key32 msg : ByteArray) : ByteArray := Id.run do
  let mut kw := Array.replicate 8 (0 : UInt32)
  for i in [0:8] do
    kw := kw.set! i (readU32LE key32 (4 * i))
  return hashCore kw flagKeyedHash msg

end PogAnchor.Crypto.Blake3
