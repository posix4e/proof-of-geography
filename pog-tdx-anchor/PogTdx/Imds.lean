import Kernel.Efi
import Kernel.Hw
import Kernel.Net.Internet
import Kernel.Net.Tcp
import Kernel.Net.Wire
import PogTdx.Crypto.Hex
import PogTdx.Crypto.Base64
import PogTdx.Json

/-! # Pure Lean 4 Azure IMDS HTTP/1.1 Client

Talks directly to Azure Instance Metadata Service (`169.254.169.254:80`) over
`Kernel.Net.{Wire, Internet, Tcp}`:
- `GET /metadata/instance/compute/location?api-version=2021-02-01&format=text` (boot region)
- `POST /acc/tdquote` (exchanges 1024-byte OpenHCL TDREPORT for signed Intel TDX DCAP Quote) -/

namespace PogTdx.Imds

open Kernel Kernel.Net
open PogTdx.Crypto
open PogTdx.Json

def imdsIp : ByteArray := ⟨#[169, 254, 169, 254]⟩

private def findHeaderEnd (b : ByteArray) : Option Nat := Id.run do
  if b.size < 4 then return none
  for i in [0:b.size - 3] do
    if b[i]! == 0x0d && b[i + 1]! == 0x0a && b[i + 2]! == 0x0d && b[i + 3]! == 0x0a then
      return some (i + 4)
  return none

private def containsAsciiCI (haystack needle : ByteArray) : Bool := Id.run do
  if needle.size == 0 || needle.size > haystack.size then return false
  let lower (c : UInt8) : UInt8 := if c >= 0x41 && c <= 0x5a then c + 32 else c
  for i in [0:haystack.size - needle.size + 1] do
    let mut matched := true
    for j in [0:needle.size] do
      if lower haystack[i + j]! != lower needle[j]! then
        matched := false
        break
    if matched then return true
  return false

private def parseHexNat (b : ByteArray) : Option Nat := Id.run do
  let mut acc : Nat := 0
  let mut got := false
  for i in [0:b.size] do
    let c := b[i]!
    if c == 0x3b || c == 0x20 || c == 0x09 then break
    let d : Option Nat :=
      if c >= 0x30 && c <= 0x39 then some (c.toNat - 0x30)
      else if c >= 0x61 && c <= 0x66 then some (c.toNat - 0x61 + 10)
      else if c >= 0x41 && c <= 0x46 then some (c.toNat - 0x41 + 10)
      else none
    match d with
    | some v => acc := acc * 16 + v; got := true
    | none => return none
  return if got then some acc else none

def decodeChunked? (raw : ByteArray) : Option ByteArray := Id.run do
  let mut out := ByteArray.empty
  let mut pos : Nat := 0
  while pos < raw.size do
    let mut crlf : Option Nat := none
    for i in [pos:raw.size - 1] do
      if raw[i]! == 0x0d && raw[i + 1]! == 0x0a then
        crlf := some i
        break
    let some eol := crlf | return none
    let some sz := parseHexNat (raw.extract pos eol) | return none
    pos := eol + 2
    if sz == 0 then return some out
    if pos + sz + 2 > raw.size then return none
    out := out ++ raw.extract pos (pos + sz)
    pos := pos + sz + 2
  return some out

private def parseHttpStatus200 (hdr : ByteArray) : Bool :=
  -- Expect `HTTP/1.x 200 ...`
  hdr.size >= 12 && hdr.extract 9 12 == "200".toUTF8

private def parseContentLength? (hdr : ByteArray) : Option Nat := Id.run do
  let key := "content-length:".toUTF8
  let lower (c : UInt8) : UInt8 := if c >= 0x41 && c <= 0x5a then c + 32 else c
  if hdr.size < key.size then return none
  for i in [0:hdr.size - key.size] do
    let mut matched := true
    for j in [0:key.size] do
      if lower hdr[i + j]! != key[j]! then
        matched := false
        break
    if matched then
      let mut p := i + key.size
      while p < hdr.size && (hdr[p]! == 0x20 || hdr[p]! == 0x09) do p := p + 1
      let mut acc : Nat := 0
      let mut got := false
      while p < hdr.size && hdr[p]! >= 0x30 && hdr[p]! <= 0x39 do
        acc := acc * 10 + (hdr[p]!.toNat - 0x30)
        got := true
        p := p + 1
      if got then return some acc
  return none

/-- Resolve the gateway MAC address via ARP over `card`. Non-ARP frames are preserved in `saved`. -/
def resolveGatewayMac (card : Wire.Own) (netCfg : Internet.Config) (gatewayIp : ByteArray)
    (timeoutMs : Nat := 3000) : IO (Wire.Own × Option ByteArray × Array ByteArray) := do
  let startMs := (← Efi.millis).toNat
  let mut own := card
  let mut lastSolicitMs : Nat := 0
  let mut saved : Array ByteArray := #[]
  while true do
    let nowMs := (← Efi.millis).toNat
    if nowMs >= startMs + timeoutMs then
      return (own, none, saved)
    if lastSolicitMs == 0 || nowMs >= lastSolicitMs + 400 then
      if let some arpReq := Internet.solicit netCfg gatewayIp then
        own ← Wire.sendAll own #[arpReq]
      lastSolicitMs := nowMs
    let (own', frame) ← Wire.receive own
    own := own'
    if frame.isEmpty then
      Hw.pause
    else
      match Internet.receive netCfg frame with
      | some (.neighbor peer) =>
        if peer.ip == gatewayIp && peer.mac.size == 6 then
          return (own, some peer.mac, saved)
      | some (.transmit answer) =>
        own ← Wire.sendAll own #[answer]
      | _ =>
        saved := saved.push frame
  return (own, none, saved)

/-- Execute a single HTTP/1.1 request to Azure IMDS (`169.254.169.254:80`).
Returns `(card', cachedGatewayMac, savedOtherFrames, Except String responseBody)`. -/
def httpRequest (card : Wire.Own) (netCfg : Internet.Config) (gatewayIp : ByteArray)
    (gatewayMac : Option ByteArray) (method path extraHeaders : String) (body : ByteArray)
    (timeoutMs : Nat := 5000) : IO (Wire.Own × Option ByteArray × Array ByteArray × Except String ByteArray) := do
  let mut own := card
  let mut saved : Array ByteArray := #[]
  let gwMac ← match gatewayMac with
    | some m => pure m
    | none =>
      let (own', mOpt, s0) ← resolveGatewayMac own netCfg gatewayIp 3000
      own := own'
      saved := saved ++ s0
      match mOpt with
      | some m => pure m
      | none => return (own, none, saved, .error "ARP timeout resolving Azure gateway")

  let rnd ← Platform.random 6
  let localPort : UInt16 :=
    if rnd.size >= 2 then (45000 + ((rnd[0]!.toNat <<< 8 ||| rnd[1]!.toNat) % 15000)).toUInt16
    else 45123
  let iss : UInt32 :=
    if rnd.size >= 6 then
      (rnd[2]!.toUInt32 <<< 24) ||| (rnd[3]!.toUInt32 <<< 16) ||| (rnd[4]!.toUInt32 <<< 8) ||| rnd[5]!.toUInt32
    else 0x12345678

  let imdsPeer : Internet.Peer := { mac := gwMac, ip := imdsIp }
  let connKey : Tcp.Key := ⟨imdsIp, 80, localPort⟩
  let startMs := (← Efi.millis).toNat
  let mut tcp : Tcp.Endpoint := { listenPort := 0, mss := 1460 }
  let (tcp1, initEvs) := tcp.connect startMs iss imdsPeer localPort 80
  tcp := tcp1
  if initEvs.isEmpty then
    return (own, some gwMac, saved, .error "TCP connect failed to allocate slot")

  let mut txBatch : Array ByteArray := #[]
  for ev in initEvs do
    if let .emit peer seg := ev then
      if let some f := Internet.tcpFrame netCfg peer seg then txBatch := txBatch.push f
  if !txBatch.isEmpty then own ← Wire.sendAll own txBatch

  let reqStr := method ++ " " ++ path ++ " HTTP/1.1\r\n"
    ++ "Host: 169.254.169.254\r\n"
    ++ "Metadata: true\r\n"
    ++ extraHeaders
    ++ (if body.isEmpty then "" else "Content-Length: " ++ natToString body.size ++ "\r\n")
    ++ "Connection: close\r\n\r\n"
  let reqBytes := reqStr.toUTF8 ++ body

  let mut sentReq := false
  let mut respBuf := ByteArray.empty
  let mut done := false
  let mut lastTickMs := startMs

  while !done do
    let nowMs := (← Efi.millis).toNat
    if nowMs >= startMs + timeoutMs then
      let (_, abEvs) := tcp.abort connKey
      let mut abTx : Array ByteArray := #[]
      for ev in abEvs do
        if let .emit peer seg := ev then
          if let some f := Internet.tcpFrame netCfg peer seg then abTx := abTx.push f
      if !abTx.isEmpty then own ← Wire.sendAll own abTx
      return (own, some gwMac, saved, .error "IMDS HTTP request timed out")

    let (own', frame) ← Wire.receive own
    own := own'
    let mut tx : Array ByteArray := #[]

    if !frame.isEmpty then
      match Internet.receive netCfg frame with
      | some (.transmit answer) => tx := tx.push answer
      | some (.tcp peer seg) =>
        if peer.ip == imdsIp && seg.size >= 20 then
          let dstPort := (seg[2]!.toUInt16 <<< 8) ||| seg[3]!.toUInt16
          if dstPort == localPort then
            let (tcp', evs) := tcp.receive nowMs 0 peer seg
            tcp := tcp'
            for ev in evs do
              match ev with
              | .emit p s =>
                if let some f := Internet.tcpFrame netCfg p s then tx := tx.push f
              | .opened k =>
                if k == connKey && !sentReq then
                  sentReq := true
                  let (tcp2, sEvs) := tcp.send nowMs connKey reqBytes
                  tcp := tcp2
                  for sev in sEvs do
                    if let .emit p s := sev then
                      if let some f := Internet.tcpFrame netCfg p s then tx := tx.push f
              | .data k bytes =>
                if k == connKey then
                  respBuf := respBuf ++ bytes
                  if let some hend := findHeaderEnd respBuf then
                    let hdr := respBuf.extract 0 hend
                    if let some clen := parseContentLength? hdr then
                      if respBuf.size >= hend + clen then
                        done := true
              | .finished k | .closed k =>
                if k == connKey then done := true
          else
            saved := saved.push frame
        else
          saved := saved.push frame
      | _ =>
        saved := saved.push frame
    else
      Hw.pause

    if nowMs >= lastTickMs + 25 then
      lastTickMs := nowMs
      let (tcp', tEvs) := tcp.tick nowMs
      tcp := tcp'
      for ev in tEvs do
        if let .emit p s := ev then
          if let some f := Internet.tcpFrame netCfg p s then tx := tx.push f

    if !tx.isEmpty then
      own ← Wire.sendAll own tx

  let (_, cEvs) := tcp.close (← Efi.millis).toNat connKey
  let mut cTx : Array ByteArray := #[]
  for ev in cEvs do
    if let .emit p s := ev then
      if let some f := Internet.tcpFrame netCfg p s then cTx := cTx.push f
  if !cTx.isEmpty then own ← Wire.sendAll own cTx

  let some hend := findHeaderEnd respBuf
    | return (own, some gwMac, saved, .error s!"IMDS malformed HTTP response ({respBuf.size} bytes)")
  let hdr := respBuf.extract 0 hend
  if !parseHttpStatus200 hdr then
    return (own, some gwMac, saved, .error s!"IMDS HTTP non-200: {bytesToAscii (hdr.extract 0 (min hdr.size 64))}")
  let rawBody := respBuf.extract hend respBuf.size
  let bodyOut ←
    if containsAsciiCI hdr "transfer-encoding: chunked".toUTF8 then
      match decodeChunked? rawBody with
      | some d => pure d
      | none => return (own, some gwMac, saved, .error "IMDS invalid chunked body")
    else
      match parseContentLength? hdr with
      | some clen =>
        if rawBody.size < clen then
          return (own, some gwMac, saved, .error s!"IMDS truncated body ({rawBody.size} < {clen})")
        else
          pure (rawBody.extract 0 clen)
      | none => pure rawBody
  return (own, some gwMac, saved, .ok bodyOut)

private def trimAsciiLower (b : ByteArray) : String := Id.run do
  let isWs (c : UInt8) : Bool := c == 0x20 || c == 0x09 || c == 0x0a || c == 0x0d
  let mut lo := 0
  let mut hi := b.size
  while lo < hi && isWs b[lo]! do lo := lo + 1
  while hi > lo && isWs b[hi - 1]! do hi := hi - 1
  let mut s := ""
  for i in [lo:hi] do
    let c := b[i]!
    let c' := if c >= 65 && c <= 90 then c + 32 else c
    if c' >= 32 && c' < 127 then s := s.push (Char.ofNat c'.toNat)
  return s

/-- Fetch Azure region slug (e.g. `southcentralus`, `westus`, `westus3`) from IMDS. -/
def fetchAzureLocation (card : Wire.Own) (netCfg : Internet.Config) (gatewayIp : ByteArray)
    (gatewayMac : Option ByteArray) : IO (Wire.Own × Option ByteArray × Array ByteArray × Except String String) := do
  let (own, gwMac, saved, res) ← httpRequest card netCfg gatewayIp gatewayMac
    "GET" "/metadata/instance/compute/location?api-version=2021-02-01&format=text" "" .empty 5000
  match res with
  | .error e => return (own, gwMac, saved, .error e)
  | .ok body =>
    let loc := trimAsciiLower body
    if loc.isEmpty then return (own, gwMac, saved, .error "IMDS returned empty location")
    else return (own, gwMac, saved, .ok loc)

/-- Exchange a 1024-byte Intel TDREPORT for a DCAP-signed Intel TDX Quote via Azure IMDS `/acc/tdquote`. -/
def fetchAzureTdQuote (card : Wire.Own) (netCfg : Internet.Config) (gatewayIp : ByteArray)
    (gatewayMac : Option ByteArray) (tdReport1024 : ByteArray) :
    IO (Wire.Own × Option ByteArray × Array ByteArray × Except String ByteArray) := do
  let reqBody := ("{\"report\":\"" ++ Base64.encodeUrl tdReport1024 ++ "\"}").toUTF8
  let (own, gwMac, saved, res) ← httpRequest card netCfg gatewayIp gatewayMac
    "POST" "/acc/tdquote" "Content-Type: application/json\r\n" reqBody 5000
  match res with
  | .error e => return (own, gwMac, saved, .error e)
  | .ok body =>
    match findJsonString? body "quote" with
    | none => return (own, gwMac, saved, .error s!"IMDS /acc/tdquote missing quote field ({body.size}B)")
    | some qB64 =>
      match Base64.decode? qB64 with
      | some qBytes => return (own, gwMac, saved, .ok qBytes)
      | none => return (own, gwMac, saved, .error "IMDS /acc/tdquote invalid base64url quote")

private def findSubstrAt? (haystack needle : String) (fromIdx : Nat) : Option Nat := Id.run do
  let h := haystack.toUTF8
  let n := needle.toUTF8
  if n.size == 0 || fromIdx + n.size > h.size then return none
  for i in [fromIdx:h.size - n.size + 1] do
    let mut ok := true
    for j in [0:n.size] do
      if h[i + j]! != n[j]! then
        ok := false
        break
    if ok then return some i
  return none

/-- Extract ordered PEM certificate blocks (`[VCEK, ASK, ARK]`) from concatenated PEM text. -/
def extractPemCerts (text : String) : Array String := Id.run do
  let beginMarker := "-----BEGIN CERTIFICATE-----"
  let endMarker := "-----END CERTIFICATE-----"
  let b := text.toUTF8
  let mut pos : Nat := 0
  let mut certs : Array String := #[]
  while pos < b.size do
    let some sIdx := findSubstrAt? text beginMarker pos | break
    let some eIdx := findSubstrAt? text endMarker (sIdx + beginMarker.length) | break
    let stop := eIdx + endMarker.length
    -- Preserve newlines and ASCII printable bytes; drop CR (\r) and reject control chars.
    let mut cleaned := ""
    for i in [sIdx:stop] do
      let ch := b[i]!
      if ch == 0x0a || (ch >= 0x20 && ch <= 0x7e) then
        cleaned := cleaned.push (Char.ofNat ch.toNat)
    certs := certs.push (cleaned ++ "\n")
    pos := stop
  return certs

/-- Fetch AMD SEV-SNP VCEK + ASK + ARK certificate chain from Azure THIM IMDS endpoint. -/
def fetchAzureThimAmdCerts (card : Wire.Own) (netCfg : Internet.Config) (gatewayIp : ByteArray)
    (gatewayMac : Option ByteArray) : IO (Wire.Own × Option ByteArray × Array ByteArray × Except String (Array String)) := do
  let (own, gwMac, saved, res) ← httpRequest card netCfg gatewayIp gatewayMac
    "GET" "/metadata/THIM/amd/certification" "" .empty 5000
  match res with
  | .error e => return (own, gwMac, saved, .error e)
  | .ok body =>
    let vcek := (findJsonString? body "vcekCert").getD ""
    let chain := (findJsonString? body "certificateChain").getD ""
    let certs := extractPemCerts (vcek ++ "\n" ++ chain)
    if certs.size < 3 then
      return (own, gwMac, saved, .error s!"IMDS THIM returned {certs.size} PEM certs (< 3)")
    else
      return (own, gwMac, saved, .ok certs)

end PogTdx.Imds
