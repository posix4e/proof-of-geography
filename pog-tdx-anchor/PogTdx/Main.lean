import Kernel.Efi
import Kernel.Hw
import Kernel.Quote
import Kernel.Tpm2
import Kernel.Net.Wire
import Kernel.Net.Internet
import PogTdx.Config
import PogTdx.Crypto.Hex
import PogTdx.Crypto.Curve25519
import PogTdx.Crypto.MlDsa65
import PogTdx.Imds
import PogTdx.Server

/-! # Bare-Metal Confidential VM UEFI Entry Point (`pog-tdx-os`)

Zero-Linux, zero-relay, zero-Caddy Proof of Geography Anchor running directly on
`cluck`'s UEFI + VirtioNet/gVNIC/NetVSC + IPv4/TCP/UDP stack:
- **GCP C3 / Bare-Metal Intel TDX**: native `TDG.MR.REPORT` + `TDG.VP.VMCALL<GetQuote>` over gVNIC/VirtioNet.
- **Azure Confidential VMs (`Standard_DC2as_v6` AMD SEV-SNP & `Standard_DC2es_v6` Intel TDX)**:
  single reproducible `BOOTX64.EFI` over Hyper-V VMBus + NetVSC (`10.220.0.15/24`, gw `10.220.0.1`),
  reading region from Azure IMDS (`169.254.169.254`), attesting via UEFI `EFI_TCG2_PROTOCOL` OpenHCL + vTPM
  (+ IMDS `/acc/tdquote` on Intel TDX). -/

open Kernel Kernel.Net
open PogTdx
open PogTdx.Crypto
open PogTdx.Server

@[extern "silo_pog_unix_time"]
opaque unixTimeS : BaseIO UInt64

private def calibrateTicksPerSec : IO UInt64 := do
  let t0 ← Hw.ticks
  let m0 ← Efi.millis
  let mut m1 := m0
  while m1 < m0 + 50 do
    Hw.pause
    m1 ← Efi.millis
  let t1 ← Hw.ticks
  let dtTicks := if t1 > t0 then t1 - t0 else 1
  let dtMs := if m1 > m0 then m1 - m0 else 50
  return (dtTicks.toNat * 1000 / dtMs.toNat).toUInt64

def main : IO UInt32 := do
  let cvmInfo ← Efi.cvmInfo
  let isHyperV := ((cvmInfo >>> 8) &&& 1) != 0
  let isoType := (cvmInfo &&& 0xff).toNat
  Platform.write s!"pog-cvm: boot cvm_info=0x{Nat.toDigits 16 cvmInfo.toNat |> String.ofList} hv={isHyperV} iso={isoType}\n".toUTF8

  let (card, said) ← Wire.start
  if card.isSome then
    Platform.write s!"pog-tdx: claimed NIC ({said})\n".toUTF8
  else
    Platform.write s!"pog-tdx: using firmware SNP ({said})\n".toUTF8

  let mac ← match card with
    | some own => pure (Wire.mac own)
    | none => Efi.mac
  if mac.size != 6 then
    Platform.write "pog-tdx: no Ethernet MAC found\n".toUTF8
    return 2

  let isAzure := isHyperV && card.isSome
  let attestMode : AttestMode :=
    if isAzure then
      if isoType == 3 then .azureTdx else .azureSnp
    else
      .nativeTdx

  let quoteAt ←
    if attestMode == .nativeTdx then do
      let q ← Hw.alloc Kernel.Quote.room
      if q == 0 then
        Platform.write "pog-tdx: Hw.alloc quote buffer failed\n".toUTF8
        return 3
      pure q
    else
      pure 0

  let seed ← Platform.random 32
  let pqSeed ← Platform.random 32
  let cookie ← Platform.random 32
  if seed.size != 32 || pqSeed.size != 32 || cookie.size != 32 then
    Platform.write "pog-tdx: hardware RNG failed\n".toUTF8
    return 4

  let (mlDsaPk1952, mlDsaSk4032) ← match MlDsa65.keygenFromSeed pqSeed with
    | .ok pair => pure pair
    | .error why =>
      Platform.write s!"pog-tdx: ml-dsa-65 keygen failed: {why}\n".toUTF8
      return 5

  let ticksPerSec ← calibrateTicksPerSec
  let bootTicks ← Hw.ticks
  let bootMillis ← Efi.millis
  let bootUnixS ← unixTimeS
  let pk32 := Curve25519.ed25519PublicKey seed

  let ipv4 : ByteArray := if isAzure then ⟨#[10, 220, 0, 15]⟩ else PogTdx.Config.defaultIpv4
  let gatewayIp : ByteArray := match card.map Wire.around with
    | some a => a.gateway
    | none => ⟨#[10, 0, 2, 1]⟩
  let netCfg : Internet.Config := { mac, ipv4 }
  let mss : UInt16 := match card.map Wire.around with
    | some a => a.mss
    | none => 1460

  let card ← match card, Internet.solicit netCfg netCfg.ipv4 with
    | some own, some ann => pure (some (← Wire.sendAll own #[ann]))
    | none, some ann => do Efi.send ann; pure none
    | c, none => pure c

  let mut cardMut := card
  let mut gwMac : Option ByteArray := none
  let mut pending : Array ByteArray := #[]
  let mut anchorId := PogTdx.Config.defaultAnchorId
  let mut cloudProvider := PogTdx.Config.defaultCloudProvider

  let mut azureBoot : Option AzureBootState := none
  if isAzure then
    cloudProvider := "azure"
    let teeTag := if isoType == 3 then "tdx" else "snp"
    let mut region := "unknown"
    if let some own := cardMut then
      let mut curOwn := own
      for attempt in [0:4] do
        let (own', gw', saved, locRes) ← Imds.fetchAzureLocation curOwn netCfg gatewayIp gwMac
        curOwn := own'
        gwMac := gw'
        pending := pending ++ saved
        match locRes with
        | .ok loc =>
          region := loc
          Platform.write s!"pog-cvm: IMDS location={loc} (attempt={attempt})\n".toUTF8
          break
        | .error e =>
          Platform.write s!"pog-cvm: IMDS location attempt {attempt} failed: {e}\n".toUTF8
      cardMut := some curOwn
    anchorId := s!"azure-{region}-silo-{teeTag}"
    let (card', gw', savedBoot, bootRes) ← initAzureBoot (isoType == 3) cardMut netCfg gatewayIp gwMac
    cardMut := card'
    gwMac := gw'
    pending := pending ++ savedBoot
    match bootRes with
    | .ok st =>
      azureBoot := some st
      Platform.write s!"pog-cvm: initAzureBoot OK meas={st.workloadMeasurementHex} certs={st.vendorCertChainPem.size} ak={if st.akPubJwkJson.isEmpty then "missing" else "ok"}\n".toUTF8
    | .error e =>
      Platform.write s!"pog-cvm: initAzureBoot FAILED: {e}\n".toUTF8

  let env : AnchorConfig := {
    anchorId
    cloudProvider
    attestMode
    gatewayIp
    allowDevProver := PogTdx.Config.defaultAllowDevProver
    requirePq := PogTdx.Config.defaultRequirePq
    pinnedRootPkHex := PogTdx.Config.defaultPinnedRootPkHex
    pinnedRootPqPkHex := PogTdx.Config.defaultPinnedRootPqPkHex
    ed25519Seed32 := seed
    ed25519Pk32 := pk32
    mlDsaPk1952
    mlDsaSk4032
    cookieSecret32 := cookie
    bootUnixS
    bootMillis
    bootTicks
    ticksPerSec
    quoteAt
    azureBoot
  }
  Platform.write s!"pog-tdx: ready anchor_id={anchorId} cloud={cloudProvider} ipv4={formatIpv4 netCfg.ipv4} mss={mss} pk={toHex pk32} ticks_per_sec={ticksPerSec} boot_unix_s={bootUnixS}\n".toUTF8
  serve {
    env
    netCfg
    card := cardMut
    gatewayMac := gwMac
    pendingFrames := pending
    tcpPog := { listenPort := pogTcpPort, mss }
    tcpHttp := { listenPort := httpTcpPort, mss }
  }
