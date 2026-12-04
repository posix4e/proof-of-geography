import Kernel.Efi
import Kernel.Quote
import Kernel.Tpm2
import Kernel.Net.Internet
import Kernel.Net.Wire
import PogTdx.Crypto.Hex
import PogTdx.Crypto.Base64
import PogTdx.Crypto.Sha2
import PogTdx.Protocol
import PogTdx.Json
import PogTdx.Imds

/-! # Hardware TEE Quote Generation (Native Intel TDX & Azure OpenHCL + vTPM)

- **Native Intel TDX (GCP C3 / bare-metal)**: `TDG.MR.REPORT` (`Efi.report`) followed by
  `TDG.VP.VMCALL<GetQuote>` (`Kernel.Quote.ask`).
- **Azure CVM (AMD SEV-SNP `DC2as_v6` & Intel TDX `DC2es_v6` under OpenHCL)**:
  1. `TPM2_NV_Write(0x01400002, report_data)` -> OpenHCL binds `user-data` into hardware report
  2. `TPM2_NV_Read(0x01400001)` -> composite HCL report (HCL header + hardware report + runtime JSON)
  3. `TPM2_PCR_Read(SHA-256 PCR 4)` -> exact `BOOTX64.EFI` measurement (identical across all regions)
  4. `TPM2_Quote(0x81000003, SHA-256(report_data), PCR 4)` -> RSA-2048 signed quote from HCL-bound AK
  5. On Intel TDX: `POST http://169.254.169.254/acc/tdquote` -> signed Intel TDX DCAP Quote
  6. Encodes compact self-identifying `"AZVT"` binary envelope into `raw_quote_b64`. -/

namespace PogTdx

open Kernel Kernel.Net
open PogTdx.Crypto
open PogTdx.Protocol
open PogTdx.Json

inductive AttestMode where
  | nativeTdx
  | azureSnp
  | azureTdx
  deriving BEq

private def clockMillis : BaseIO UInt64 := do
  match ← Efi.millis.toBaseIO with
  | .ok t => pure t
  | .error _ => pure 0

def azurePcrIndices : List Nat := [0, 1, 2, 4, 7, 11]

structure AzureBootState where
  isTdx : Bool
  hclRaw : ByteArray
  akPubJwkJson : String
  pcrValues : Array (Nat × ByteArray)
  workloadMeasurementHex : String
  rawHwQuote : ByteArray
  vendorCertChainPem : Array String
  migrationDisabled : Bool
  debugDisabled : Bool

private def trimNullBytes (b : ByteArray) : ByteArray := Id.run do
  let mut hi := b.size
  for i in [0:b.size] do
    if b[i]! == 0 then
      hi := i
      break
  return b.extract 0 hi

def extractHclAkPubJson? (runtimeData : ByteArray) : Option String := do
  let cleaned := trimNullBytes runtimeData
  let arr ← findJsonArray? cleaned "keys"
  findArrayObjectByKey? arr "kid" "HCLAkPub"

/-- Initialize Azure CVM attestation state once at boot:
extend PCR 11 for non-zero immutable measurement, read PCRs [0,1,2,4,7,11],
read HCL report `0x01400001`, and fetch cached Intel DCAP `/acc/tdquote` (TDX)
or THIM `[VCEK, ASK, ARK]` certs (AMD SEV-SNP). -/
def initAzureBoot (isTdx : Bool) (card : Option Wire.Own) (netCfg : Internet.Config)
    (gatewayIp : ByteArray) (gatewayMac : Option ByteArray) :
    IO (Option Wire.Own × Option ByteArray × Array ByteArray × Except String AzureBootState) := do
  let pcr4 ← match ← Tpm2.pcrReadSha256 4 with
    | .ok p => pure p
    | .error e => return (card, gatewayMac, #[], .error s!"Azure vTPM PCR4 read failed: {e}")

  -- Extend PCR 11 deterministically from PCR 4 so both bootloader/UKI (PCR4) + OS (PCR11)
  -- measurements are non-zero and identical across regions for this exact BOOTX64.EFI.
  let pcr11Dig := sha256 ("silo-os-pog-azure-v2:".toUTF8 ++ pcr4)
  if let .error e := ← Tpm2.pcrExtendSha256 11 pcr11Dig then
    return (card, gatewayMac, #[], .error s!"Azure vTPM PCR11 extend failed: {e}")

  let pcrDigests ← match ← Tpm2.pcrReadMultiSha256 azurePcrIndices with
    | .ok arr => pure arr
    | .error e => return (card, gatewayMac, #[], .error s!"Azure vTPM multi-PCR read failed: {e}")

  let mut pcrValues : Array (Nat × ByteArray) := #[]
  for i in [0:azurePcrIndices.length] do
    pcrValues := pcrValues.push (azurePcrIndices[i]!, pcrDigests[i]!)
  let workloadMeasurementHex := computeAzurePcrWorkloadMeasurement pcrValues

  let hclRaw ← match ← Tpm2.nvRead Tpm2.nvIndexHclReport with
    | .ok b => pure b
    | .error e => return (card, gatewayMac, #[], .error s!"Azure OpenHCL 0x01400001 read failed: {e}")

  let some hcl := Tpm2.parseHclReport? hclRaw
    | return (card, gatewayMac, #[], .error s!"Azure OpenHCL report malformed ({hclRaw.size} bytes)")
  let akPubJwkJson := (extractHclAkPubJson? hcl.runtimeData).getD ""

  let mut curCard := card
  let mut gwMac := gatewayMac
  let mut savedAll : Array ByteArray := #[]

  if isTdx then
    let some own := curCard
      | return (curCard, gwMac, savedAll, .error "Azure TDX IMDS /acc/tdquote requires NIC driver")
    let mut curOwn := own
    let mut tdQuoteOpt : Option ByteArray := none
    let mut lastErr := ""
    for _ in [0:3] do
      let (own', gw', savedImds, qRes) ← Imds.fetchAzureTdQuote curOwn netCfg gatewayIp gwMac hcl.hwReport
      curOwn := own'
      gwMac := gw'
      savedAll := savedAll ++ savedImds
      match qRes with
      | .ok q => tdQuoteOpt := some q; break
      | .error e => lastErr := e
    curCard := some curOwn
    let some tdQuote := tdQuoteOpt
      | return (curCard, gwMac, savedAll, .error s!"Azure IMDS /acc/tdquote failed: {lastErr}")
    let some parsed := parseTdxQuoteFields? tdQuote
      | return (curCard, gwMac, savedAll, .error s!"Azure TDX quote short ({tdQuote.size} bytes)")
    return (curCard, gwMac, savedAll, .ok {
      isTdx := true
      hclRaw
      akPubJwkJson
      pcrValues
      workloadMeasurementHex
      rawHwQuote := tdQuote
      vendorCertChainPem := #[]
      migrationDisabled := parsed.migrationDisabled
      debugDisabled := parsed.debugDisabled
    })
  else
    if hcl.hwReport.size < 1184 then
      return (curCard, gwMac, savedAll, .error s!"Azure SEV-SNP report short ({hcl.hwReport.size} bytes)")
    let policy := readU64LE hcl.hwReport 0x08
    let migrationDisabled := (policy &&& ((1 : UInt64) <<< 18)) == 0
    let debugDisabled := (policy &&& ((1 : UInt64) <<< 19)) == 0
    let mut certs : Array String := #[]
    if let some own := curCard then
      let mut curOwn := own
      let mut lastErr := ""
      for _ in [0:3] do
        let (own', gw', savedImds, cRes) ← Imds.fetchAzureThimAmdCerts curOwn netCfg gatewayIp gwMac
        curOwn := own'
        gwMac := gw'
        savedAll := savedAll ++ savedImds
        match cRes with
        | .ok c => certs := c; break
        | .error e => lastErr := e
      curCard := some curOwn
      if certs.size < 3 then
        return (curCard, gwMac, savedAll, .error s!"Azure IMDS THIM AMD certs failed: {lastErr}")
    else
      return (curCard, gwMac, savedAll, .error "Azure SNP IMDS THIM requires NIC driver")
    return (curCard, gwMac, savedAll, .ok {
      isTdx := false
      hclRaw
      akPubJwkJson
      pcrValues
      workloadMeasurementHex
      rawHwQuote := hcl.hwReport
      vendorCertChainPem := certs
      migrationDisabled
      debugDisabled
    })

/-- Generate a fresh `AzureCvmHclVtpm` attestation bound to `pk32` and `nonce` via `TPM2_Quote`
over `[0, 1, 2, 4, 7, 11]` with `extraData = SHA-256("pog-azure-vtpm-v1" || pk32 || nonce)`. -/
def attestAzureBoot (boot : AzureBootState) (pk32 nonce : ByteArray) (nowUnixS : UInt64) :
    IO (Except String TeeQuoteJson) := do
  let reportData := computeReportData pk32 nonce
  let qual := computeAzureVtpmQualifyingData pk32 nonce
  let qr ← match ← Tpm2.quoteMultiSha256 Tpm2.handleAk qual azurePcrIndices with
    | .ok q => pure q
    | .error e => return .error s!"Azure vTPM Quote failed: {e}"
  let pcrHexPairs := boot.pcrValues.map fun (idx, dig) => (idx, toHex dig)
  return .ok {
    vendor := if boot.isTdx then "IntelTdx" else "AmdSevSnp"
    publicKeyHex := toHex pk32
    workloadMeasurementHex := boot.workloadMeasurementHex
    reportDataHex := toHex reportData
    nonceHex := toHex nonce
    migrationDisabled := boot.migrationDisabled
    debugDisabled := boot.debugDisabled
    secureTscEnabled := true
    rawQuoteB64 := Base64.encode boot.rawHwQuote
    vendorCertChainPem := boot.vendorCertChainPem
    workloadAttestation := some {
      hclReportB64 := Base64.encode boot.hclRaw
      vtpmQuoteB64 := Base64.encode qr.quoted
      vtpmQuoteSigB64 := Base64.encode qr.signature
      pcrValues := pcrHexPairs
      akPubJwkJson := boot.akPubJwkJson
    }
    generatedAtUnixS := nowUnixS
  }

def attestTdx (quoteAt : UInt64) (pk32 nonce : ByteArray) (nowUnixS : UInt64) :
    IO (Except String TeeQuoteJson) := do
  if quoteAt == 0 then
    return .error "quote shared buffer unallocated"
  let reportData := computeReportData pk32 nonce
  let report ← Efi.report reportData
  if report.size != 1024 then
    return .error s!"Efi.report returned {report.size} bytes (not in Intel TDX trust domain?)"
  match ← Kernel.Quote.ask quoteAt report clockMillis 5000 with
  | .lost => return .error "QGS timed out (host left quote buffer dirty)"
  | .refused why => return .error s!"QGS refused quote: {why}"
  | .quote raw =>
    let some parsed := parseTdxQuoteFields? raw
      | return .error s!"TDX quote shorter than {tdxQuoteMinLen} bytes ({raw.size})"
    if parsed.reportData != reportData then
      return .error "TDX quote REPORTDATA mismatch"
    return .ok {
      vendor := "IntelTdx"
      publicKeyHex := toHex pk32
      workloadMeasurementHex := toHex parsed.mrtd
      reportDataHex := toHex reportData
      nonceHex := toHex nonce
      migrationDisabled := parsed.migrationDisabled
      debugDisabled := parsed.debugDisabled
      secureTscEnabled := true
      rawQuoteB64 := Base64.encode raw
      generatedAtUnixS := nowUnixS
    }

end PogTdx
