import PogAnchor.Service
import Kernel.CommandLine

/-! # Bare-Metal AWS Nitro Enclave Entry Point (`pog-anchor-os`)

Initializes ephemeral Ed25519 & cookie keys from NSM `GetRandom`, anchors wall time from
NSM attestation timestamp, detects hardware TSC frequency (KVM/Intel CPUID or `pog.tsc_khz=`),
and serves `anchorService` over `virtio-vsock` port 5005. -/

open Kernel PogAnchor PogAnchor.Crypto

def servicePort : UInt32 := 5005

private def cmdOrDefault (line : ByteArray) (key defaultVal : String) : ByteArray :=
  match CommandLine.value? line key with
  | some v => if v.isEmpty then defaultVal.toUTF8 else v
  | none => defaultVal.toUTF8

private def parseTscKhz (line : ByteArray) (hwKhz : UInt64) : UInt64 :=
  if hwKhz != 0 then hwKhz
  else
    match CommandLine.value? line "pog.tsc_khz" >>= CommandLine.decimal? with
    | some k => if k == 0 then 2500000 else k.toUInt64
    | none => 2500000

private def initEnv (module : Option SecureModule) : IO (Except UInt32 AnchorEnv) := do
  let line ← Hw.commandLine
  let anchorId := cmdOrDefault line "pog.anchor_id" "aws-silo-nitro-01"
  let cloudProvider := cmdOrDefault line "pog.cloud_provider" "aws"
  let hwKhz ← Hw.tscKhz
  let tscKhz := parseTscKhz line hwKhz
  let bootTsc ← Hw.rdtsc

  let (seedOpt, module) ← randomBytes module 32
  let some seed := seedOpt
    | do say "pog: random seed failed"; return .error 10
  let (pqSeedOpt, module) ← randomBytes module 32
  let some pqSeed := pqSeedOpt
    | do say "pog: pq random seed failed"; return .error 12
  let (cookieOpt, module) ← randomBytes module 32
  let some cookie := cookieOpt
    | do say "pog: cookie secret failed"; return .error 11

  let (mlDsaPk1952, mlDsaSk4032) ← match MlDsa65.keygenFromSeed pqSeed with
    | .ok pair => pure pair
    | .error msg => do say s!"pog: ml-dsa-65 keygen failed: {msg}"; return .error 13

  let (bootUnixS, module) ← match module with
    | none => pure (1795700000, none)
    | some m => do
      let (tOpt, m') ← m.time
      let t := tOpt.getD 0
      pure (t.toUInt64, some m')

  let pk := Curve25519.ed25519PublicKey seed
  say s!"pog: anchor_id={bytesToAscii anchorId} pk={toHex pk} tsc_khz={tscKhz} boot_unix_s={bootUnixS}"
  return .ok {
    anchorId
    cloudProvider
    ed25519Seed32 := seed
    ed25519Pk32 := pk
    mlDsaPk1952
    mlDsaSk4032
    cookieSecret32 := cookie
    bootUnixS
    bootTsc
    tscKhz
    module
  }

def main : IO UInt32 := run servicePort anchorService initEnv
