import PogAnchor.Service
import Kernel.CommandLine
import Platform

/-! # Hosted Simulator Entry Point (`pog-anchor-sim`)

Runs the exact same `PogAnchor.anchorService` framing & crypto over stdin/stdout pipes
on Lean's own runtime for local macOS/Linux end-to-end testing against `pog-nitro-relay`.
Resets `.done` connections back to `.idle` so multiple sequential sessions can share one pipe. -/

open PogAnchor PogAnchor.Crypto

private partial def loop (env : AnchorEnv) (conn : ConnState) : IO UInt32 := do
  let bytes ← Platform.read 65536
  if bytes.isEmpty then return 0
  let (env', connOpt, reply) ← anchorService.receive env conn bytes
  unless reply.isEmpty do
    Platform.write reply
  match connOpt with
  | none => return 0
  | some conn' =>
    let nextConn := match conn'.phase with
      | .done => { conn' with phase := .idle }
      | _ => conn'
    loop env' nextConn

def main (args : List String) : IO UInt32 := do
  let anchorId := (args.getD 0 "local-silo-nitro").toUTF8
  let cloud := (args.getD 1 "aws").toUTF8
  let bootUnixS : UInt64 := match args[2]? >>= fun s => Kernel.CommandLine.decimal? s.toUTF8 with
    | some n => n.toUInt64
    | none => 1795700000
  let seed ← Platform.random 32
  let pqSeed ← Platform.random 32
  let cookie ← Platform.random 32
  let pk := Curve25519.ed25519PublicKey seed
  let (mlDsaPk1952, mlDsaSk4032) ← match MlDsa65.keygenFromSeed pqSeed with
    | .ok pair => pure pair
    | .error msg => throw <| IO.userError s!"ml-dsa-65 keygen failed: {msg}"
  -- Hosted simulator uses CLOCK_MONOTONIC nanoseconds (1_000_000 kHz)
  let bootTsc ← Kernel.Hw.rdtsc
  let tscKhz ← Kernel.Hw.tscKhz
  let env : AnchorEnv := {
    anchorId
    cloudProvider := cloud
    ed25519Seed32 := seed
    ed25519Pk32 := pk
    mlDsaPk1952
    mlDsaSk4032
    cookieSecret32 := cookie
    bootUnixS
    bootTsc
    tscKhz := if tscKhz == 0 then 1000000 else tscKhz
    module := none
  }
  loop env anchorService.fresh
