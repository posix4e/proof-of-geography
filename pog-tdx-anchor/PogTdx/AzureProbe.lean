import Kernel.Hw
import Kernel.Efi
import Platform

/-! Diagnostic UEFI probe for Azure Confidential VMs (`Standard_DC2as_v6` / `Standard_DC2es_v6`).
Prints CPUID, UEFI SNP / CC / TCG2 capabilities, PCI device enumeration, and claims the first
network / Microsoft / Mellanox PCI device to inspect BAR windows and shared DMA memory. -/

open Kernel

@[extern "pog_azure_probe_hw"]
private opaque probeHw : IO String

private def say (line : String) : IO Unit :=
  Platform.write (line ++ "\n").toUTF8

private def hex (n : Nat) (digits : Nat := 4) : String :=
  let shown := Nat.toDigits 16 n
  String.ofList (List.replicate (digits - shown.length) '0' ++ shown)

private def hexBytes (b : ByteArray) : String := Id.run do
  let mut s := ""
  for i in [0:b.size] do
    s := s ++ (if i == 0 then "" else ":") ++ hex (b.get! i).toNat 2
  return s

def main : IO UInt32 := do
  say "=== POG-AZURE-PROBE START ==="
  let hw ← probeHw
  Platform.write hw.toUTF8

  match ← Efi.mac.toBaseIO with
  | .ok mac => say s!"efi.mac: {hexBytes mac}"
  | .error _ => say "efi.mac: unavailable"

  let count ← Hw.devices
  say s!"pci.devices: {count}"
  let mut nicCandidate : Option USize := none
  let mut fallbackCandidate : Option USize := none
  for i in [0:count.toNat] do
    let id ← Hw.config i.toUSize 0 4
    let kind ← Hw.config i.toUSize 8 4
    let vid := (id &&& 0xffff).toNat
    let did := (id >>> 16).toNat
    let cls := (kind >>> 8).toNat
    let rev := (kind &&& 0xff).toNat
    say s!"  pci[{i}]: vendor={hex vid} device={hex did} class={hex cls 6} rev={hex rev 2}"
    if (cls >>> 16) == 0x02 && nicCandidate.isNone then
      nicCandidate := some i.toUSize
    if (vid == 0x15b3 || vid == 0x1414) && fallbackCandidate.isNone then
      fallbackCandidate := some i.toUSize

  let chosen := nicCandidate.orElse fun _ => fallbackCandidate
  match chosen with
  | none =>
    say "pci.claim: no network / Mellanox (15b3) / Microsoft (1414) PCI device found"
  | some idx =>
    let id ← Hw.config idx 0 4
    let vid := (id &&& 0xffff).toNat
    let did := (id >>> 16).toNat
    let ok ← Hw.claim idx
    say s!"pci.claim(idx={idx}, {hex vid}:{hex did}): {ok}"
    if ok then
      for w in (← Hw.windows) do
        if w.size != 0 then
          say s!"  window base=0x{hex w.base.toNat 12} size={w.size}"
      let page ← Hw.alloc 4096
      say s!"  shared_page=0x{hex page.toNat 12}"
      if page != 0 then
        let pat := ByteArray.mk ((Array.range 32).map fun i => (i * 5 + 3).toUInt8)
        Hw.store (page + 64) pat
        let back ← Hw.load (page + 64) 32
        say s!"  shared_roundtrip={back == pat}"

  say "=== POG-AZURE-PROBE DONE ==="
  return 0
