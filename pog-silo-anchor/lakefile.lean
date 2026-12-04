import Lake
open Lake DSL

/-! pog-silo-anchor: Proof of Geography Anchor node on the silo-os Lean 4 Nitro unikernel. -/

package «pog-silo-anchor»

require «silo-os» from "../../silo-os"

target platformHosted pkg : System.FilePath := do
  let src ← inputTextFile (pkg.dir / ".." / ".." / "silo-os" / "rt" / "hosted" / "platform.c")
  buildO (pkg.buildDir / "rt" / "platform_hosted.o") src
    #["-I", (← getLeanIncludeDir).toString] #["-O2", "-fPIC"] "cc"

@[default_target]
lean_lib PogAnchor

@[default_target]
lean_exe «pog-anchor-test» where
  root := `PogAnchor.Test
  moreLinkObjs := #[platformHosted]

@[default_target]
lean_exe «pog-anchor-sim» where
  root := `PogAnchor.SimMain
  moreLinkObjs := #[platformHosted]

@[default_target]
lean_exe «pog-anchor-os» where
  root := `PogAnchor.OsMain
  moreLinkObjs := #[platformHosted]
