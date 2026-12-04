import Lake
open Lake DSL

package «pog-tdx-anchor»

require «silo-os» from "../../cluck"

target wallclockHosted pkg : System.FilePath := do
  let src ← inputTextFile (pkg.dir / "rt" / "wallclock_hosted.c")
  buildO (pkg.buildDir / "rt" / "wallclock_hosted.o") src
    #["-I", (← getLeanIncludeDir).toString] #["-O2", "-fPIC", "-Wall", "-Wextra", "-Werror"] "cc"

target azureProbeHosted pkg : System.FilePath := do
  let src ← inputTextFile (pkg.dir / "rt" / "azure_probe_hosted.c")
  buildO (pkg.buildDir / "rt" / "azure_probe_hosted.o") src
    #["-I", (← getLeanIncludeDir).toString] #["-O2", "-fPIC", "-Wall", "-Wextra", "-Werror"] "cc"

target platformHosted pkg : System.FilePath := do
  let osDir := pkg.dir / ".." / ".." / "cluck"
  let src ← inputTextFile (osDir / "rt" / "hosted" / "platform.c")
  buildO (pkg.buildDir / "rt" / "platform_hosted.o") src
    #["-I", (← getLeanIncludeDir).toString] #["-O2", "-fPIC"] "cc"

target efiHosted pkg : System.FilePath := do
  let osDir := pkg.dir / ".." / ".." / "cluck"
  let src ← inputTextFile (osDir / "rt" / "hosted" / "efi.c")
  buildO (pkg.buildDir / "rt" / "efi_hosted.o") src
    #["-I", (← getLeanIncludeDir).toString] #["-O2", "-fPIC"] "cc"

@[default_target]
lean_lib PogTdx

@[default_target]
lean_exe «pog-tdx-test» where
  root := `PogTdx.Test
  moreLinkObjs := #[platformHosted, efiHosted, wallclockHosted]

@[default_target]
lean_exe «pog-tdx-os» where
  root := `PogTdx.Main
  moreLinkObjs := #[platformHosted, efiHosted, wallclockHosted]

lean_exe «pog-azure-probe» where
  root := `PogTdx.AzureProbe
  moreLinkObjs := #[platformHosted, efiHosted, wallclockHosted, azureProbeHosted]
