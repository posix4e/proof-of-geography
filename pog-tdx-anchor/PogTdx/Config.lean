namespace PogTdx.Config

def defaultAnchorId : String := "tdx2-cluck-silo-tdx"
def defaultCloudProvider : String := "baremetal-tdx"
def defaultIpv4 : ByteArray := ⟨#[10, 0, 2, 15]⟩
def defaultAllowDevProver : Bool := false
def defaultPinnedRootPkHex : String := "37f0ca7f4b452691c837790c61ee3ee4bea1a8e0b3a60c407e71fac295dd5727"
def defaultPinnedRootPqPkHex : String := ""
def defaultRequirePq : Bool := false

end PogTdx.Config
