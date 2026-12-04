#!/usr/bin/env bash
set -euo pipefail

# Build and deploy 3 zero-Linux pure-Lean-4 Azure Confidential VM PoG Anchors
# from ONE identical reproducible BOOTX64.EFI (identical vTPM PCR 4 across regions & TEEs):
#   - southcentralus (San Antonio, TX): Standard_DC2as_v6 (AMD SEV-SNP)
#   - westus         (California):      Standard_DC2es_v6 (Intel TDX)
#   - westus3        (Phoenix, AZ):     Standard_DC2es_v6 (Intel TDX)
#
# Usage:
#   ./scripts/deploy-azure-us.sh [--version 1.0.0] [--rg rg-pog-azure-prod] [--skip-build]

RG="${POG_AZURE_RG:-rg-pog-azure-prod}"
GAL="${POG_AZURE_GAL:-pogazprodgal}"
IMG_DEF="${POG_AZURE_IMG_DEF:-pog-cvm-anchor}"
VERSION="1.0.0"
SKIP_BUILD="0"
BUILD_HOST="${POG_BUILD_HOST:-tdx2@tdx2}"

while [ $# -gt 0 ]; do
  case "$1" in
    --version) VERSION="${2:?}"; shift 2 ;;
    --rg) RG="${2:?}"; shift 2 ;;
    --skip-build) SKIP_BUILD="1"; shift ;;
    *) echo "Unknown option: $1" >&2; exit 2 ;;
  esac
done

SUB="$(az account show --query id -o tsv)"
SA="${POG_AZURE_SA:-pogazprod$(printf '%s' "$SUB" | tr -d '-' | cut -c1-8)}"

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
STATE_DIR="$ROOT/deploy/azure-state"
mkdir -p "$STATE_DIR"

# region|vm_name|slug|city|lat|lon|size|tee_vendor
NODES=(
  "southcentralus|pog-az-sat-snp|sat-az|San Antonio, TX|29.4241|-98.4936|Standard_DC2as_v6|AmdSevSnp"
  "westus|pog-az-sjc-tdx|sjc-az|San Jose, CA|37.3382|-121.8863|Standard_DC2es_v6|IntelTdx"
  "westus3|pog-az-phx-tdx|phx-az|Phoenix, AZ|33.4484|-112.0740|Standard_DC2es_v6|IntelTdx"
)

az group create -n "$RG" -l southcentralus -o none
if ! az storage account show -g "$RG" -n "$SA" >/dev/null 2>&1; then
  az storage account create -g "$RG" -n "$SA" -l southcentralus --sku Standard_LRS --allow-blob-public-access false -o none
fi
az storage container create --account-name "$SA" --name vhd --auth-mode key --only-show-errors -o none

if ! az sig show -g "$RG" --gallery-name "$GAL" >/dev/null 2>&1; then
  az sig create -g "$RG" --gallery-name "$GAL" -l southcentralus -o none
fi
if ! az sig image-definition show -g "$RG" --gallery-name "$GAL" --gallery-image-definition "$IMG_DEF" >/dev/null 2>&1; then
  az sig image-definition create -g "$RG" --gallery-name "$GAL" \
    --gallery-image-definition "$IMG_DEF" \
    --publisher EasyEnclave --offer SiloOS --sku PogCvm \
    --os-type Linux --os-state Specialized --hyper-v-generation V2 \
    --features SecurityType=ConfidentialVmSupported \
    -o none
fi

if [ "$SKIP_BUILD" != "1" ]; then
  echo "=== Building single reproducible BOOTX64.EFI + Azure VHD on ${BUILD_HOST} ==="
  ssh "$BUILD_HOST" "export PATH=\"\$HOME/.elan/bin:\$PATH\"
set -e
cd ~/src/pog-tdx-anchor
./scripts/build-efi cvm
~/src/cluck/scripts/azure-vhd .lake/build/efi/cvm/pog-tdx-os/BOOTX64.EFI /tmp/pog-azure-prod-${VERSION}.vhd
sha256sum .lake/build/efi/cvm/pog-tdx-os/BOOTX64.EFI"
  SAS="$(az storage container generate-sas --account-name "$SA" --name vhd --permissions racwdl --expiry 2027-01-01T00:00:00Z --auth-mode key --only-show-errors -o tsv)"
  ssh "$BUILD_HOST" "azcopy copy /tmp/pog-azure-prod-${VERSION}.vhd \"https://${SA}.blob.core.windows.net/vhd/pog-azure-prod-${VERSION}.vhd?${SAS}\" --blob-type PageBlob --overwrite=true"
  az sig image-version create \
    -g "$RG" --gallery-name "$GAL" \
    --gallery-image-definition "$IMG_DEF" \
    --gallery-image-version "$VERSION" \
    --os-vhd-uri "https://${SA}.blob.core.windows.net/vhd/pog-azure-prod-${VERSION}.vhd" \
    --os-vhd-storage-account "/subscriptions/${SUB}/resourceGroups/${RG}/providers/Microsoft.Storage/storageAccounts/${SA}" \
    --target-regions southcentralus westus westus3 \
    --replica-count 1 \
    -o none
fi

IMG_ID="/subscriptions/${SUB}/resourceGroups/${RG}/providers/Microsoft.Compute/galleries/${GAL}/images/${IMG_DEF}/versions/${VERSION}"

for entry in "${NODES[@]}"; do
  IFS='|' read -r loc vm slug city lat lon size tee <<< "$entry"
  if ! az network nsg show -g "$RG" -n "${slug}-nsg" >/dev/null 2>&1; then
    az network nsg create -g "$RG" -n "${slug}-nsg" -l "$loc" -o none
    az network nsg rule create -g "$RG" --nsg-name "${slug}-nsg" -n allow-pog-tcp \
      --priority 100 --direction Inbound --access Allow --protocol Tcp \
      --source-address-prefixes '*' --source-port-ranges '*' \
      --destination-address-prefixes '*' --destination-port-ranges 7443 7445 -o none
    az network nsg rule create -g "$RG" --nsg-name "${slug}-nsg" -n allow-pog-udp \
      --priority 110 --direction Inbound --access Allow --protocol Udp \
      --source-address-prefixes '*' --source-port-ranges '*' \
      --destination-address-prefixes '*' --destination-port-ranges 40000 -o none
    az network nsg rule create -g "$RG" --nsg-name "${slug}-nsg" -n deny-all-inbound \
      --priority 4000 --direction Inbound --access Deny --protocol '*' \
      --source-address-prefixes '*' --source-port-ranges '*' \
      --destination-address-prefixes '*' --destination-port-ranges '*' -o none
  fi
  if ! az network vnet show -g "$RG" -n "${slug}-vnet" >/dev/null 2>&1; then
    az network vnet create -g "$RG" -n "${slug}-vnet" -l "$loc" \
      --address-prefixes 10.220.0.0/24 --subnet-name default --subnet-prefixes 10.220.0.0/24 \
      --network-security-group "${slug}-nsg" -o none
  fi
  if ! az network public-ip show -g "$RG" -n "${slug}-pip" >/dev/null 2>&1; then
    az network public-ip create -g "$RG" -n "${slug}-pip" -l "$loc" \
      --sku Standard --allocation-method Static --version IPv4 -o none
  fi
  if ! az network nic show -g "$RG" -n "${slug}-nic" >/dev/null 2>&1; then
    az network nic create -g "$RG" -n "${slug}-nic" -l "$loc" \
      --vnet-name "${slug}-vnet" --subnet default \
      --private-ip-address 10.220.0.15 \
      --public-ip-address "${slug}-pip" \
      --network-security-group "${slug}-nsg" -o none
  fi
  if ! az vm show -g "$RG" -n "$vm" >/dev/null 2>&1; then
    echo "Launching ${vm} (${size}, ${loc})..."
    az vm create \
      -g "$RG" -n "$vm" -l "$loc" \
      --size "$size" \
      --image "$IMG_ID" --specialized \
      --security-type ConfidentialVM --enable-vtpm true --enable-secure-boot false \
      --os-disk-security-encryption-type VMGuestStateOnly \
      --nics "${slug}-nic" \
      --os-disk-delete-option Delete \
      --no-wait -o none
  fi
done

for entry in "${NODES[@]}"; do
  IFS='|' read -r loc vm slug city lat lon size tee <<< "$entry"
  az vm wait -g "$RG" -n "$vm" --created -o none
  pub_ip="$(az network public-ip show -g "$RG" -n "${slug}-pip" --query ipAddress -o tsv)"
  echo "Waiting for ${vm} (${pub_ip}:7445)..."
  python3 - "$pub_ip" "$STATE_DIR/${slug}.json" "$loc" "$slug" "$city" "$lat" "$lon" "$size" "$tee" <<'PY'
import json, sys, time, urllib.request
ip, out_path, loc, slug, city, lat, lon, size, tee = sys.argv[1:]
for _ in range(45):
    try:
        urllib.request.urlopen(f"http://{ip}:7445/health", timeout=3).read()
        info = json.loads(urllib.request.urlopen(f"http://{ip}:7445/info", timeout=12).read().decode())
        doc = {
            "anchor_id": info["anchor_id"],
            "cloud_provider": "azure",
            "region": loc,
            "city": city,
            "tee_vendor": tee,
            "instance_type": size,
            "location": {"lat": float(lat), "lon": float(lon)},
            "endpoint_tcp": f"{ip}:7443",
            "endpoint_udp": f"{ip}:40000",
            "public_key_hex": info["public_key_hex"],
            "https_url": f"http://{ip}:7445",
            "slug": slug,
            "pcr4": info["tee_quote"]["workload_measurement_hex"],
        }
        open(out_path, "w").write(json.dumps(doc, indent=2) + "\n")
        print(f"READY {info['anchor_id']} ({ip}) tee={tee} pcr4={doc['pcr4']}")
        sys.exit(0)
    except Exception:
        time.sleep(2)
sys.exit(f"TIMEOUT waiting for {ip}:7445")
PY
done
