#!/usr/bin/env bash
set -euo pipefail

# Build and deploy zero-Linux pure-Lean-4 Intel TDX PoG Anchors on GCP C3 (c3-standard-4)
# across supported US TDX regions (`us-central1`, `us-east1`, `us-east4`, `us-east5`, `us-west1`).
# Runs on an x86-64 Linux host with cluck at ../cluck and gcloud authenticated (tdx2).

export PATH="$HOME/google-cloud-sdk/bin:$HOME/.elan/bin:$PATH"

here="$(cd "$(dirname "$0")/.." && pwd)"
cluck_dir="${SILO_OS_DIR:-"$(cd "$here/../cluck" && pwd)"}"
bucket="${POG_GCE_BUCKET:-easyenclave-images}"
project="$(gcloud config get-value project 2>/dev/null)"
[ -n "$project" ] || { echo "No active gcloud project configured" >&2; exit 1; }

state_dir="$here/deploy/gcp-state"
log_dir="$here/deploy/logs"
mkdir -p "$state_dir" "$log_dir"

orig_config="$(cat "$here/PogTdx/Config.lean")"
restore_config() {
  printf '%s\n' "$orig_config" > "$here/PogTdx/Config.lean"
}
trap restore_config EXIT

# Idempotently create tag-scoped firewall rules on VPC `default`
if ! gcloud compute firewall-rules describe pog-tdx-anchor-allow >/dev/null 2>&1; then
  gcloud compute firewall-rules create pog-tdx-anchor-allow \
    --network=default \
    --priority=800 \
    --direction=INGRESS \
    --action=ALLOW \
    --rules=tcp:7443,tcp:7445,udp:40000 \
    --source-ranges=0.0.0.0/0 \
    --target-tags=pog-tdx-anchor >/dev/null
fi
if ! gcloud compute firewall-rules describe pog-tdx-anchor-deny-rest >/dev/null 2>&1; then
  gcloud compute firewall-rules create pog-tdx-anchor-deny-rest \
    --network=default \
    --priority=900 \
    --direction=INGRESS \
    --action=DENY \
    --rules=all \
    --source-ranges=0.0.0.0/0 \
    --target-tags=pog-tdx-anchor >/dev/null
fi

# zone|anchor_id|slug|city|lat|lon|private_ip
NODES=(
  "us-central1-a|gcp-us-central1-silo-tdx|dsm-gcp|Council Bluffs, IA|41.2619|-95.8608|10.128.0.15"
  "us-east1-c|gcp-us-east1-silo-tdx|chs-gcp|Moncks Corner, SC|33.1960|-80.0131|10.142.0.15"
  "us-west1-a|gcp-us-west1-silo-tdx|pdx-gcp|The Dalles, OR|45.5946|-121.1787|10.138.0.15"
  "us-east4-a|gcp-us-east4-silo-tdx|iad-gcp|Ashburn, VA (GCP)|39.0438|-77.4874|10.150.0.15"
  "us-east5-b|gcp-us-east5-silo-tdx|cmh-gcp|Columbus, OH|39.9612|-82.9988|10.202.0.15"
)

echo "=== Building per-region zero-Linux TDX images (project: $project, bucket: $bucket) ==="
cd "$here"
for entry in "${NODES[@]}"; do
  IFS='|' read -r zone aid slug city lat lon priv_ip <<< "$entry"
  IFS='.' read -r a b c d <<< "$priv_ip"
  cat > "$here/PogTdx/Config.lean" <<EOF
namespace PogTdx.Config

def defaultAnchorId : String := "${aid}"
def defaultCloudProvider : String := "gcp"
def defaultIpv4 : ByteArray := ⟨#[${a}, ${b}, ${c}, ${d}]⟩
def defaultAllowDevProver : Bool := true

end PogTdx.Config
EOF
  "$here/scripts/build-efi" tdx pog-tdx-os >/dev/null
  "$cluck_dir/scripts/gce-image" "$here/.lake/build/efi/tdx/pog-tdx-os/BOOTX64.EFI" "/tmp/${aid}.tar.gz" >/dev/null
  echo "  Built disk tarball /tmp/${aid}.tar.gz (ipv4=${priv_ip})"
done

restore_config
trap - EXIT

deploy_one() {
  local zone="$1" aid="$2" slug="$3" city="$4" lat="$5" lon="$6" priv_ip="$7"
  local region="${zone%-*}"
  local nat_ip="" existing_status="" existing_info
  if existing_info="$(gcloud compute instances describe "$aid" --zone="$zone" --format='value(status,networkInterfaces[0].accessConfigs[0].natIP)' 2>/dev/null)"; then
    existing_status="${existing_info%%$'\t'*}"
    nat_ip="${existing_info#*$'\t'}"
  fi
  if [ "$existing_status" = "RUNNING" ] && [ -n "$nat_ip" ] && \
     curl -sf --max-time 3 "http://${nat_ip}:7445/health" >/dev/null 2>&1 && \
     curl -sf --max-time 6 "http://${nat_ip}:7445/info" > "/tmp/${aid}.info.json" 2>/dev/null; then
    echo "Reusing live $aid in $zone -> public IP $nat_ip (private $priv_ip)"
  else
    gcloud storage cp "/tmp/${aid}.tar.gz" "gs://${bucket}/${aid}.tar.gz" >/dev/null
    gcloud compute instances delete "$aid" --zone="$zone" --quiet >/dev/null 2>&1 || true
    gcloud compute images delete "$aid" --quiet >/dev/null 2>&1 || true
    gcloud compute images create "$aid" \
      --source-uri="gs://${bucket}/${aid}.tar.gz" \
      --guest-os-features=UEFI_COMPATIBLE,GVNIC,TDX_CAPABLE >/dev/null
    nat_ip="$(gcloud compute instances create "$aid" \
      --zone="$zone" \
      --machine-type=c3-standard-4 \
      --confidential-compute-type=TDX \
      --maintenance-policy=TERMINATE \
      --image="$aid" \
      --no-service-account \
      --no-scopes \
      --no-shielded-secure-boot \
      --tags=pog-tdx-anchor \
      --network-interface="nic-type=GVNIC,subnet=default,private-network-ip=${priv_ip}" \
      --format='value(networkInterfaces[0].accessConfigs[0].natIP)')"
    echo "Launched $aid in $zone -> public IP $nat_ip (private $priv_ip)"

    local ok=0
    for _ in $(seq 1 60); do
      if curl -sf --max-time 3 "http://${nat_ip}:7445/health" >/dev/null 2>&1 && \
         curl -sf --max-time 6 "http://${nat_ip}:7445/info" > "/tmp/${aid}.info.json" 2>/dev/null; then
        ok=1
        break
      fi
      sleep 2
    done

    if [ "$ok" -ne 1 ]; then
      echo "ERROR: $aid ($nat_ip) failed /health or /info; serial console:" >&2
      gcloud compute instances get-serial-port-output "$aid" --zone="$zone" 2>&1 | tail -n 40 >&2 || true
      return 1
    fi
  fi

  local serial_file="/tmp/${aid}.serial.log"
  gcloud compute instances get-serial-port-output "$aid" --zone="$zone" > "$serial_file" 2>/dev/null || true

  python3 - "/tmp/${aid}.info.json" "${state_dir}/${aid}.json" "$aid" "$region" "$zone" "$slug" "$city" "$lat" "$lon" "$priv_ip" "$nat_ip" <<'PY'
import json, sys
info_path, out_path, aid, region, zone, slug, city, lat, lon, priv_ip, nat_ip = sys.argv[1:]
info = json.load(open(info_path))
q = info["tee_quote"]
doc = {
    "anchor_id": aid,
    "cloud_provider": "gcp",
    "region": region,
    "zone": zone,
    "city": city,
    "slug": slug,
    "tee_vendor": "IntelTdx",
    "instance_type": "c3-standard-4",
    "location": {"lat": float(lat), "lon": float(lon)},
    "private_ip": priv_ip,
    "public_ip": nat_ip,
    "endpoint_tcp": f"{nat_ip}:7443",
    "endpoint_udp": f"{nat_ip}:40000",
    "https_url": f"http://{nat_ip}:7445",
    "public_key_hex": info["public_key_hex"],
    "mrtd": q["workload_measurement_hex"],
    "tee_vendor_reported": info.get("tee_vendor"),
    "unikernel": info.get("unikernel"),
}
with open(out_path, "w") as f:
    json.dump(doc, f, indent=2)
    f.write("\n")
PY
  echo "READY $aid ($nat_ip) tee=$(python3 -c "import json; print(json.load(open('/tmp/${aid}.info.json'))['tee_vendor'])")"
}

pids=()
names=()
for entry in "${NODES[@]}"; do
  IFS='|' read -r zone aid slug city lat lon priv_ip <<< "$entry"
  deploy_one "$zone" "$aid" "$slug" "$city" "$lat" "$lon" "$priv_ip" > "$log_dir/gcp-${aid}.log" 2>&1 &
  pids+=($!)
  names+=("$aid")
done

fail=0
for (( i=0; i<${#pids[@]}; i++ )); do
  aid="${names[$i]}"
  if ! wait "${pids[$i]}"; then
    echo "FAILED $aid (tail of $log_dir/gcp-${aid}.log):" >&2
    tail -n 50 "$log_dir/gcp-${aid}.log" >&2 || true
    fail=1
  else
    cat "$log_dir/gcp-${aid}.log"
  fi
done
[ "$fail" -eq 0 ] || exit 1

python3 - "$state_dir" "$here/deploy/gcp-us-grid.json" <<'PY'
import glob, json, sys
state_dir, out_path = sys.argv[1:]
anchors = []
for p in sorted(glob.glob(f"{state_dir}/*.json")):
    d = json.load(open(p))
    anchors.append({
        "anchor_id": d["anchor_id"],
        "cloud_provider": d["cloud_provider"],
        "region": d["region"],
        "city": d["city"],
        "tee_vendor": d["tee_vendor"],
        "instance_type": d["instance_type"],
        "location": d["location"],
        "endpoint_tcp": d["endpoint_tcp"],
        "endpoint_udp": d["endpoint_udp"],
        "public_key_hex": d["public_key_hex"],
        "https_url": d["https_url"],
        "slug": d["slug"],
    })
grid = {
    "version": "1.0.0",
    "grid_name": "pog-gcp-us-tdx",
    "description": f"{len(anchors)}-node zero-Linux pure-Lean-4 Intel TDX GCP C3 US constellation",
    "anchors": anchors,
}
with open(out_path, "w") as f:
    json.dump(grid, f, indent=2)
    f.write("\n")
print(f"Wrote {len(anchors)} GCP anchors -> {out_path}")
PY
