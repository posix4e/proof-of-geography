#!/usr/bin/env bash
set -euo pipefail

# Deploy a multi-region federated AWS Nitro Proof-of-Geography constellation
# running the pure Lean 4 silo-os unikernel (pog-anchor-os).
#
# Usage:
#   ./deploy/deploy-fleet.sh [--regions r1,r2,... | --default | --auto-allowed] \
#     [--network-id silo-nitro.pog] [--operator posix4e] [--instance-type c6i.xlarge]

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
POG_ROOT="$(cd "$ROOT/../proof-of-geography" && pwd)"
REGIONS_JSON="$ROOT/deploy/regions.json"
RELAY_BIN="$ROOT/deploy/pog-nitro-relay-linux-amd64"
STATE_DIR="$ROOT/deploy/state"
LOG_DIR="$ROOT/deploy/logs"
KEYS_DIR="$ROOT/deploy/keys"
ENDORSE_DIR="$ROOT/deploy/endorsements"

MODE="auto"
EXPLICIT_REGIONS=""
NETWORK_ID="silo-nitro.pog"
OPERATOR="posix4e"
INSTANCE_TYPE="c6i.xlarge"

while [ $# -gt 0 ]; do
  case "$1" in
    --regions)
      MODE="explicit"
      EXPLICIT_REGIONS="${2:?--regions requires comma-separated region list}"
      shift 2
      ;;
    --default)
      MODE="default"
      shift
      ;;
    --auto-allowed)
      MODE="auto"
      shift
      ;;
    --network-id)
      NETWORK_ID="${2:?--network-id requires a value}"
      shift 2
      ;;
    --operator)
      OPERATOR="${2:?--operator requires a value}"
      shift 2
      ;;
    --instance-type)
      INSTANCE_TYPE="${2:?--instance-type requires a value}"
      shift 2
      ;;
    -h|--help)
      sed -n '4,10p' "$0"
      exit 0
      ;;
    *)
      echo "Unknown option: $1" >&2
      exit 2
      ;;
  esac
done

resolve_pog_cli() {
  if [ -x "$POG_ROOT/target/release/pog-cli" ]; then
    echo "$POG_ROOT/target/release/pog-cli"
  elif [ -x "$POG_ROOT/target/debug/pog-cli" ]; then
    echo "$POG_ROOT/target/debug/pog-cli"
  else
    echo "Building pog-cli release binary..." >&2
    cargo build --release --manifest-path "$POG_ROOT/Cargo.toml" -p pog-cli >&2
    echo "$POG_ROOT/target/release/pog-cli"
  fi
}

POG_CLI="$(resolve_pog_cli)"
ACCOUNT_ID="$(aws sts get-caller-identity --query 'Account' --output text)"
echo "Authenticated AWS Account: $ACCOUNT_ID"

probe_region() {
  local r="$1"
  local itype="$2"
  local vpc offering
  vpc="$(aws ec2 describe-vpcs --region "$r" --filters Name=isDefault,Values=true --query 'Vpcs[0].VpcId' --output text 2>/dev/null || true)"
  if [ -z "$vpc" ] || [ "$vpc" = "None" ]; then
    return 1
  fi
  offering="$(aws ec2 describe-instance-type-offerings --region "$r" --filters "Name=instance-type,Values=$itype" --query 'InstanceTypeOfferings[0].InstanceType' --output text 2>/dev/null || true)"
  if [ "$offering" != "$itype" ]; then
    return 1
  fi
  return 0
}

CANDIDATES=()
if [ "$MODE" = "explicit" ]; then
  IFS=',' read -r -a CANDIDATES <<< "$EXPLICIT_REGIONS"
elif [ "$MODE" = "default" ]; then
  while IFS= read -r r; do
    CANDIDATES+=("$r")
  done < <(python3 -c 'import json,sys; d=json.load(open(sys.argv[1])); print("\n".join(x["region"] for x in d["regions"] if x.get("default_constellation")))' "$REGIONS_JSON")
else
  while IFS= read -r r; do
    CANDIDATES+=("$r")
  done < <(python3 -c 'import json,sys; d=json.load(open(sys.argv[1])); print("\n".join(x["region"] for x in d["regions"] if x.get("default_constellation")))' "$REGIONS_JSON")
fi

PROBE_DIR="$(mktemp -d)"
trap 'rm -rf "$PROBE_DIR"' EXIT

for r in "${CANDIDATES[@]}"; do
  (
    if probe_region "$r" "$INSTANCE_TYPE"; then
      echo "$r" > "$PROBE_DIR/$r.ok"
    fi
  ) &
done
wait

TARGET_REGIONS=()
for r in "${CANDIDATES[@]}"; do
  if [ -f "$PROBE_DIR/$r.ok" ]; then
    TARGET_REGIONS+=("$r")
  elif [ "$MODE" != "auto" ]; then
    echo "ERROR: Region $r is blocked by SCP, lacks default VPC, or lacks $INSTANCE_TYPE offering." >&2
    exit 1
  fi
done

if [ "$MODE" = "auto" ] && [ "${#TARGET_REGIONS[@]}" -lt 4 ]; then
  echo "Fewer than 4 default constellation regions allowed (${#TARGET_REGIONS[@]}); probing all 17 AWS regions..."
  ALL_REGIONS=()
  while IFS= read -r r; do
    ALL_REGIONS+=("$r")
  done < <(python3 -c 'import json,sys; d=json.load(open(sys.argv[1])); print("\n".join(x["region"] for x in d["regions"]))' "$REGIONS_JSON")
  rm -f "$PROBE_DIR"/*.ok
  for r in "${ALL_REGIONS[@]}"; do
    (
      if probe_region "$r" "$INSTANCE_TYPE"; then
        echo "$r" > "$PROBE_DIR/$r.ok"
      fi
    ) &
  done
  wait
  TARGET_REGIONS=()
  for r in "${ALL_REGIONS[@]}"; do
    if [ -f "$PROBE_DIR/$r.ok" ]; then
      TARGET_REGIONS+=("$r")
    fi
  done
fi

NODE_COUNT="${#TARGET_REGIONS[@]}"
if [ "$NODE_COUNT" -eq 0 ]; then
  echo "ERROR: No SCP-allowed AWS regions with default VPC + $INSTANCE_TYPE found." >&2
  exit 1
fi

EST_COST="$(python3 -c "print(f'{0.17 * $NODE_COUNT:.2f}')")"
echo ""
echo "=== Constellation Deployment Plan ==="
echo "  Account:        $ACCOUNT_ID"
echo "  Network ID:     $NETWORK_ID"
echo "  Operator:       $OPERATOR"
echo "  Instance Type:  $INSTANCE_TYPE (~\$0.17/hr each)"
echo "  Nodes ($NODE_COUNT):      ${TARGET_REGIONS[*]}"
echo "  Est. Fleet Cost: ~\$${EST_COST}/hr total"
echo "====================================="
echo ""

# Ensure bare-metal bzImage exists once before packing per-region EIFs.
if [ ! -f "$ROOT/.lake/build/bare/pog-anchor-os.bzImage" ]; then
  cd "$ROOT"
  lake build pog-anchor-os
  ../silo-os/scripts/build-bare pog-anchor-os
fi

# Pack all per-region deterministic EIFs sequentially (~1s each).
for r in "${TARGET_REGIONS[@]}"; do
  aid="aws-${r}-silo-nitro"
  "$ROOT/deploy/build-eif.sh" --pack-only "$aid" aws "$aid" >/dev/null
  echo "Packed EIF for $aid"
done

mkdir -p "$STATE_DIR" "$LOG_DIR" "$KEYS_DIR" "$ENDORSE_DIR"

# If Linux relay binary is not cached locally and Docker is unavailable,
# deploy node 1 first and copy back /opt/pog/pog-nitro-relay so remaining nodes reuse it.
START_IDX=0
if [ ! -f "$RELAY_BIN" ] && ! docker info >/dev/null 2>&1; then
  FIRST_R="${TARGET_REGIONS[0]}"
  FIRST_AID="aws-${FIRST_R}-silo-nitro"
  echo "Warming up $RELAY_BIN via first EC2 node ($FIRST_R)..."
  "$ROOT/deploy/ec2-deploy.sh" "$FIRST_R" "$INSTANCE_TYPE" "$FIRST_AID" 2>&1 | tee "$LOG_DIR/${FIRST_R}.log"
  FIRST_IP="$(python3 -c "import json; print(json.load(open('$STATE_DIR/${FIRST_AID}.json'))['public_ip'])")"
  FIRST_KEY="$ROOT/deploy/pog-silo-nitro-${FIRST_R}.pem"
  scp -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -i "$FIRST_KEY" \
    "ec2-user@${FIRST_IP}:/opt/pog/pog-nitro-relay" "$RELAY_BIN"
  chmod +x "$RELAY_BIN"
  START_IDX=1
fi

PIDS=()
DEPLOY_REGIONS=()
for (( i=START_IDX; i<NODE_COUNT; i++ )); do
  r="${TARGET_REGIONS[$i]}"
  aid="aws-${r}-silo-nitro"
  DEPLOY_REGIONS+=("$r")
  "$ROOT/deploy/ec2-deploy.sh" "$r" "$INSTANCE_TYPE" "$aid" > "$LOG_DIR/${r}.log" 2>&1 &
  PIDS+=($!)
done

FAIL=0
for (( i=0; i<${#PIDS[@]}; i++ )); do
  r="${DEPLOY_REGIONS[$i]}"
  if ! wait "${PIDS[$i]}"; then
    echo "ERROR: Deployment failed for region $r (last 40 log lines):" >&2
    tail -n 40 "$LOG_DIR/${r}.log" >&2 || true
    FAIL=1
  else
    echo "Deployed region $r OK"
  fi
done
if [ "$FAIL" -ne 0 ]; then
  exit 1
fi

# Aggregate deployed state + regions.json into fleet-grid.json and fleet-web-anchors.json.
python3 - "$REGIONS_JSON" "$STATE_DIR" "$ROOT/deploy/fleet-grid.json" "$ROOT/deploy/fleet-web-anchors.json" "$NETWORK_ID" "${TARGET_REGIONS[@]}" <<'PY'
import json, os, sys

regions_path, state_dir, grid_out, web_out, network_id, *target_regions = sys.argv[1:]
with open(regions_path) as f:
    meta_by_region = {r["region"]: r for r in json.load(f)["regions"]}

grid_anchors = []
web_anchors = []
for r in target_regions:
    meta = meta_by_region.get(r, {
        "region": r,
        "anchor_id": f"aws-{r}-silo-nitro",
        "slug": f"{r}-silo",
        "city": r,
        "lat": 0.0,
        "lon": 0.0,
        "instance_type": "c6i.xlarge",
    })
    aid = meta["anchor_id"]
    state_path = os.path.join(state_dir, f"{aid}.json")
    with open(state_path) as f:
        st = json.load(f)
    ip = st["public_ip"]
    http_url = f"http://{ip}:7445"
    grid_anchors.append({
        "anchor_id": aid,
        "cloud_provider": "aws",
        "region": r,
        "city": meta["city"],
        "tee_vendor": "AwsNitro",
        "instance_type": st.get("instance_type", meta.get("instance_type", "c6i.xlarge")),
        "location": {"lat": meta["lat"], "lon": meta["lon"]},
        "endpoint_tcp": f"{ip}:7443",
        "endpoint_udp": f"{ip}:40000-40999",
        "public_key_hex": st["public_key_hex"],
        "https_url": http_url,
        "slug": meta["slug"],
    })
    web_anchors.append({
        "id": aid,
        "slug": meta["slug"],
        "city": meta["city"],
        "cloud": "aws",
        "defaultTee": "AwsNitro",
        "lat": meta["lat"],
        "lon": meta["lon"],
        "color": "#10b981",
        "https_url": http_url,
    })

grid_doc = {
    "version": "1.0.0",
    "grid_name": network_id,
    "description": f"Federated {len(grid_anchors)}-node pure Lean 4 silo-os AWS Nitro PoG constellation",
    "anchors": grid_anchors,
}
with open(grid_out, "w") as f:
    json.dump(grid_doc, f, indent=2)
    f.write("\n")

web_doc = {
    "version": "1.0.0",
    "grid_name": network_id,
    "anchors": web_anchors,
}
with open(web_out, "w") as f:
    json.dump(web_doc, f, indent=2)
    f.write("\n")
PY

KEY_FILE="$KEYS_DIR/operator-root.key"
if [ ! -s "$KEY_FILE" ]; then
  "$POG_CLI" network init --network-id "$NETWORK_ID" --operator "$OPERATOR" --key-out "$KEY_FILE"
fi

SIGNED_REG="$ROOT/deploy/signed-network-registry.json"
"$POG_CLI" network sign-registry \
  --key "$KEY_FILE" \
  --network-id "$NETWORK_ID" \
  --operator "$OPERATOR" \
  --grid "$ROOT/deploy/fleet-grid.json" \
  --out "$SIGNED_REG"

"$POG_CLI" network endorse-anchors \
  --key "$KEY_FILE" \
  --network-id "$NETWORK_ID" \
  --grid "$ROOT/deploy/fleet-grid.json" \
  --out-dir "$ENDORSE_DIR"

# Deliver each signed AnchorEndorsement JSON and restart relay in parallel.
EPIDS=()
for r in "${TARGET_REGIONS[@]}"; do
  (
    aid="aws-${r}-silo-nitro"
    ip="$(python3 -c "import json; print(json.load(open('$STATE_DIR/${aid}.json'))['public_ip'])")"
    pem="$ROOT/deploy/pog-silo-nitro-${r}.pem"
    cert="$ENDORSE_DIR/${aid}.endorsement.json"
    SSH_OPTS=(-o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o ConnectTimeout=10 -i "$pem")
    scp "${SSH_OPTS[@]}" "$cert" "ec2-user@${ip}:/tmp/endorsement.json" >/dev/null
    ssh "${SSH_OPTS[@]}" "ec2-user@${ip}" "sudo mkdir -p /etc/pog && sudo mv /tmp/endorsement.json /etc/pog/endorsement.json && sudo systemctl restart pog-nitro-relay.service && for _ in \$(seq 1 30); do curl -sf http://127.0.0.1:7445/health >/dev/null && exit 0; sleep 0.5; done; exit 1"
  ) &
  EPIDS+=($!)
done
for pid in "${EPIDS[@]}"; do
  wait "$pid"
done

# Publish web JSON artifacts into proof-of-geography/web/data/ for static viewer (?registry=/data/silo-registry.json).
mkdir -p "$POG_ROOT/web/data"
cp "$SIGNED_REG" "$POG_ROOT/web/data/silo-registry.json"
cp "$ROOT/deploy/fleet-web-anchors.json" "$POG_ROOT/web/data/silo-fleet.json"

echo ""
echo "=== Verifying Signed Registry & Hardware Nitro Constellation ==="
"$POG_CLI" network verify-registry --signed-registry "$SIGNED_REG"
"$POG_CLI" verify-anchor --grid "$ROOT/deploy/fleet-grid.json" --require-hw-tee --rounds 8 --allow-dev-prover
echo ""
echo "Fleet ready ($NODE_COUNT AWS Nitro nodes):"
echo "  Grid JSON:       $ROOT/deploy/fleet-grid.json"
echo "  Signed Registry: $SIGNED_REG"
echo "  Web Registry:    $POG_ROOT/web/data/silo-registry.json (serve web/ and open ?registry=/data/silo-registry.json)"
