#!/usr/bin/env bash
set -euo pipefail

# Safely list and (with --yes) terminate PoG EC2 instances tagged Project=proof-of-geography.
# Dry-run by default!
#
# Usage:
#   ./deploy/teardown-fleet.sh [--regions r1,r2,... | --all-regions] [--yes]

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
STATE_DIR="$ROOT/deploy/state"
REGIONS_JSON="$ROOT/deploy/regions.json"
CONFIRM=0
ALL_REGIONS=0
EXPLICIT_REGIONS=""

while [ $# -gt 0 ]; do
  case "$1" in
    --yes)
      CONFIRM=1
      shift
      ;;
    --all-regions)
      ALL_REGIONS=1
      shift
      ;;
    --regions)
      EXPLICIT_REGIONS="${2:?--regions requires comma-separated region list}"
      shift 2
      ;;
    -h|--help)
      sed -n '4,8p' "$0"
      exit 0
      ;;
    *)
      echo "Unknown option: $1" >&2
      exit 2
      ;;
  esac
done

ACCOUNT_ID="$(aws sts get-caller-identity --query 'Account' --output text)"
echo "Authenticated AWS Account: $ACCOUNT_ID"

SCAN_REGIONS=()
if [ -n "$EXPLICIT_REGIONS" ]; then
  IFS=',' read -r -a SCAN_REGIONS <<< "$EXPLICIT_REGIONS"
elif [ "$ALL_REGIONS" -eq 1 ]; then
  while IFS= read -r r; do
    SCAN_REGIONS+=("$r")
  done < <(python3 -c 'import json,sys; d=json.load(open(sys.argv[1])); print("\n".join(x["region"] for x in d["regions"]))' "$REGIONS_JSON")
else
  if [ -d "$STATE_DIR" ] && compgen -G "$STATE_DIR/*.json" >/dev/null; then
    while IFS= read -r r; do
      SCAN_REGIONS+=("$r")
    done < <(python3 -c '
import glob, json, sys
acct = sys.argv[1]
seen = set()
for p in sorted(glob.glob(sys.argv[2] + "/*.json")):
    d = json.load(open(p))
    if d.get("account_id") in (None, acct) and d.get("region") and d["region"] not in seen:
        seen.add(d["region"])
        print(d["region"])
' "$ACCOUNT_ID" "$STATE_DIR")
  fi
fi

if [ "${#SCAN_REGIONS[@]}" -eq 0 ]; then
  echo "No regions found in $STATE_DIR for account $ACCOUNT_ID (pass --all-regions or --regions r1,r2 to scan AWS directly)."
  exit 0
fi

TMP_LIST="$(mktemp)"
trap 'rm -f "$TMP_LIST"' EXIT

for r in "${SCAN_REGIONS[@]}"; do
  aws ec2 describe-instances --region "$r" \
    --filters "Name=tag:Project,Values=proof-of-geography" "Name=instance-state-name,Values=pending,running,stopping,stopped" \
    --query 'Reservations[].Instances[].[InstanceId, State.Name, PublicIpAddress, Tags[?Key==`Name`].Value | [0]]' \
    --output text 2>/dev/null | while read -r iid st ip name; do
      [ -z "$iid" ] && continue
      printf "%s\t%s\t%s\t%s\t%s\n" "$r" "$iid" "$st" "${ip:-"-"}" "${name:-"-"}" >> "$TMP_LIST"
    done || true
done

if [ ! -s "$TMP_LIST" ]; then
  echo "No active/stopped EC2 instances tagged Project=proof-of-geography found in account $ACCOUNT_ID across: ${SCAN_REGIONS[*]}"
  exit 0
fi

echo ""
printf "%-16s %-22s %-10s %-16s %s\n" "REGION" "INSTANCE_ID" "STATE" "PUBLIC_IP" "ANCHOR_NAME"
printf "%-16s %-22s %-10s %-16s %s\n" "------" "-----------" "-----" "---------" "-----------"
COUNT=0
while read -r r iid st ip name; do
  [ -z "$iid" ] && continue
  printf "%-16s %-22s %-10s %-16s %s\n" "$r" "$iid" "$st" "$ip" "$name"
  COUNT=$((COUNT + 1))
done < "$TMP_LIST"

EST_SAVINGS="$(python3 -c "print(f'{0.17 * $COUNT:.2f}')")"
echo ""
echo "Total instances: $COUNT (approx. ~\$${EST_SAVINGS}/hr)"

if [ "$CONFIRM" -ne 1 ]; then
  echo "Dry-run only. Re-run with --yes to terminate these instances."
  exit 0
fi

echo "Terminating instances..."
while read -r r iid st ip name; do
  [ -z "$iid" ] && continue
  aws ec2 terminate-instances --region "$r" --instance-ids "$iid" --query 'TerminatingInstances[0].[InstanceId,CurrentState.Name]' --output text
  if [ -d "$STATE_DIR" ]; then
    python3 - "$STATE_DIR" "$iid" <<'PY'
import glob, json, os, sys
state_dir, target_iid = sys.argv[1:]
for p in glob.glob(os.path.join(state_dir, "*.json")):
    try:
        with open(p) as f:
            d = json.load(f)
        if d.get("instance_id") == target_iid:
            os.remove(p)
            print(f"Removed state file: {p}")
    except Exception:
        pass
PY
  fi
done < "$TMP_LIST"
