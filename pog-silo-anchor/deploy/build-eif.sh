#!/usr/bin/env bash
set -euo pipefail

# Build pog-anchor-os bare-metal bzImage (unless --pack-only and bzImage exists)
# and pack a deterministic Nitro Enclave EIF + PCR measurement JSON.
#
# Usage:
#   ./deploy/build-eif.sh [--pack-only] [anchor_id] [cloud_provider] [out_name]

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
PACK_ONLY=0
if [ "${1:-}" = "--pack-only" ]; then
  PACK_ONLY=1
  shift
fi

ANCHOR_ID="${1:-aws-us-east-1-silo-nitro}"
CLOUD_PROVIDER="${2:-aws}"
OUT_NAME="${3:-pog-anchor-os}"
CMDLINE="silo.heartbeat=3:9000 pog.anchor_id=${ANCHOR_ID} pog.cloud_provider=${CLOUD_PROVIDER}"

cd "$ROOT"
if [ "$PACK_ONLY" -eq 0 ] || [ ! -f ".lake/build/bare/pog-anchor-os.bzImage" ]; then
  lake build pog-anchor-os
  ../silo-os/scripts/build-bare pog-anchor-os
fi

../silo-os/scripts/build-eif pog-anchor-os "$CMDLINE" "$OUT_NAME"

echo "Built EIF and PCR measurements (${OUT_NAME}):"
cat ".lake/build/bare/${OUT_NAME}.pcrs.json"
