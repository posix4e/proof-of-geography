#!/usr/bin/env bash
set -euo pipefail

# Safely list and (with --yes) delete ONLY gcp-*-silo-tdx instances, images, GCS tarballs,
# and pog-tdx-anchor-* firewall rules. Never touches silo-builder or silo-door!
#
# Usage:
#   ./scripts/teardown-gcp.sh [--yes]

export PATH="$HOME/google-cloud-sdk/bin:$PATH"
bucket="${POG_GCE_BUCKET:-easyenclave-images}"
confirm=0
if [ "${1:-}" = "--yes" ]; then
  confirm=1
fi

NAMES=(
  "us-central1-a|gcp-us-central1-silo-tdx"
  "us-east1-c|gcp-us-east1-silo-tdx"
  "us-west1-a|gcp-us-west1-silo-tdx"
  "us-east4-a|gcp-us-east4-silo-tdx"
  "us-east5-b|gcp-us-east5-silo-tdx"
)

echo "Project: $(gcloud config get-value project 2>/dev/null)"
echo "Checking ONLY PoG TDX resources (silo-builder / silo-door untouched)..."

for item in "${NAMES[@]}"; do
  IFS='|' read -r zone name <<< "$item"
  inst="$(gcloud compute instances list --filter="name=${name} AND zone:${zone}" --format='value(name,status,networkInterfaces[0].accessConfigs[0].natIP)' 2>/dev/null || true)"
  echo "  instance (${zone}): ${inst:-none}"
done

if [ "$confirm" -ne 1 ]; then
  echo "Dry-run only. Re-run with --yes to delete instances, images, gs://${bucket}/gcp-*-silo-tdx.tar.gz, and pog-tdx-anchor-* firewall rules."
  exit 0
fi

for item in "${NAMES[@]}"; do
  IFS='|' read -r zone name <<< "$item"
  gcloud compute instances delete "$name" --zone="$zone" --quiet 2>/dev/null || true
  gcloud compute images delete "$name" --quiet 2>/dev/null || true
  gcloud storage rm "gs://${bucket}/${name}.tar.gz" 2>/dev/null || true
done

gcloud compute firewall-rules delete pog-tdx-anchor-allow pog-tdx-anchor-deny-rest --quiet 2>/dev/null || true
echo "GCP PoG TDX teardown complete."
