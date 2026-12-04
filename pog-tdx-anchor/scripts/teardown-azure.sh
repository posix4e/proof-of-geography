#!/usr/bin/env bash
set -euo pipefail

# Cleanly tear down the dedicated Azure production PoG resource group (`rg-pog-azure-prod`).
# Does NOT touch any other Azure resource group.
RG="${POG_AZURE_RG:-rg-pog-azure-prod}"
echo "Deleting Azure resource group: ${RG} ..."
az group delete --name "$RG" --yes --no-wait
echo "Deletion triggered for ${RG} (running asynchronously in Azure)."
