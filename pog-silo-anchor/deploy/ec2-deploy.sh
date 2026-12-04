#!/usr/bin/env bash
set -euo pipefail

# Provision an AWS EC2 Nitro-enabled instance (c6i.xlarge by default) and deploy:
#   - pog-anchor-os.eif (Lean 4 unikernel inside Nitro Enclave, production non-debug mode)
#   - pog-nitro-relay   (parent EC2 TCP/UDP/HTTP <-> AF_VSOCK relay via systemd)
#
# Usage:
#   ./deploy/ec2-deploy.sh [region] [instance_type] [anchor_id]

REGION="${1:-us-east-2}"
INSTANCE_TYPE="${2:-c6i.xlarge}"
ANCHOR_ID="${3:-aws-${REGION}-silo-nitro}"
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
EIF_PATH="$ROOT/.lake/build/bare/${ANCHOR_ID}.eif"
PCR_PATH="$ROOT/.lake/build/bare/${ANCHOR_ID}.pcrs.json"
RELAY_BIN="$ROOT/deploy/pog-nitro-relay-linux-amd64"
STATE_DIR="$ROOT/deploy/state"
STATE_FILE="$STATE_DIR/${ANCHOR_ID}.json"

ACCOUNT_ID="$(aws sts get-caller-identity --query 'Account' --output text)"
mkdir -p "$STATE_DIR"

if [ ! -f "$EIF_PATH" ] || [ ! -f "$PCR_PATH" ]; then
  "$ROOT/deploy/build-eif.sh" --pack-only "$ANCHOR_ID" aws "$ANCHOR_ID"
fi

if [ ! -f "$RELAY_BIN" ]; then
  if docker info >/dev/null 2>&1; then
    echo "Cross-compiling static Linux x86_64 pog-nitro-relay via Docker..."
    docker run --rm --platform linux/amd64 \
      -v "$ROOT/..:/work" -w /work/pog-silo-anchor/relay \
      rust:1.83-alpine sh -c \
      "apk add --no-cache musl-dev && cargo build --release --target x86_64-unknown-linux-musl"
    cp "$ROOT/relay/target/x86_64-unknown-linux-musl/release/pog-nitro-relay" "$RELAY_BIN"
    chmod +x "$RELAY_BIN"
  else
    echo "Docker not available and $RELAY_BIN not cached; relay will be built directly on EC2."
  fi
fi

KEY_NAME="pog-silo-nitro-${REGION}"
KEY_FILE="$ROOT/deploy/${KEY_NAME}.pem"
TMP_KEY=""
TMP_PUB=""
cleanup() {
  rm -f "${TMP_KEY:-}" "${TMP_PUB:-}"
}
trap cleanup EXIT

if [ ! -s "$KEY_FILE" ]; then
  TMP_KEY="${KEY_FILE}.tmp.$$"
  aws ec2 delete-key-pair --region "$REGION" --key-name "$KEY_NAME" >/dev/null 2>&1 || true
  aws ec2 create-key-pair --region "$REGION" --key-name "$KEY_NAME" \
    --query 'KeyMaterial' --output text > "$TMP_KEY"
  chmod 600 "$TMP_KEY"
  mv "$TMP_KEY" "$KEY_FILE"
  TMP_KEY=""
elif ! aws ec2 describe-key-pairs --region "$REGION" --key-names "$KEY_NAME" >/dev/null 2>&1; then
  TMP_PUB="$(mktemp)"
  ssh-keygen -y -f "$KEY_FILE" > "$TMP_PUB"
  aws ec2 import-key-pair --region "$REGION" --key-name "$KEY_NAME" \
    --public-key-material "fileb://$TMP_PUB" >/dev/null
  rm -f "$TMP_PUB"
  TMP_PUB=""
fi

MY_IP="$(curl -sf https://checkip.amazonaws.com)/32"
VPC_ID="$(aws ec2 describe-vpcs --region "$REGION" --filters Name=isDefault,Values=true --query 'Vpcs[0].VpcId' --output text)"
if [ -z "$VPC_ID" ] || [ "$VPC_ID" = "None" ]; then
  echo "ERROR: No default VPC found in $REGION" >&2
  exit 1
fi

SG_NAME="pog-silo-nitro-sg"
SG_ID="$(aws ec2 describe-security-groups --region "$REGION" --filters Name=group-name,Values="$SG_NAME" Name=vpc-id,Values="$VPC_ID" --query 'SecurityGroups[0].GroupId' --output text)"
if [ "$SG_ID" = "None" ] || [ -z "$SG_ID" ]; then
  SG_ID="$(aws ec2 create-security-group --region "$REGION" --group-name "$SG_NAME" --description "PoG Nitro Anchor Relay" --vpc-id "$VPC_ID" --query 'GroupId' --output text)"
fi
aws ec2 authorize-security-group-ingress --region "$REGION" --group-id "$SG_ID" --protocol tcp --port 7443 --cidr 0.0.0.0/0 >/dev/null 2>&1 || true
aws ec2 authorize-security-group-ingress --region "$REGION" --group-id "$SG_ID" --protocol tcp --port 7445 --cidr 0.0.0.0/0 >/dev/null 2>&1 || true
aws ec2 authorize-security-group-ingress --region "$REGION" --group-id "$SG_ID" --protocol udp --port 40000-40999 --cidr 0.0.0.0/0 >/dev/null 2>&1 || true
aws ec2 authorize-security-group-ingress --region "$REGION" --group-id "$SG_ID" --protocol tcp --port 22 --cidr "$MY_IP" >/dev/null 2>&1 || true

INSTANCE_ID="$(aws ec2 describe-instances --region "$REGION" \
  --filters "Name=tag:Name,Values=$ANCHOR_ID" "Name=tag:Project,Values=proof-of-geography" "Name=instance-state-name,Values=pending,running" \
  --query 'Reservations[0].Instances[0].InstanceId' --output text)"

if [ -n "$INSTANCE_ID" ] && [ "$INSTANCE_ID" != "None" ]; then
  echo "Reusing existing instance $INSTANCE_ID in $REGION ($ANCHOR_ID)"
else
  AMI_ID="$(aws ssm get-parameter --region "$REGION" --name /aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-x86_64 --query 'Parameter.Value' --output text)"
  INSTANCE_ID="$(aws ec2 run-instances --region "$REGION" \
    --image-id "$AMI_ID" \
    --instance-type "$INSTANCE_TYPE" \
    --key-name "$KEY_NAME" \
    --security-group-ids "$SG_ID" \
    --enclave-options Enabled=true \
    --tag-specifications "ResourceType=instance,Tags=[{Key=Name,Value=$ANCHOR_ID},{Key=Project,Value=proof-of-geography}]" \
    --query 'Instances[0].InstanceId' --output text)"
  echo "Launched $INSTANCE_ID in $REGION; waiting for running state..."
fi

aws ec2 wait instance-running --region "$REGION" --instance-ids "$INSTANCE_ID"
PUBLIC_IP="$(aws ec2 describe-instances --region "$REGION" --instance-ids "$INSTANCE_ID" --query 'Reservations[0].Instances[0].PublicIpAddress' --output text)"
echo "EC2 Public IP ($REGION): $PUBLIC_IP"

SSH_OPTS=(-o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o ConnectTimeout=10 -i "$KEY_FILE")
ssh_ready=0
for _ in $(seq 1 40); do
  if ssh "${SSH_OPTS[@]}" ec2-user@"$PUBLIC_IP" true 2>/dev/null; then
    ssh_ready=1
    break
  fi
  sleep 3
done
if [ "$ssh_ready" -ne 1 ]; then
  echo "ERROR: SSH timed out for $PUBLIC_IP ($REGION)" >&2
  exit 1
fi

ssh "${SSH_OPTS[@]}" ec2-user@"$PUBLIC_IP" "set -euo pipefail
if ! command -v nitro-cli >/dev/null 2>&1; then
  sudo dnf install -y aws-nitro-enclaves-cli
fi
sudo usermod -aG ne ec2-user || true
sudo mkdir -p /opt/pog /etc/pog
sudo chown -R ec2-user:ec2-user /opt/pog"

scp "${SSH_OPTS[@]}" "$EIF_PATH" ec2-user@"$PUBLIC_IP":/opt/pog/pog-anchor-os.eif
scp "${SSH_OPTS[@]}" "$PCR_PATH" ec2-user@"$PUBLIC_IP":/opt/pog/pog-anchor-os.pcrs.json

if [ -f "$RELAY_BIN" ]; then
  scp "${SSH_OPTS[@]}" "$RELAY_BIN" ec2-user@"$PUBLIC_IP":/opt/pog/pog-nitro-relay.new
  ssh "${SSH_OPTS[@]}" ec2-user@"$PUBLIC_IP" "set -euo pipefail
    sudo systemctl stop pog-nitro-relay.service >/dev/null 2>&1 || true
    sudo pkill -x pog-nitro-relay >/dev/null 2>&1 || true
    mv -f /opt/pog/pog-nitro-relay.new /opt/pog/pog-nitro-relay
    chmod +x /opt/pog/pog-nitro-relay"
else
  echo "Uploading sources to build pog-nitro-relay on EC2 ($REGION)..."
  ssh "${SSH_OPTS[@]}" ec2-user@"$PUBLIC_IP" "set -euo pipefail
    sudo dnf install -y gcc git
    if [ ! -x \"\$HOME/.cargo/bin/cargo\" ]; then
      curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y
    fi"
  SRC_TGZ="/tmp/pog_src_${REGION}_$$.tgz"
  tar -C "$ROOT/.." --exclude='*/target' -czf "$SRC_TGZ" \
    proof-of-geography/crates proof-of-geography/Cargo.toml proof-of-geography/Cargo.lock pog-silo-anchor/relay
  scp "${SSH_OPTS[@]}" "$SRC_TGZ" ec2-user@"$PUBLIC_IP":/opt/pog/pog_src.tgz
  rm -f "$SRC_TGZ"
  ssh "${SSH_OPTS[@]}" ec2-user@"$PUBLIC_IP" "set -euo pipefail
    cd /opt/pog
    tar -xzf pog_src.tgz
    source \"\$HOME/.cargo/env\"
    cargo build --release --manifest-path pog-silo-anchor/relay/Cargo.toml
    sudo systemctl stop pog-nitro-relay.service >/dev/null 2>&1 || true
    sudo pkill -x pog-nitro-relay >/dev/null 2>&1 || true
    cp -f pog-silo-anchor/relay/target/release/pog-nitro-relay /opt/pog/pog-nitro-relay
    chmod +x /opt/pog/pog-nitro-relay"
fi

ssh "${SSH_OPTS[@]}" ec2-user@"$PUBLIC_IP" "set -euo pipefail
sudo tee /etc/nitro_enclaves/allocator.yaml >/dev/null <<'EOF'
---
memory_mib: 512
cpu_count: 2
EOF
sudo systemctl enable --now nitro-enclaves-allocator.service

sudo tee /opt/pog/run-relay.sh >/dev/null <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
ARGS=(
  --vsock 16:5005
  --anchor-id ${ANCHOR_ID}
  --cloud-provider aws
  --allow-dev-prover
  --tcp-listen 0.0.0.0:7443
  --http-info-listen 0.0.0.0:7445
)
if [ -s /etc/pog/endorsement.json ]; then
  ARGS+=(--endorsement-path /etc/pog/endorsement.json)
fi
exec /opt/pog/pog-nitro-relay \"\${ARGS[@]}\"
EOF
sudo chmod +x /opt/pog/run-relay.sh

sudo tee /etc/systemd/system/pog-enclave.service >/dev/null <<'EOF'
[Unit]
Description=silo-os Lean 4 PoG Nitro Enclave (${ANCHOR_ID})
After=nitro-enclaves-allocator.service
Requires=nitro-enclaves-allocator.service

[Service]
Type=oneshot
RemainAfterExit=yes
ExecStartPre=-/usr/bin/nitro-cli terminate-enclave --all
ExecStart=/usr/bin/nitro-cli run-enclave --eif-path /opt/pog/pog-anchor-os.eif --cpu-count 2 --memory 512 --enclave-cid 16
ExecStop=-/usr/bin/nitro-cli terminate-enclave --all

[Install]
WantedBy=multi-user.target
EOF

sudo tee /etc/systemd/system/pog-nitro-relay.service >/dev/null <<'EOF'
[Unit]
Description=PoG Nitro Relay (${ANCHOR_ID})
After=network-online.target pog-enclave.service
Requires=pog-enclave.service
Wants=network-online.target

[Service]
Type=simple
ExecStart=/opt/pog/run-relay.sh
Restart=always
RestartSec=2
StandardOutput=append:/opt/pog/relay.log
StandardError=append:/opt/pog/relay.log

[Install]
WantedBy=multi-user.target
EOF

sudo pkill -x pog-nitro-relay >/dev/null 2>&1 || true
sudo systemctl daemon-reload
sudo systemctl enable pog-enclave.service pog-nitro-relay.service
sudo systemctl restart pog-enclave.service
sudo systemctl restart pog-nitro-relay.service

ok=0
for _ in \$(seq 1 40); do
  if curl -sf http://127.0.0.1:7445/info >/dev/null && curl -sf -o /dev/null http://127.0.0.1:7445/ping; then
    ok=1
    break
  fi
  sleep 0.5
done
if [ \$ok -ne 1 ]; then
  echo 'Relay failed to respond on /info and /ping; log:' >&2
  tail -n 50 /opt/pog/relay.log >&2 || true
  sudo journalctl -u pog-enclave.service -u pog-nitro-relay.service -n 40 --no-pager >&2 || true
  exit 1
fi"

INFO_TMP="$(mktemp)"
curl -sf --max-time 10 "http://${PUBLIC_IP}:7445/info" > "$INFO_TMP"
python3 - "$INFO_TMP" "$PCR_PATH" "$STATE_FILE" "$ACCOUNT_ID" "$REGION" "$ANCHOR_ID" "$INSTANCE_ID" "$INSTANCE_TYPE" "$PUBLIC_IP" "$SG_ID" "$KEY_FILE" <<'PY'
import json, sys
info_path, pcr_path, state_path, acct, region, anchor_id, inst_id, inst_type, pub_ip, sg_id, key_file = sys.argv[1:]
with open(info_path) as f:
    info = json.load(f)
with open(pcr_path) as f:
    pcrs = json.load(f)
meas = pcrs.get("Measurements", pcrs)
state = {
    "account_id": acct,
    "region": region,
    "anchor_id": anchor_id,
    "instance_id": inst_id,
    "instance_type": inst_type,
    "public_ip": pub_ip,
    "sg_id": sg_id,
    "key_file": key_file,
    "pcr0": meas.get("PCR0", ""),
    "pcr1": meas.get("PCR1", ""),
    "pcr2": meas.get("PCR2", ""),
    "public_key_hex": info["public_key_hex"],
    "tcp_addr": f"{pub_ip}:7443",
    "http_info_url": f"http://{pub_ip}:7445",
}
with open(state_path, "w") as f:
    json.dump(state, f, indent=2)
    f.write("\n")
PY
rm -f "$INFO_TMP"

echo "Live PoG Nitro node ready: http://${PUBLIC_IP}:7445/info (instance $INSTANCE_ID, state -> $STATE_FILE)"
