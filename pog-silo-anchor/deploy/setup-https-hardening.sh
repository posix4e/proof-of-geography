#!/usr/bin/env bash
set -euo pipefail

# Configure Caddy HTTPS, nftables Slowloris/rate-limit hardening, updated operator endorsements,
# and (on us-east-1) the static pog.easyenclave.com web map across all 9 deployed EC2 nodes.
#
# Usage:
#   ./deploy/setup-https-hardening.sh [--domain pog.easyenclave.com] [--web-region us-east-1]

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
DEPLOY_DIR="$ROOT/deploy"
GRID_JSON="$DEPLOY_DIR/fleet-grid.json"
ENDORSE_DIR="$DEPLOY_DIR/endorsements"
DOMAIN="pog.easyenclave.com"
WEB_REGION="us-east-1"
CADDY_BIN="/tmp/pog_caddy_dl/caddy"
WEB_TGZ="/tmp/pog_web.tgz"

while [ $# -gt 0 ]; do
  case "$1" in
    --domain) DOMAIN="${2:?}"; shift 2 ;;
    --web-region) WEB_REGION="${2:?}"; shift 2 ;;
    *) echo "Unknown option: $1" >&2; exit 2 ;;
  esac
done

[ -x "$CADDY_BIN" ] || { echo "Missing $CADDY_BIN" >&2; exit 1; }
[ -f "$WEB_TGZ" ] || { echo "Missing $WEB_TGZ" >&2; exit 1; }
[ -f "$GRID_JSON" ] || { echo "Missing $GRID_JSON" >&2; exit 1; }

LOG_DIR="$DEPLOY_DIR/logs"
mkdir -p "$LOG_DIR"

deploy_node() {
  local aid="$1"
  local region="$2"
  local ip="$3"
  local slug="$4"
  local pem="$DEPLOY_DIR/pog-silo-nitro-${region}.pem"
  local cert="$ENDORSE_DIR/${aid}.endorsement.json"
  local anchor_host="${slug}.a.${DOMAIN}"
  local is_web="0"
  if [ "$region" = "$WEB_REGION" ]; then
    is_web="1"
  fi
  local SSH_OPTS=(-o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o ConnectTimeout=12 -i "$pem")

  scp "${SSH_OPTS[@]}" "$cert" "ec2-user@${ip}:/tmp/endorsement.json"
  scp "${SSH_OPTS[@]}" "$CADDY_BIN" "ec2-user@${ip}:/tmp/caddy.bin"
  if [ "$is_web" = "1" ]; then
    scp "${SSH_OPTS[@]}" "$WEB_TGZ" "ec2-user@${ip}:/tmp/pog_web.tgz"
  fi

  ssh "${SSH_OPTS[@]}" "ec2-user@${ip}" "bash -s" -- "$anchor_host" "$DOMAIN" "$is_web" <<'REMOTE'
set -euo pipefail
ANCHOR_HOST="$1"
DOMAIN="$2"
IS_WEB="$3"

# 1. Install updated operator endorsement & restart pog-nitro-relay
sudo mkdir -p /etc/pog
sudo mv -f /tmp/endorsement.json /etc/pog/endorsement.json
sudo systemctl restart pog-nitro-relay.service

# 2. Install Caddy binary & systemd unit
sudo install -m 0755 /tmp/caddy.bin /usr/local/bin/caddy
rm -f /tmp/caddy.bin
/usr/local/bin/caddy version
sudo mkdir -p /etc/caddy /var/lib/caddy /var/log/caddy /var/www/pog-web

if [ "$IS_WEB" = "1" ]; then
  sudo rm -rf /var/www/pog-web/*
  sudo tar -xzf /tmp/pog_web.tgz -C /var/www/pog-web
  rm -f /tmp/pog_web.tgz
fi

sudo tee /etc/caddy/Caddyfile >/dev/null <<EOF
{
	email posix4e@wuli.nu
	servers {
		timeouts {
			read_header 5s
			read_body 10s
			write 10s
			idle 30s
		}
		max_header_size 16KB
	}
}

${ANCHOR_HOST} {
	reverse_proxy 127.0.0.1:7445 {
		flush_interval -1
	}
}
EOF

if [ "$IS_WEB" = "1" ]; then
sudo tee -a /etc/caddy/Caddyfile >/dev/null <<EOF

${DOMAIN} {
	tls internal
	root * /var/www/pog-web
	encode zstd gzip
	header /.well-known/pog-registry Content-Type application/json
	header /.well-known/pog-registry Access-Control-Allow-Origin *
	header /fleet-grid.json Access-Control-Allow-Origin *
	header /data/* Access-Control-Allow-Origin *
	file_server
}
EOF
fi

sudo /usr/local/bin/caddy validate --config /etc/caddy/Caddyfile

sudo tee /etc/systemd/system/caddy.service >/dev/null <<'EOF'
[Unit]
Description=Caddy HTTPS Reverse Proxy & Web Server
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
ExecStart=/usr/local/bin/caddy run --environ --config /etc/caddy/Caddyfile
ExecReload=/usr/local/bin/caddy reload --config /etc/caddy/Caddyfile --force
Restart=always
RestartSec=3
AmbientCapabilities=CAP_NET_BIND_SERVICE
LimitNOFILE=65536
Environment=HOME=/var/lib/caddy

[Install]
WantedBy=multi-user.target
EOF

# 3. Install nftables & apply Slowloris / per-IP rate-limit hardening
if ! command -v nft >/dev/null 2>&1; then
  sudo dnf install -y -q nftables
fi

sudo mkdir -p /etc/nftables
sudo tee /etc/nftables/pog-guard.nft >/dev/null <<'EOF'
table inet pog_guard {
	set conn_7443_v4 {
		type ipv4_addr
		flags dynamic
	}
	set conn_7445_v4 {
		type ipv4_addr
		flags dynamic
	}
	set conn_443_v4 {
		type ipv4_addr
		flags dynamic
	}
	set rate_7443_v4 {
		type ipv4_addr
		flags dynamic
		timeout 1m
	}
	set rate_7445_v4 {
		type ipv4_addr
		flags dynamic
		timeout 1m
	}
	set rate_443_v4 {
		type ipv4_addr
		flags dynamic
		timeout 1m
	}

	chain input {
		type filter hook input priority 0; policy accept;

		iif "lo" accept
		ct state established,related accept
		tcp dport 22 accept

		tcp dport 7443 ct state new add @conn_7443_v4 { ip saddr ct count over 8 } counter drop
		tcp dport 7443 ct state new add @rate_7443_v4 { ip saddr limit rate over 20/minute burst 10 packets } counter drop

		tcp dport 7445 ct state new add @conn_7445_v4 { ip saddr ct count over 8 } counter drop
		tcp dport 7445 ct state new add @rate_7445_v4 { ip saddr limit rate over 30/minute burst 15 packets } counter drop

		tcp dport 443 ct state new add @conn_443_v4 { ip saddr ct count over 64 } counter drop
		tcp dport 443 ct state new add @rate_443_v4 { ip saddr limit rate over 300/minute burst 150 packets } counter drop
	}
}
EOF

sudo nft -c -f /etc/nftables/pog-guard.nft
sudo nft delete table inet pog_guard >/dev/null 2>&1 || true
sudo nft -f /etc/nftables/pog-guard.nft

sudo tee /etc/systemd/system/pog-nftables.service >/dev/null <<'EOF'
[Unit]
Description=PoG nftables Slowloris & Rate-Limit Guard
After=network-pre.target
Before=network.target

[Service]
Type=oneshot
RemainAfterExit=yes
ExecStartPre=-/usr/sbin/nft delete table inet pog_guard
ExecStart=/usr/sbin/nft -f /etc/nftables/pog-guard.nft
ExecStop=-/usr/sbin/nft delete table inet pog_guard

[Install]
WantedBy=multi-user.target
EOF

sudo systemctl daemon-reload
sudo systemctl enable caddy.service pog-nftables.service
sudo systemctl restart caddy.service

for _ in $(seq 1 30); do
  if curl -sf http://127.0.0.1:7445/health >/dev/null && sudo systemctl is-active --quiet caddy.service; then
    break
  fi
  sleep 0.5
done

echo "OK $ANCHOR_HOST caddy=$(sudo systemctl is-active caddy) relay=$(sudo systemctl is-active pog-nitro-relay) nft=$(sudo nft list table inet pog_guard | grep -c 'chain input')"
if [ "$IS_WEB" = "1" ]; then
  curl -sk --resolve "${DOMAIN}:443:127.0.0.1" -o /dev/null -w "LOCAL_WEB_STATUS=%{http_code}\n" "https://${DOMAIN}/"
  curl -sk --resolve "${DOMAIN}:443:127.0.0.1" "https://${DOMAIN}/.well-known/pog-registry" | head -c 160; echo ""
fi
REMOTE
}

NODES=()
while IFS=$'\t' read -r aid reg ip slug; do
  NODES+=("${aid}|${reg}|${ip}|${slug}")
done < <(python3 - "$GRID_JSON" <<'PY'
import json, sys
grid = json.load(open(sys.argv[1]))
for a in grid["anchors"]:
    ip = a["endpoint_tcp"].split(":")[0]
    print(f"{a['anchor_id']}\t{a['region']}\t{ip}\t{a['slug']}")
PY
)

PIDS=()
NAMES=()
for item in "${NODES[@]}"; do
  IFS='|' read -r aid reg ip slug <<< "$item"
  deploy_node "$aid" "$reg" "$ip" "$slug" > "$LOG_DIR/https-${reg}.log" 2>&1 &
  PIDS+=($!)
  NAMES+=("$reg")
done

FAIL=0
for (( i=0; i<${#PIDS[@]}; i++ )); do
  reg="${NAMES[$i]}"
  if ! wait "${PIDS[$i]}"; then
    echo "FAILED $reg (tail of $LOG_DIR/https-${reg}.log):" >&2
    tail -n 30 "$LOG_DIR/https-${reg}.log" >&2 || true
    FAIL=1
  else
    echo "--- $reg ---"
    tail -n 5 "$LOG_DIR/https-${reg}.log"
  fi
done
exit "$FAIL"
