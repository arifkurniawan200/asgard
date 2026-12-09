#!/usr/bin/env bash
set -euo pipefail

# Fresh Ubuntu VPS bootstrapper for Asgard (Oracle Cloud Always Free / GCP e2-micro / any Ubuntu 22.04+/24.04+).
# Usage:
#   curl -fsSL https://raw.githubusercontent.com/arifkurniawan200/asgard/main/scripts/bootstrap-vps.sh | sudo bash -s -- \
#     --domain asgard.domainanda.com --email admin@domainanda.com

REPO_URL="${ASGARD_REPO_URL:-https://github.com/arifkurniawan200/asgard.git}"
INSTALL_DIR="${ASGARD_INSTALL_DIR:-/opt/asgard}"
DOMAIN=""
EMAIL=""

while [[ $# -gt 0 ]]; do
  case "$1" in
    --domain) DOMAIN="${2:-}"; shift 2 ;;
    --email) EMAIL="${2:-}"; shift 2 ;;
    *) shift ;;
  esac
done

echo "[bootstrap] Checking OS packages & Docker..."
if ! command -v git >/dev/null 2>&1; then
  apt-get update -y && apt-get install -y git curl ca-certificates openssl python3
fi

if ! command -v docker >/dev/null 2>&1; then
  echo "[bootstrap] Installing Docker Engine + Compose plugin..."
  curl -fsSL https://get.docker.com | sh
fi

if ! docker compose version >/dev/null 2>&1; then
  apt-get update -y && apt-get install -y docker-compose-plugin
fi

echo "[bootstrap] Ensuring ports 80 and 443 are open in OS firewall (OCI/Ubuntu iptables & ufw)..."
if command -v ufw >/dev/null 2>&1 && ufw status 2>/dev/null | grep -q "Status: active"; then
  ufw allow 80/tcp >/dev/null 2>&1 || true
  ufw allow 443/tcp >/dev/null 2>&1 || true
fi

if command -v iptables >/dev/null 2>&1; then
  iptables -C INPUT -p tcp --dport 80 -j ACCEPT >/dev/null 2>&1 || iptables -I INPUT 1 -p tcp --dport 80 -j ACCEPT || true
  iptables -C INPUT -p tcp --dport 443 -j ACCEPT >/dev/null 2>&1 || iptables -I INPUT 1 -p tcp --dport 443 -j ACCEPT || true
  if command -v netfilter-persistent >/dev/null 2>&1; then
    netfilter-persistent save >/dev/null 2>&1 || true
  fi
fi

if [[ ! -d "$INSTALL_DIR/.git" ]]; then
  echo "[bootstrap] Cloning Asgard to $INSTALL_DIR..."
  git clone "$REPO_URL" "$INSTALL_DIR"
else
  echo "[bootstrap] Updating Asgard in $INSTALL_DIR..."
  git -C "$INSTALL_DIR" pull --ff-only
fi

cd "$INSTALL_DIR"
if [[ ! -f .env ]]; then
  cp .env.example .env
  chmod 600 .env
fi

ARGS=(--mode prod)
[[ -n "$DOMAIN" ]] && ARGS+=(--domain "$DOMAIN")
[[ -n "$EMAIL" ]] && ARGS+=(--email "$EMAIL")

if [[ -n "$DOMAIN" && -n "$EMAIL" ]]; then
  ARGS+=(--non-interactive)
fi

exec ./scripts/deploy.sh "${ARGS[@]}"
