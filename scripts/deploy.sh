#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
ENV_FILE="${ROOT_DIR}/.env"
EXAMPLE_FILE="${ROOT_DIR}/.env.example"

MODE="${DEPLOY_MODE:-}"
DOMAIN="${ASGARD_BASE_DOMAIN:-}"
ACME_EMAIL_VAL="${ACME_EMAIL:-}"
CF_TOKEN="${CLOUDFLARE_TUNNEL_TOKEN:-}"
NON_INTERACTIVE=0

usage() {
  cat <<'EOF'
Usage: ./scripts/deploy.sh [options]

Options:
  --mode <prod|tunnel|local>   Deployment mode:
                                 prod   = VPS (Oracle Cloud / GCP) + Let's Encrypt HTTPS
                                 tunnel = Homelab / Server via Cloudflare Tunnel (0 open ports)
                                 local  = Local development stack (asgard.localhost)
  --domain <domain>            Base domain (e.g. asgard.example.com)
  --email <email>              Email for Let's Encrypt ACME & bootstrap superadmin
  --tunnel-token <token>       Cloudflare Tunnel token (for --mode tunnel)
  --non-interactive            Do not prompt; use defaults / existing .env values
  -h, --help                   Show this help message
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --mode) MODE="${2:-}"; shift 2 ;;
    --domain) DOMAIN="${2:-}"; shift 2 ;;
    --email) ACME_EMAIL_VAL="${2:-}"; shift 2 ;;
    --tunnel-token) CF_TOKEN="${2:-}"; shift 2 ;;
    --non-interactive) NON_INTERACTIVE=1; shift ;;
    -h|--help) usage; exit 0 ;;
    *) echo "Unknown option: $1" >&2; usage; exit 1 ;;
  esac
done

require_cmd() {
  command -v "$1" >/dev/null 2>&1 || {
    echo "ERROR: '$1' is required but not installed." >&2
    exit 1
  }
}

require_cmd docker
if ! docker compose version >/dev/null 2>&1; then
  echo "ERROR: Docker Compose v2 ('docker compose') is required." >&2
  exit 1
fi

gen_hex32() {
  if command -v openssl >/dev/null 2>&1; then
    openssl rand -hex 32
  else
    python3 -c 'import secrets; print(secrets.token_hex(32))'
  fi
}

gen_pass() {
  if command -v openssl >/dev/null 2>&1; then
    openssl rand -base64 24 | tr -d '/+=' | head -c 24
  else
    python3 -c 'import secrets; print(secrets.token_urlsafe(18))'
  fi
}

upsert_env() {
  local key="$1"
  local val="$2"
  if grep -q "^${key}=" "$ENV_FILE"; then
    python3 -c '
import sys, pathlib
p = pathlib.Path(sys.argv[1])
k, v = sys.argv[2], sys.argv[3]
lines = p.read_text().splitlines()
out = []
done = False
for line in lines:
    if line.startswith(k + "=") and not done:
        out.append(f"{k}={v}")
        done = True
    else:
        out.append(line)
if not done:
    out.append(f"{k}={v}")
p.write_text("\n".join(out) + "\n")
' "$ENV_FILE" "$key" "$val"
  else
    printf '%s=%s\n' "$key" "$val" >> "$ENV_FILE"
  fi
}

get_env() {
  local key="$1"
  grep "^${key}=" "$ENV_FILE" | head -n1 | cut -d'=' -f2- || true
}

if [[ ! -f "$ENV_FILE" ]]; then
  cp "$EXAMPLE_FILE" "$ENV_FILE"
  chmod 600 "$ENV_FILE"
  echo "[deploy] Created $ENV_FILE from .env.example"
fi

if [[ -z "$MODE" ]]; then
  if [[ "$NON_INTERACTIVE" -eq 1 ]]; then
    MODE="prod"
  else
    echo "Pilih mode deployment Asgard:"
    echo "  1) prod   - VPS Publik (Oracle Cloud / GCP) + Let's Encrypt HTTPS"
    echo "  2) tunnel - Server / Homelab dengan Cloudflare Tunnel (tanpa buka port)"
    echo "  3) local  - Lokal (*.asgard.localhost)"
    read -r -p "Pilihan [1/2/3] (default: 1): " choice
    case "${choice:-1}" in
      1|prod) MODE="prod" ;;
      2|tunnel) MODE="tunnel" ;;
      3|local) MODE="local" ;;
      *) echo "Pilihan tidak valid." >&2; exit 1 ;;
    esac
  fi
fi

CUR_DOMAIN="$(get_env ASGARD_BASE_DOMAIN)"
if [[ -z "$DOMAIN" ]]; then
  if [[ "$MODE" == "local" ]]; then
    DOMAIN="${CUR_DOMAIN:-asgard.localhost}"
  elif [[ "$NON_INTERACTIVE" -eq 0 ]]; then
    read -r -p "Domain utama (mis. asgard.domainanda.com) [${CUR_DOMAIN:-asgard.localhost}]: " input_dom
    DOMAIN="${input_dom:-${CUR_DOMAIN:-asgard.localhost}}"
  else
    DOMAIN="${CUR_DOMAIN:-asgard.localhost}"
  fi
fi

CUR_EMAIL="$(get_env ASGARD_BOOTSTRAP_ADMIN_EMAIL)"
if [[ -z "$ACME_EMAIL_VAL" && "$MODE" != "local" ]]; then
  if [[ "$NON_INTERACTIVE" -eq 0 ]]; then
    read -r -p "Email admin & Let's Encrypt [${CUR_EMAIL:-admin@${DOMAIN}}]: " input_email
    ACME_EMAIL_VAL="${input_email:-${CUR_EMAIL:-admin@${DOMAIN}}}"
  else
    ACME_EMAIL_VAL="${CUR_EMAIL:-admin@${DOMAIN}}"
  fi
fi

if [[ "$MODE" == "tunnel" && -z "$CF_TOKEN" ]]; then
  EXISTING_CF="$(get_env CLOUDFLARE_TUNNEL_TOKEN)"
  if [[ -n "$EXISTING_CF" ]]; then
    CF_TOKEN="$EXISTING_CF"
  elif [[ "$NON_INTERACTIVE" -eq 0 ]]; then
    read -r -s -p "Cloudflare Tunnel Token: " CF_TOKEN
    echo
  fi
  if [[ -z "$CF_TOKEN" ]]; then
    echo "ERROR: CLOUDFLARE_TUNNEL_TOKEN is required for --mode tunnel." >&2
    exit 1
  fi
fi

# Ensure mandatory secrets exist before booting production
CUR_ENC_KEY="$(get_env ASGARD_ENCRYPTION_KEY)"
if [[ -z "$CUR_ENC_KEY" ]]; then
  upsert_env "ASGARD_ENCRYPTION_KEY" "$(gen_hex32)"
  echo "[deploy] Generated 32-byte ASGARD_ENCRYPTION_KEY in .env"
fi

CUR_ADMIN_PW="$(get_env ASGARD_BOOTSTRAP_ADMIN_PASSWORD)"
if [[ -z "$CUR_ADMIN_PW" || "$CUR_ADMIN_PW" == "change-me-strong-password" ]]; then
  NEW_PW="$(gen_pass)"
  upsert_env "ASGARD_BOOTSTRAP_ADMIN_PASSWORD" "$NEW_PW"
  echo "[deploy] Generated strong ASGARD_BOOTSTRAP_ADMIN_PASSWORD in .env (cek via: grep ASGARD_BOOTSTRAP_ADMIN_PASSWORD .env)"
fi

upsert_env "ASGARD_BASE_DOMAIN" "$DOMAIN"
upsert_env "ASGARD_AUTH_HOST" "auth.${DOMAIN}"

if [[ "$MODE" == "local" ]]; then
  upsert_env "ASGARD_ENV" "development"
else
  upsert_env "ASGARD_ENV" "production"
  upsert_env "ACME_EMAIL" "${ACME_EMAIL_VAL}"
  upsert_env "ASGARD_BOOTSTRAP_ADMIN_EMAIL" "${ACME_EMAIL_VAL}"
fi

if [[ -n "$CF_TOKEN" ]]; then
  upsert_env "CLOUDFLARE_TUNNEL_TOKEN" "$CF_TOKEN"
fi

CUR_DB="$(get_env DATABASE_URL)"
if [[ -z "$CUR_DB" || "$CUR_DB" == *"user:password@host"* ]]; then
  echo "WARNING: DATABASE_URL di .env masih kosong atau template placeholder. Isi kredensial PostgreSQL Anda sebelum ke produksi." >&2
fi

cd "$ROOT_DIR"
COMPOSE_ARGS=(-f deploy/docker-compose.yml)

case "$MODE" in
  prod)
    COMPOSE_ARGS+=(-f deploy/docker-compose.prod.yml)
    ;;
  tunnel)
    COMPOSE_ARGS+=(-f deploy/docker-compose.tunnel.yml)
    ;;
  local)
    ;;
  *)
    echo "ERROR: invalid --mode '$MODE' (expected prod|tunnel|local)" >&2
    exit 1
    ;;
esac

echo "[deploy] Validating Compose configuration..."
docker compose "${COMPOSE_ARGS[@]}" config --quiet

echo "[deploy] Starting Asgard stack (mode=$MODE, domain=$DOMAIN)..."
if [[ "$MODE" == "prod" ]]; then
  docker compose "${COMPOSE_ARGS[@]}" up -d --remove-orphans || {
    echo "[deploy] Prebuilt GHCR image unavailable, building locally..."
    docker compose "${COMPOSE_ARGS[@]}" up -d --build --remove-orphans
  }
else
  docker compose "${COMPOSE_ARGS[@]}" up -d --build --remove-orphans
fi

echo "[deploy] Waiting for Asgard internal readiness..."
for i in $(seq 1 20); do
  if docker compose "${COMPOSE_ARGS[@]}" exec -T asgard wget -qO- http://127.0.0.1:8081/readyz >/dev/null 2>&1; then
    echo "[deploy] READY: https://auth.${DOMAIN}"
    exit 0
  fi
  sleep 2
done

echo "[deploy] Container started, namun /readyz belum merespons siap. Cek log dengan: docker compose ${COMPOSE_ARGS[*]} logs asgard" >&2
exit 1
