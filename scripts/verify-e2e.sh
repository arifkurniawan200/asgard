#!/usr/bin/env bash
set -euo pipefail

BASE_DOMAIN="${ASGARD_BASE_DOMAIN:-asgard.localhost}"
AUTH_HOST="auth.${BASE_DOMAIN}"
WHOAMI_HOST="whoami.${BASE_DOMAIN}"
GRAFANA_HOST="grafana.${BASE_DOMAIN}"
ADMINER_HOST="adminer.${BASE_DOMAIN}"
TRAEFIK_HOST="traefik.${BASE_DOMAIN}"

ADMIN_ID="${ASGARD_BOOTSTRAP_ADMIN_EMAIL:-admin@asgard.localhost}"
ADMIN_PW="${ASGARD_BOOTSTRAP_ADMIN_PASSWORD:-change-me-strong-password}"
QA_ID="qauser"
QA_PW="qa-demo-password"

COOKIE_JAR="$(mktemp)"
trap 'rm -f "$COOKIE_JAR"' EXIT

resolve_args=(
  --resolve "${AUTH_HOST}:443:127.0.0.1"
  --resolve "${WHOAMI_HOST}:443:127.0.0.1"
  --resolve "${GRAFANA_HOST}:443:127.0.0.1"
  --resolve "${ADMINER_HOST}:443:127.0.0.1"
  --resolve "${TRAEFIK_HOST}:443:127.0.0.1"
)

echo "[1/7] Checking unauthenticated browser redirect (302) on ${WHOAMI_HOST}..."
status_302=$(curl -sk -o /dev/null -w "%{http_code}" "${resolve_args[@]}" -H "Accept: text/html" "https://${WHOAMI_HOST}/")
test "$status_302" = "302"

echo "[2/7] Checking unauthenticated API response (401) on ${WHOAMI_HOST}..."
status_401=$(curl -sk -o /dev/null -w "%{http_code}" "${resolve_args[@]}" -H "Accept: application/json" "https://${WHOAMI_HOST}/")
test "$status_401" = "401"

echo "[3/7] Checking /api/auth/verify isolation on public host (404)..."
status_404=$(curl -sk -o /dev/null -w "%{http_code}" "${resolve_args[@]}" "https://${AUTH_HOST}/api/auth/verify")
test "$status_404" = "404"

echo "[4/7] Logging in as QA user and verifying header injection + anti-spoofing on ${WHOAMI_HOST}..."
curl -sk -f -c "$COOKIE_JAR" "${resolve_args[@]}" \
  -H "Origin: https://${AUTH_HOST}" \
  -H "Content-Type: application/json" \
  -d "{\"identifier\":\"${QA_ID}\",\"password\":\"${QA_PW}\"}" \
  "https://${AUTH_HOST}/api/auth/login" >/dev/null

whoami_body=$(curl -sk -f -b "$COOKIE_JAR" "${resolve_args[@]}" -H "X-Asgard-User: forged-admin" "https://${WHOAMI_HOST}/")
echo "$whoami_body" | grep -q "X-Asgard-User: qauser"
if echo "$whoami_body" | grep -q "forged-admin"; then
  echo "ERROR: client-supplied X-Asgard-User header was not stripped!" >&2
  exit 1
fi

echo "[5/7] Checking default-deny (403) on ${ADMINER_HOST} and ${TRAEFIK_HOST} for QA user..."
adminer_403=$(curl -sk -o /dev/null -w "%{http_code}" -b "$COOKIE_JAR" "${resolve_args[@]}" "https://${ADMINER_HOST}/")
test "$adminer_403" = "403"
traefik_403=$(curl -sk -o /dev/null -w "%{http_code}" -b "$COOKIE_JAR" "${resolve_args[@]}" "https://${TRAEFIK_HOST}/dashboard/")
test "$traefik_403" = "403"

echo "[6/7] Checking Grafana Auth Proxy SSO auto-login (200) for QA user..."
grafana_code=$(curl -sk -L -o /dev/null -w "%{http_code}" -b "$COOKIE_JAR" "${resolve_args[@]}" "https://${GRAFANA_HOST}/")
test "$grafana_code" = "200"

echo "[7/7] Logging in as Superadmin and checking Traefik Dashboard dogfooding (200)..."
: > "$COOKIE_JAR"
curl -sk -f -c "$COOKIE_JAR" "${resolve_args[@]}" \
  -H "Origin: https://${AUTH_HOST}" \
  -H "Content-Type: application/json" \
  -d "{\"identifier\":\"${ADMIN_ID}\",\"password\":\"${ADMIN_PW}\"}" \
  "https://${AUTH_HOST}/api/auth/login" >/dev/null

traefik_200=$(curl -sk -o /dev/null -w "%{http_code}" -b "$COOKIE_JAR" "${resolve_args[@]}" "https://${TRAEFIK_HOST}/api/overview")
test "$traefik_200" = "200"

echo "ALL E2E VERIFICATION CHECKS PASSED."
