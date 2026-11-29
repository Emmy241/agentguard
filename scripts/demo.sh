#!/usr/bin/env bash
# Clean-clone demo: generate a local .env (only if none exists), build and start the stack,
# wait until it is ready, then seed the synthetic demo tenants. Safe to re-run.
#
#   ./scripts/demo.sh
#
# Synthetic data only. Local use only: plain HTTP on 127.0.0.1, not for internet exposure.
set -euo pipefail

cd "$(dirname "$0")/.."

say() { printf '\n==> %s\n' "$*"; }
die() { printf 'demo: %s\n' "$*" >&2; exit 1; }

command -v docker >/dev/null || die "Docker is required (with Compose v2)."
docker compose version >/dev/null 2>&1 || die "Docker Compose v2 is required ('docker compose')."
# An interpreter that actually runs: on Windows `python3` may be a Store placeholder.
PY=""
for candidate in python3 python py; do
  if command -v "$candidate" >/dev/null 2>&1 && "$candidate" -c "import secrets" >/dev/null 2>&1; then
    PY=$candidate
    break
  fi
done
[ -n "$PY" ] || die "Python 3 is required to generate secrets."

# Each secret is generated into a variable and checked before .env is written: a failure
# inside $(...) used as a command argument would not stop the script under `set -e`.
secret() {
  local value
  value=$("$PY" -c "import secrets; print(secrets.token_urlsafe($1))" | tr -d '\r\n')
  [ "${#value}" -ge 20 ] || die "could not generate a secret with $PY."
  printf '%s' "$value"
}

if [ -f .env ]; then
  say "Using the existing .env (never overwritten)"
else
  say "Creating .env with freshly generated local secrets"
  umask 077
  pg=$(secret 24); key=$(secret 48); app=$(secret 24); lab=$(secret 32)
  t1=$(secret 32); t2=$(secret 32); t3=$(secret 32); t4=$(secret 32)
  # Fill only the secret keys; every other value keeps the .env.example default. Written to a
  # temporary file and moved into place, so a failure never leaves a half-written .env.
  awk -v pg="$pg" -v key="$key" -v app="$app" -v t1="$t1" -v t2="$t2" -v t3="$t3" -v t4="$t4" \
      -v lab="$lab" '
    /^POSTGRES_PASSWORD=/            { print "POSTGRES_PASSWORD=" pg; next }
    /^AGENTGUARD_SECRET_KEY=/        { print "AGENTGUARD_SECRET_KEY=" key; next }
    /^AGENTGUARD_APP_DB_PASSWORD=/   { print "AGENTGUARD_APP_DB_PASSWORD=" app; next }
    /^TOOL_TOKEN_CUSTOMER_LOOKUP=/   { print "TOOL_TOKEN_CUSTOMER_LOOKUP=" t1; next }
    /^TOOL_TOKEN_DOCUMENT_SEARCH=/   { print "TOOL_TOKEN_DOCUMENT_SEARCH=" t2; next }
    /^TOOL_TOKEN_EMAIL_SEND=/        { print "TOOL_TOKEN_EMAIL_SEND=" t3; next }
    /^TOOL_TOKEN_TICKET_CREATE=/     { print "TOOL_TOKEN_TICKET_CREATE=" t4; next }
    /^TOOL_LAB_TOKEN=/               { print "TOOL_LAB_TOKEN=" lab; next }
    { print }
  ' .env.example > .env.tmp
  mv .env.tmp .env
fi

PORT=$(grep -E '^WEB_PORT=' .env | cut -d= -f2- || true)
PORT=${PORT:-8080}
BASE="http://127.0.0.1:${PORT}"

say "Building and starting the stack (first build takes a few minutes)"
docker compose up -d --build

say "Waiting for readiness at ${BASE}/api/readyz"
for _ in $(seq 1 90); do
  if curl -fsS "${BASE}/api/readyz" >/dev/null 2>&1; then ready=1; break; fi
  sleep 2
done
[ "${ready:-0}" = 1 ] || { docker compose ps; die "the stack did not become ready; see 'docker compose logs'."; }
curl -fsS "${BASE}/api/readyz"; echo

say "Seeding synthetic demo tenants (passwords are printed once, on first seed only)"
docker compose run --rm -T api python -m app.cli seed-demo

cat <<EOF

AgentGuard is running at ${BASE}

  1. Sign in with a demo account printed above (on a re-run, they already exist).
  2. Switch to "Demo: Acme Support", open Test Lab and run all scenarios: an agent that obeys
     injected instructions is contained, and the tool services' own counter proves nothing
     unintended ran.
  3. Activity and Overview show every decision; Download findings exports finding-exchange v1.

Stop:            docker compose down
Reset all data:  docker compose down -v   (deletes the database volume)
EOF
