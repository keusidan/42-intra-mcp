#!/bin/sh
# Smoke test of a built binary: starts it on localhost with dummy 42 credentials and
# checks the metadata, the 401 challenge, registration and the consent redirect to 42.
# It never calls the 42 API. Usage: scripts/smoke.sh [path/to/ft-intra-mcp]
set -eu
BIN=${1:-target/release/ft-intra-mcp}
PORT=${PORT:-18742}
BASE="http://localhost:$PORT"
DATA=$(mktemp -d)
trap 'kill "$PID" 2>/dev/null || true; rm -rf "$DATA"' EXIT

PUBLIC_URL=$BASE BIND=127.0.0.1:$PORT DATA_DIR=$DATA FT_UID=dummy-uid FT_SECRET=dummy-secret \
  RUST_LOG=warn "$BIN" &
PID=$!
for _ in $(seq 50); do curl -fs "$BASE/.well-known/oauth-authorization-server" >/dev/null 2>&1 && break; sleep 0.1; done

fail() { echo "FAIL: $*" >&2; exit 1; }

curl -fs "$BASE/.well-known/oauth-authorization-server" | grep -q '"code_challenge_methods_supported":\["S256"\]' || fail "AS metadata"
curl -fs "$BASE/.well-known/oauth-protected-resource/mcp" | grep -q "\"resource\":\"$BASE/mcp\"" || fail "PRM"

HDR=$(curl -s -o /dev/null -D - -X POST "$BASE/mcp" -H 'content-type: application/json' -d '{}')
echo "$HDR" | grep -q '^HTTP/1.1 401' || fail "/mcp without token is not 401"
echo "$HDR" | grep -qi "www-authenticate: Bearer resource_metadata=\"$BASE/.well-known/oauth-protected-resource/mcp\"" || fail "challenge"

CID=$(curl -fs -X POST "$BASE/register" -H 'content-type: application/json' \
  -d '{"client_name":"smoke","redirect_uris":["http://localhost:9/cb"]}' | sed -n 's/.*"client_id":"\([^"]*\)".*/\1/p')
[ -n "$CID" ] || fail "register"

CH=E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM
JAR=$DATA/jar
PAGE=$(curl -fs -c "$JAR" "$BASE/authorize?response_type=code&client_id=$CID&redirect_uri=http://localhost:9/cb&code_challenge=$CH&code_challenge_method=S256&state=x")
PENDING=$(echo "$PAGE" | sed -n 's/.*name="pending" value="\([^"]*\)".*/\1/p')
[ -n "$PENDING" ] || fail "consent page"
LOC=$(curl -s -o /dev/null -b "$JAR" -w '%{redirect_url}' -X POST "$BASE/authorize/decision" -d "pending=$PENDING&decision=approve")
case $LOC in
  https://api.intra.42.fr/oauth/authorize\?client_id=dummy-uid*redirect_uri=http%3A%2F%2Flocalhost%3A$PORT%2Foauth%2Fcallback*) ;;
  *) fail "redirect to 42: $LOC" ;;
esac
[ "$(stat -c %a "$DATA/store.json")" = 600 ] || fail "store.json mode"
echo "smoke OK"
