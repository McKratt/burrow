#!/usr/bin/env bash
# Runs the README Quickstart end to end, non-interactively, inside a temporary directory.
# Usage: scripts/quickstart.sh [path/to/burrow-server]   (or set BURROW_BIN)
# Touches nothing outside its own temporary directory. It is a hand-kept copy of the README
# Quickstart, not generated from it: any change to the README commands must be made here too.
set -euo pipefail

BURROW="${1:-${BURROW_BIN:-server/target/debug/burrow-server}}"
[ -x "$BURROW" ] || { echo "FAIL: $BURROW is not an executable (run: mise run server:build)" >&2; exit 1; }
BURROW="$(cd "$(dirname "$BURROW")" && pwd)/$(basename "$BURROW")"
for tool in openssl curl; do
  command -v "$tool" >/dev/null || { echo "FAIL: $tool is required" >&2; exit 1; }
done

DEMO="$(mktemp -d)"
SERVER_PID=""
cleanup() {
  if [ -n "$SERVER_PID" ]; then kill "$SERVER_PID" 2>/dev/null || true; wait "$SERVER_PID" 2>/dev/null || true; fi
  rm -rf "$DEMO"
}
trap cleanup EXIT

step() { printf '\n== %s\n' "$*"; }
fail() { echo "FAIL: $*" >&2; [ -f "$DEMO/server.log" ] && { echo "--- server log:" >&2; tail -n 20 "$DEMO/server.log" >&2; }; exit 1; }

# A free port: ask the kernel by binding port 0 (python3 ships with macOS and most Linux hosts).
PORT="$(python3 -c 'import socket; s = socket.socket(); s.bind(("127.0.0.1", 0)); print(s.getsockname()[1])')"

step "1. Create the directories"
mkdir -p "$DEMO/storage/alice" "$DEMO/storage/bob"
mkdir -m 700 -p "$DEMO/data" "$DEMO/ca" "$DEMO/pki" "$DEMO/device-alice" "$DEMO/device-bob"

step "2. Write the configuration"
cat > "$DEMO/burrow.toml" <<TOML
listen = "127.0.0.1:$PORT"
server_cert = "$DEMO/pki/server.pem"
server_key = "$DEMO/pki/server.key"
ca_cert = "$DEMO/ca/ca.pem"
database = "$DEMO/data/registry.sqlite"
storage_root = "$DEMO/storage"
TOML

step "3. Create the registry"
"$BURROW" init --config "$DEMO/burrow.toml"

step "4. Create the certificate authority"
"$BURROW" ca init --dir "$DEMO/ca"

step "5. Issue the server certificate"
"$BURROW" ca issue-server --ca-dir "$DEMO/ca" --san localhost --san 127.0.0.1 --out "$DEMO/pki"

step "6. Add two users (each gets a share)"
"$BURROW" users add --config "$DEMO/burrow.toml" --name alice
"$BURROW" users add --config "$DEMO/burrow.toml" --name bob

step "7. Alice's device: create a key and a certificate request"
(umask 077; openssl ecparam -name prime256v1 -genkey -noout -out "$DEMO/device-alice/device.key")
openssl req -new -key "$DEMO/device-alice/device.key" -subj "/CN=alice-phone" -out "$DEMO/device-alice/device.csr"
ALICE_FP="$(openssl req -in "$DEMO/device-alice/device.csr" -pubkey -noout | openssl pkey -pubin -outform DER | openssl dgst -sha256 -r | cut -d' ' -f1)"
echo "alice's request key fingerprint computed with openssl: $ALICE_FP"

step "8. On the server: sign the request for alice"
SIGN_OUT="$("$BURROW" enroll sign --config "$DEMO/burrow.toml" --ca-dir "$DEMO/ca" \
  --csr "$DEMO/device-alice/device.csr" --user alice --label alice-phone \
  --out "$DEMO/device-alice/bundle.pem" --confirm-key-fingerprint "$ALICE_FP")"
echo "$SIGN_OUT"
case "$SIGN_OUT" in
  *"request key fingerprint (SHA-256): $ALICE_FP"*) ;;
  *) fail "the CLI fingerprint differs from the openssl one ($ALICE_FP)" ;;
esac

step "9. Bob's device: the same, with its own key, for bob"
(umask 077; openssl ecparam -name prime256v1 -genkey -noout -out "$DEMO/device-bob/device.key")
openssl req -new -key "$DEMO/device-bob/device.key" -subj "/CN=bob-phone" -out "$DEMO/device-bob/device.csr"
BOB_FP="$(openssl req -in "$DEMO/device-bob/device.csr" -pubkey -noout | openssl pkey -pubin -outform DER | openssl dgst -sha256 -r | cut -d' ' -f1)"
"$BURROW" enroll sign --config "$DEMO/burrow.toml" --ca-dir "$DEMO/ca" \
  --csr "$DEMO/device-bob/device.csr" --user bob --label bob-phone \
  --out "$DEMO/device-bob/bundle.pem" --confirm-key-fingerprint "$BOB_FP"
"$BURROW" devices list --config "$DEMO/burrow.toml"

step "10. Start the server in the background"
"$BURROW" serve --config "$DEMO/burrow.toml" > "$DEMO/server.log" 2>&1 &
SERVER_PID=$!
URL="https://localhost:$PORT"
# as alice|bob <curl arguments>: a request made with that person's device certificate.
as() {
  local who="$1"; shift
  curl --silent --show-error --http1.1 --cacert "$DEMO/ca/ca.pem" \
    --cert "$DEMO/device-$who/bundle.pem" --key "$DEMO/device-$who/device.key" "$@"
}
for _ in $(seq 1 50); do
  as alice --fail --output /dev/null "$URL/v1/whoami" 2>/dev/null && break
  kill -0 "$SERVER_PID" 2>/dev/null || fail "the server exited at start-up"
  sleep 0.2
done

step "11. Who am I? (alice's device, then bob's)"
WHOAMI="$(as alice "$URL/v1/whoami")"
echo "$WHOAMI"
case "$WHOAMI" in
  *'"user":"alice"'*) ;;
  *) fail "/v1/whoami did not answer as alice" ;;
esac
WHOAMI="$(as bob "$URL/v1/whoami")"
echo "$WHOAMI"
case "$WHOAMI" in
  *'"user":"bob"'*) ;;
  *) fail "/v1/whoami did not answer as bob" ;;
esac

step "12. Alice uploads a synthetic photo"
head -c 20000 /dev/urandom > "$DEMO/IMG_0001.jpg"
HASH="$(openssl dgst -sha256 -r "$DEMO/IMG_0001.jpg" | cut -d' ' -f1)"
STATUS="$(as alice --output /dev/null --write-out '%{http_code}' -T "$DEMO/IMG_0001.jpg" \
  -H "X-Burrow-Filename: IMG_0001.jpg" -H "X-Burrow-Taken-At: 2026-07-14T10:30:00Z" \
  "$URL/v1/photos/$HASH")"
echo "PUT -> $STATUS"
[ "$STATUS" = 201 ] || fail "the upload answered $STATUS instead of 201"

step "13. HEAD on the photo as alice (200 means the server has it)"
STATUS="$(as alice --output /dev/null --write-out '%{http_code}' --head "$URL/v1/photos/$HASH")"
echo "HEAD -> $STATUS"
[ "$STATUS" = 200 ] || fail "HEAD answered $STATUS instead of 200"

step "14. Bob cannot see alice's photo, and uploads his own"
STATUS="$(as bob --output /dev/null --write-out '%{http_code}' --head "$URL/v1/photos/$HASH")"
echo "bob HEAD on alice's photo -> $STATUS"
[ "$STATUS" = 404 ] || fail "bob's HEAD on alice's photo answered $STATUS instead of 404"
MISSING="$(as bob -X POST -H 'Content-Type: application/json' --data "[\"$HASH\"]" "$URL/v1/photos/have")"
echo "bob have -> $MISSING"
[ "$MISSING" = "[\"$HASH\"]" ] || fail "the have list of bob does not report alice's photo as missing"
head -c 20000 /dev/urandom > "$DEMO/IMG_0002.jpg"
BOB_HASH="$(openssl dgst -sha256 -r "$DEMO/IMG_0002.jpg" | cut -d' ' -f1)"
STATUS="$(as bob --output /dev/null --write-out '%{http_code}' -T "$DEMO/IMG_0002.jpg" \
  -H "X-Burrow-Filename: IMG_0002.jpg" -H "X-Burrow-Taken-At: 2026-07-15T08:00:00Z" \
  "$URL/v1/photos/$BOB_HASH")"
echo "bob PUT -> $STATUS"
[ "$STATUS" = 201 ] || fail "bob's upload answered $STATUS instead of 201"
STATUS="$(as alice --output /dev/null --write-out '%{http_code}' --head "$URL/v1/photos/$BOB_HASH")"
echo "alice HEAD on bob's photo -> $STATUS"
[ "$STATUS" = 404 ] || fail "alice's HEAD on bob's photo answered $STATUS instead of 404"

step "15. Look at the shares as the admin"
find "$DEMO/storage" -type f -not -name '.burrow-share'
[ -f "$DEMO/storage/alice/2026/07/IMG_0001.jpg" ] || fail "alice's photo is not in her share under its original name"
cmp -s "$DEMO/IMG_0001.jpg" "$DEMO/storage/alice/2026/07/IMG_0001.jpg" || fail "alice's stored file differs from the uploaded one"
[ -f "$DEMO/storage/bob/2026/07/IMG_0002.jpg" ] || fail "bob's photo is not in his share under its original name"
cmp -s "$DEMO/IMG_0002.jpg" "$DEMO/storage/bob/2026/07/IMG_0002.jpg" || fail "bob's stored file differs from the uploaded one"
[ "$(find "$DEMO/storage" -type f -not -name '.burrow-share' | wc -l | tr -d ' ')" = 2 ] || fail "the shares hold more than the two photos"

step "16. A connection without a client certificate is refused"
if curl --silent --show-error --http1.1 --cacert "$DEMO/ca/ca.pem" "$URL/v1/whoami" > "$DEMO/nocert.out" 2> "$DEMO/nocert.err"; then
  fail "a request without a client certificate was served"
fi
cat "$DEMO/nocert.err"
[ ! -s "$DEMO/nocert.out" ] || fail "a request without a client certificate got a response body"

step "17. Stop the server"
kill "$SERVER_PID"; wait "$SERVER_PID" 2>/dev/null || true; SERVER_PID=""

echo
echo "OK: quickstart passed (each photo is in its owner's share, each user is blind to the other's, no-certificate access is refused)"
