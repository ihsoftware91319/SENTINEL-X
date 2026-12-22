#!/usr/bin/env bash
# Build the Android app and test it, including the Kotlin client against a real TLS backend.
# Needs JDK 17+ and the Android SDK (set ANDROID_HOME or agents/android/local.properties).
# Extra arguments go to Gradle.
source "$(dirname "$0")/common.sh"
work=$(mktemp -d)
export SENTINEL_DATA_DIR="$work/data" SENTINEL_PORT="${SENTINEL_TEST_PORT:-9443}"
cleanup() { [ -z "${server:-}" ] || kill "$server" 2>/dev/null || true; wait 2>/dev/null || true; rm -rf "$work"; }
trap cleanup EXIT

"$BIN/sentinel-backend" make-cert >"$work/cert.txt"
export SENTINEL_TLS_CERT="$work/data/tls-cert.pem" SENTINEL_TLS_KEY="$work/data/tls-key.pem"
"$BIN/sentinel-backend" serve >"$work/server.log" 2>&1 &
server=$!
for _ in $(seq 40); do grep -q "Uvicorn running" "$work/server.log" && break; sleep 0.5; done

export SENTINEL_TEST_URL="https://127.0.0.1:$SENTINEL_PORT"
SENTINEL_TEST_PIN=$(sed -n 's/^SHA-256 fingerprint: //p' "$work/cert.txt")
SENTINEL_TEST_CODE=$("$BIN/python" - "$work/server.log" <<'PY'
import os, re, ssl, sys
import httpx

token = re.search(r"Setup token: (\S+)", open(sys.argv[1]).read())[1]
tls = ssl.create_default_context(cafile=os.environ["SENTINEL_TLS_CERT"])
with httpx.Client(base_url=os.environ["SENTINEL_TEST_URL"] + "/api/v1", verify=tls,
                  headers={"X-Sentinel-Request": "1"}, trust_env=False) as c:
    body = {"setup_token": token, "username": "owner", "password": "android contract test"}
    c.post("/auth/setup", json=body).raise_for_status()
    print(c.post("/enrollment/codes").raise_for_status().json()["code"])
PY
)
export SENTINEL_TEST_PIN SENTINEL_TEST_CODE
(cd agents/android && ./gradlew testDebugUnitTest lintDebug assembleDebug "$@")
