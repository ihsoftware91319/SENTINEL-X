# Sourced by the Android tests: a real backend with a door for phones, an owner and a code.
work=$(mktemp -d)
export SENTINEL_DATA_DIR="$work/data" SENTINEL_PORT="${SENTINEL_TEST_PORT:-9443}" SENTINEL_PHONE_PORT=9444 SENTINEL_PHONE_HOST=127.0.0.1
cleanup() { [ -z "${server:-}" ] || kill "$server" 2>/dev/null || true; wait 2>/dev/null || true; rm -rf "$work"; }
trap cleanup EXIT

"$BIN/sentinel-backend" serve >"$work/server.log" 2>&1 &
server=$!
for _ in $(seq 40); do grep -q "Uvicorn running" "$work/server.log" && break; sleep 0.5; done

# Prints a new enrollment code. With "report" it prints what the dashboard knows about the phone.
as_owner() {
  "$BIN/python" - "$work/server.log" "$1" <<'PY'
import os, re, sys
import httpx

token = re.search(r"Setup token: (\S+)", open(sys.argv[1]).read())[1]
who = {"username": "owner", "password": "android contract test"}
with httpx.Client(base_url=f"http://127.0.0.1:{os.environ['SENTINEL_PORT']}/api/v1",
                  headers={"X-Sentinel-Request": "1"}, trust_env=False) as c:
    if c.get("/health").json()["setup_required"]:
        c.post("/auth/setup", json={"setup_token": token, **who}).raise_for_status()
    else:
        c.post("/auth/login", json=who).raise_for_status()
    if sys.argv[2] == "code":
        print(c.post("/enrollment/codes").raise_for_status().json()["code"])
    elif sys.argv[2] == "pin":
        print(c.get("/system").raise_for_status().json()["phone_fingerprint"])
    else:
        events = c.get("/events").raise_for_status().json()["items"]
        [device] = c.get("/devices").raise_for_status().json()
        guard = next(x for x in device["capabilities"] if x["key"] == "guard.local")
        key = next(x for x in device["capabilities"] if x["key"] == "identity.key")
        print(device["os_version"], "| key:", key["status"], key["data"], "|", guard["detail"], guard["data"]["read"])
        for e in events:
            print(f"{e['level']:10} {e['rule']:22} {e['title']}")
        rules = sorted(e["rule"] for e in events)
        assert {"app.hidden", "phone.no_lock", "phone.usb_debugging"} <= set(rules), rules
        assert {"theft.moved"} <= set(rules), rules
        assert len(rules) == len(set(rules)), f"something arrived twice: {rules}"
PY
}

# Opens the copy of a phone's vault with the program of the laptop, and counts the files in it. The password is the one in the tests.
open_phone_vault() {
  "$BIN/python" - "$1" "$work/from-phone" "$2" <<'PY'
import sys
from pathlib import Path
from sentinel_backend import cli

cli.ask_secret = lambda _: "a password for the vault"
assert cli.open_vault(Path(sys.argv[1]), Path(sys.argv[2]), False) == 0
files = list(Path(sys.argv[2]).iterdir())
print("The laptop read:", [(f.name, f.stat().st_size) for f in files])
assert len(files) == int(sys.argv[3])
for f in files:
    if f.name.endswith(".txt"):
        data = f.read_bytes()
        assert data == bytes(i % 251 for i in range(len(data))), f.name
PY
}
