# Installation

## Requirements

| Need | Version | Why |
|---|---|---|
| Python | 3.11 or newer | Backend and agent |
| Node.js | 20.9 or newer | Building the dashboard. Not needed while running. |
| Git Bash | any | Runs the scripts on Windows |

The Android app has its own guide: [ANDROID_SETUP.md](ANDROID_SETUP.md). Ollama and Npcap are not
used yet.

## Install and run

```bash
bash scripts/setup.sh
```

```bash
bash scripts/start.sh
```

The first start prints a setup token. Open <http://127.0.0.1:8765>, enter it, and create the owner
account. The token changes at each start until an owner exists.

## Agent commands

On Windows the program is `.venv/Scripts/sentinel-agent`, on Linux `.venv/bin/sentinel-agent`.

| Command | Purpose |
|---|---|
| `probe` | Show what this computer supports, without contacting a server |
| `enroll --code XXXXX-XXXXX` | Link this computer |
| `run` | Report until stopped |
| `status` | Show the local enrollment |
| `forget` | Delete the local key |
| `remove-blocks` | Remove every firewall rule SENTINEL X made. Needs administrator, works without the backend. |

The agent runs only while its window is open. Automatic start is on the roadmap. Running it as
administrator lets more checks succeed and is needed to change the firewall. It is not required
otherwise.

## Threat databases (optional)

1. In the dashboard, open **Threat Center** and scroll to **Threat databases**.
2. Choose **Turn on** next to a service, follow the link and create a free key.
3. Paste the key and choose **Save**.

Each works alone, so one is enough to start. AbuseIPDB is the simplest.

## Devices on your home network

By default the backend listens only to the computer it runs on, and refuses to listen more widely
without TLS. To accept another device, use this computer's LAN address (`192.168.1.10` here):

```bash
.venv/Scripts/sentinel-backend make-cert 192.168.1.10
```

```bash
SENTINEL_HOST=0.0.0.0 SENTINEL_ALLOWED_HOSTS=192.168.1.10 SENTINEL_TLS_CERT=~/.sentinel-x/tls-cert.pem SENTINEL_TLS_KEY=~/.sentinel-x/tls-key.pem bash scripts/start.sh
```

Copy only `tls-cert.pem` to the other device and enroll it with
`--server https://192.168.1.10:8765 --ca tls-cert.pem`. Phones do not need the file. The agent then trusts that certificate and
no other. Browsers will warn about it until you import it.

Never forward this port on your router.

## Settings

Environment variables, read at start:

| Variable | Default | Meaning |
|---|---|---|
| `SENTINEL_DATA_DIR` | `~/.sentinel-x` | Database, server key, certificate |
| `SENTINEL_HOST`, `SENTINEL_PORT` | `127.0.0.1`, `8765` | Listening address |
| `SENTINEL_ALLOWED_HOSTS` | empty | Extra host names to accept, comma separated |
| `SENTINEL_TLS_CERT`, `SENTINEL_TLS_KEY` | empty | Turn on TLS |
| `SENTINEL_HEARTBEAT_INTERVAL_SECONDS` | `30` | How often devices report |
| `SENTINEL_ANDROID_INTERVAL_SECONDS` | `900` | How often phones are expected to report |
| `SENTINEL_HEARTBEAT_RETENTION_DAYS` | `7` | How long readings are kept |
| `SENTINEL_CHANGE_RETENTION_DAYS` | `90` | How long the change history is kept |
| `SENTINEL_SESSION_IDLE_MINUTES` | `60` | Sign out after inactivity |
| `SENTINEL_SESSION_ABSOLUTE_HOURS` | `24` | Sign out regardless of activity |

## Backup, recovery and repair

| Task | Command |
|---|---|
| Back up while running | `sentinel-backend backup path/to/new-folder` |
| Restore | Stop the backend and point `SENTINEL_DATA_DIR` at a copy of the backup |
| Forgotten password | `sentinel-backend reset-password USERNAME` on the backend computer |
| Check the audit log | `sentinel-backend verify-audit` |

## Problems

| Message | Fix |
|---|---|
| The dashboard is not built | Run `scripts/setup.sh` |
| Refusing to listen without TLS | Follow the home network section |
| Invalid host header | Add the name you are using to `SENTINEL_ALLOWED_HOSTS` |
| The device clock differs too much | Turn on automatic time on both devices |
| Too many attempts | Wait the time shown |
| The owner revoked this device | Run `sentinel-agent forget`, then enroll again |
