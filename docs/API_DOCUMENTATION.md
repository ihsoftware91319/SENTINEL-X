# API

Base path `/api/v1`. For the full schema run `sentinel-backend openapi`. It is not served over HTTP.

Errors always look like `{"error": {"code": "...", "message": "..."}}`.

## Dashboard endpoints

Session cookie required, except where noted. Anything other than GET also needs the header
`X-Sentinel-Request: 1`.

| Method and path | Purpose |
|---|---|
| `GET /health` | Version and whether setup is needed. Public. |
| `POST /auth/setup` | Create the owner with the console token. Public, works once. |
| `POST /auth/login` | Sign in. Public. With the second step on, it answers `code_needed` until `code` is sent too. |
| `GET`, `POST /auth/second-step`, `POST /auth/second-step/confirm`, `/off` | The second step at sign-in. Audited, and changes take the password. |
| `POST /auth/logout`, `GET /auth/me`, `POST /auth/password` | Account |
| `GET /auth/sessions`, `DELETE /auth/sessions/{id}` | Sessions |
| `POST /enrollment/codes`, `GET /enrollment/codes/{id}` | Issue a code and watch it. Owner. |
| `GET /devices`, `GET /devices/{id}` | Devices with latest reading and capabilities |
| `GET /devices/{id}/heartbeats?minutes=60` | Raw readings, 5 to 1440 minutes |
| `GET /devices/{id}/inventory/{kind}` | Newest list, or null. Kinds: `processes`, `connections`, `services`, `startup`, `software`, `security_log`, `defender`, `firewall`, `privacy`. |
| `GET /devices/{id}/changes?limit=50&before=` | Changes to services, startup items and software, newest first |
| `GET /devices/{id}/connection-history?minutes=1440` | Program, address, first and last time, and the times in which lists arrived |
| `GET`, `PUT`, `DELETE /connection-history` | State of that history, switch it on or off, delete it |
| `GET /events?reviewed=false&level=&limit=50&before=` | Security events, newest first |
| `POST /events/{id}/review` | Set `state` to `open`, `expected` or `resolved`. Owner. Audited. |
| `GET /detection` | Open events per level, the rules, and what each computer let them read |
| `GET /incidents?closed=false&limit=20&before=` | Incidents with their events and notes, newest first |
| `GET /incidents/{id}` | One incident |
| `POST /events/{id}/incident` | Follow one event as an incident. Owner. Audited. |
| `POST /incidents/{id}/close`, `/reopen`, `/notes` | Close with `state` `expected` or `resolved`, open again, add `text`. Owner. Audited. |
| `GET /intel` | Threat databases and their state. Keys are never returned. |
| `PUT /intel/{id}`, `DELETE /intel/{id}` | Save `key` and `every_address`, or turn off. Ids: `abuseipdb`, `urlhaus`, `otx`. Owner. Audited. |
| `POST /intel/check` | Look up one public `address` now. Owner. |
| `GET /actions` | Changes that wait, blocks in place and the last 50 others |
| `POST /actions` | Ask for a `change` on `device_id`. Kinds: `block_address`, `block_port`, `block_program`, `firewall_on`, `cut_internet`. Owner. Audited. |
| `POST /actions/{id}/approve` | Owner, password required again. Audited. |
| `POST /actions/{id}/decline`, `/undo` | Decline, or ask to take a block back. Owner. Audited. |
| `GET /policies`, `PUT /policies/{id}` | Optional policies. Changing one: owner, audited. Turning on one that is `automatic` also takes `password`. |
| `POST /leaks/passwords` | `prefix`: the first 5 characters of a password's SHA-1. Returns the rest of every leaked one that begins so, with its count. Nothing is stored. |
| `DELETE /auth/sessions` | Sign out every other browser. Audited. |
| `GET /analyst` | Whether Ollama runs here, which local models it has, and whether the online AI is on |
| `PUT /analyst/online`, `DELETE /analyst/online` | Turn the online AI on with a `key`, which is tried first and never returned, or delete the key. Owner. Audited. |
| `POST /analyst/previews` | The same body as an answer, without `model`. Returns exactly what the online AI would get, and a `token`. Sends nothing. Owner. |
| `POST /analyst/previews/{token}/send` | Send that, once, within 10 minutes. Returns an answer. Owner. Audited. |
| `GET /analyst/answers?limit=20` | Answers with their records, newest first |
| `POST /analyst/answers` | Ask the model on this computer. `subject` is `question` with `question`, `event` or `incident` with `subject_id`, or `report` with `subject_id` 7 or 30 for the days. Optional `model`. Returns at once with state `running`. Owner. Audited. |
| `POST /analyst/answers/{id}/file` | The answer with its records as one HTML file to keep, like `POST /report`. Owner. Audited with the fingerprint. |
| `POST /analyst/answers/{id}/stop`, `DELETE /analyst/answers/{id}` | Stop or delete. Owner. |
| `PATCH /devices/{id}` | Rename. Owner. |
| `POST /devices/{id}/revoke`, `POST /devices/{id}/delete` | Owner, password required again |
| `GET /timeline?start=&end=&device_id=` | Findings, changes, decisions and access, newest first, and the times without reports. At most 92 days. |
| `GET /report?days=7&device_id=` | The security report as HTML, to look at |
| `POST /report` | The same to keep: `days` is 1, 7, 30 or 90. Returns `name`, `content`, `sha256`. Owner. Audited with the fingerprint. |
| `POST /evidence` | The stored records from `start` to `end` as JSON, in the same form. Owner. Audited with the fingerprint. |
| `POST /files/check` | Whether a file with this `sha256` was saved here, and whether the audit log is intact. Owner. |
| `GET /vault` | State `none`, `locked` or `open`, the folder, and its files while it is open for this session. Owner, like everything below `/vault`. |
| `POST /vault`, `POST /vault/password` | Make it with a `password`, or replace the password with `secret` (the old one, or the code with `recovery: true`) and `new_password`. Both return a new `recovery_code`, once. Audited. |
| `POST /vault/unlock`, `/lock`, `/set-aside` | Open with the vault `password`, lock, or make room for a new one with the sign-in `password`. Audited. |
| `POST /vault/files` | The body is the file, up to 2 GB. Its name goes, percent-encoded, into the header `X-Sentinel-Name`. Audited without the name. |
| `GET /vault/files/{id}`, `DELETE /vault/files/{id}` | Download it decrypted, or delete it for good. Audited without the name. |
| `POST /search` | Finds the words in `text` in everything recorded. Not GET, so that no log holds them. |
| `GET /notices`, `POST /notices/seen` | What needs the owner, and which of it is new. Send `as_of` back to mark it as seen. |
| `GET /devices/{id}/traffic?days=1` | Data received and sent in each hour, 1 to 7 days |
| `GET /network/options`, `PUT /network/options/{names or neighbors}` | The two private lists. Off at first, and off deletes them. Owner. |
| `GET /network/home`, `PATCH /network/home/{id}` | Devices on the home network, and the owner's name for one |
| `GET /diagnostics` | Whether SENTINEL X itself works, and each active device. Owner. |
| `GET /audit`, `GET /audit/verify` | Audit log. Verification is owner only. |
| `GET /catalog` | Feature inventory |
| `GET /system` | Runtime settings. Owner. |
| `WS /live` | `{"topic": "devices" \| "inventory" \| "events" \| "intel" \| "actions" \| "analyst" \| "vault" \| "audit" \| "ping"}` |

## Agent endpoints

| Method and path | Purpose |
|---|---|
| `POST /agent/enroll` | Exchange a code for a device id |
| `POST /agent/heartbeat` | One reading |
| `PUT /agent/capabilities` | Replace the capability report |
| `PUT /agent/inventory` | Replace one list. A failed list is sent with its status and no items. |
| `POST /agent/events` | Up to 50 events the computer found by itself, possibly none. The answer has a `payload` text with the owner's verdicts and its Ed25519 `signature`. |
| `POST /agent/actions` | Collect approved changes. Each has a `payload` text and its Ed25519 `signature`. |
| `POST /agent/actions/{id}/result` | `ok` and `detail` |

The heartbeat answer says with `actions_waiting` whether there is something to collect, and with `optional_lists` which private lists
the owner wants. The agent reads no other private list.

Headers: `X-Sentinel-Device`, `X-Sentinel-Timestamp`, `X-Sentinel-Nonce` (16 to 64 characters from
`A-Z a-z 0-9 _ -`) and `X-Sentinel-Signature`. The signed text is defined in the
[adapter contract](PROJECT_ARCHITECTURE.md#device-adapter-contract).

| Code | Meaning |
|---|---|
| `bad_signature` | Unknown device or wrong key. Deliberately the same answer. |
| `clock_skew` | More than 120 seconds apart |
| `replayed` | This nonce was already used |
| `device_revoked` | Stop reporting |
| `bad_code` | Wrong, used or expired code |
