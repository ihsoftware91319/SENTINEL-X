# Installation

## Requirements

| Need | Version | Why |
|---|---|---|
| Python | 3.11 or newer | Backend and agent |
| Node.js | 20.9 or newer | Building the dashboard. Not needed while running. |
| Git Bash | any | Runs the scripts on Windows |

The Android app has its own guide: [ANDROID_SETUP.md](ANDROID_SETUP.md). Ollama is optional and
only needed for the AI analyst. Npcap is not used yet.

## Install and run

```bash
bash scripts/setup.sh
```

```bash
bash scripts/start.sh
```

The first start prints a setup token. Open <http://127.0.0.1:8765>, enter it, and create the owner
account. The token changes at each start until an owner exists.

On Windows, this makes an icon, so that you need no Git Bash from then on. Run it once, at home:

```bash
bash scripts/icon.sh
```

## The icon (Windows)

| Shortcut | What it does |
|---|---|
| **SENTINEL X**, on the desktop and in the Start menu | Opens the dashboard. Starts the server first if none runs, which can take half a minute. |
| **Stop SENTINEL X**, in the Start menu | Stops the server. The agent keeps checking. |
| **Update SENTINEL X**, in the Start menu | Gets the newest version, installs it and starts it again, in a window that shows each step |
| **SENTINEL X** in the Startup folder | Starts the server without a window when you sign in. Task Manager can turn it off under Startup. |

- `icon.sh off` removes all of them and stops the server. `icon.sh status` shows what is on.
- It runs with normal rights. No administrator is needed.
- It also opens the door for phones, but only on networks that are private in Windows, or where you ran `icon.sh`. On
  any other public network the door stays shut.
- It prints into `server.log` in the data folder. After a crash, click the icon to start it again.
- It sees `SENTINEL_*` settings only if they are Windows environment variables, not those typed in Git Bash.
- If you move the project folder, run `icon.sh` again.

## Update

With the icon, choose **Update SENTINEL X** in the Start menu. Without it, press `Ctrl+C` in every window where SENTINEL X runs, then:

```bash
bash scripts/update.sh
```

Wait for **Ready** before you start anything, also in another window. `git pull` alone changes the
code, does not install its new parts, and does not check who made them. If setup prints **STOPPED**, SENTINEL X still runs: close what
it names. Automatic start may stay on. If it prints **NOT FINISHED**, the reason is above it.

If an update was interrupted, choose **Update SENTINEL X** again. It notices that and finishes the installation, also
when there is no newer version. To install the same version once more, run `bash scripts/update.sh --again`.

The update checks that GitHub signed the new version. **was not signed by GitHub** means: do not install it. **it could not be checked**
means that the key of GitHub was out of reach, so try again later. `bash scripts/update.sh --unsigned` installs without the check.

## Agent commands

On Windows the program is `.venv/Scripts/sentinel-agent`, on Linux `.venv/bin/sentinel-agent`.

| Command | Purpose |
|---|---|
| `probe` | Show what this computer supports, without contacting a server |
| `enroll --code XXXXX-XXXXX` | Link this computer |
| `run` | Check this computer until stopped, and report if it is enrolled |
| `status` | Show whether it runs, its last check and what still waits for the dashboard |
| `events`, `events --all` | Show what was found on this computer, without the dashboard |
| `report` | Write a security report of the last 7 days and open it, without the dashboard. `--days 1`, `30` or `90`, `--out FILE`, `--no-open` |
| `test-alert` | Show a test notification |
| `watch on`, `off`, `status` | Warn when files on the Desktop, in Documents or Pictures are made unreadable |
| `watch add PATH`, `watch remove PATH` | Watch another folder, or stop. With `--unchanging`, report every change to it. |
| `watch report` | Names of the files that were made unreadable or changed |
| `watch test` | A drill with made-up files in a temporary folder |
| `drill` | Imitate harmless attacks, and show what was noticed and missed. `--virus` adds the official test virus for Microsoft Defender. |
| `privacy` | Show which programs used the camera, microphone and location, and when |
| `autostart on`, `off`, `status` | Start by itself when you sign in to Windows |
| `forget` | Delete the local key. The history in `history.db` stays. |
| `remove-blocks` | Remove every firewall rule SENTINEL X made. Needs administrator, works without the backend. |

Running it as administrator lets more checks succeed and is needed to change the firewall. It is not
required otherwise.

## Automatic start

Off until you turn it on. Open Git Bash with **Run as administrator** once for this:

```bash
.venv/Scripts/sentinel-agent autostart on
```

- The agent starts now and each time you sign in, without a window. A notification says so.
- It is the entry **SENTINEL X agent** in Task Scheduler. `autostart off` stops and removes it.
- It runs with normal rights, so it cannot read sign-ins or change the firewall. When you need that,
  use `run` in an administrator window. That window takes over, and the agent in the background
  returns within five minutes after you close it.
- During an update it keeps checking. Setup starts the new version at the end, and Task Scheduler
  starts the agent again within five minutes whenever it stopped by itself.
- Setup prints **ATTENTION** if it could not start it. Then run `autostart on` as administrator.
- Its log is `agent.log` in `%LOCALAPPDATA%\SentinelX\agent`, next to `history.db`.
- If you move the project folder, run `autostart on` again.

This is about the agent. The backend and dashboard start with Windows once you made the icon. The agent does not
need them to check and alert, and sends what it found when they run.

## Ransomware warning

Off until you choose folders. This takes Desktop, Documents and Pictures, wherever Windows keeps them:

```bash
.venv/Scripts/sentinel-agent watch on
```

```bash
.venv/Scripts/sentinel-agent watch test
```

- The agent must be running. It notices the choice by itself, without a restart.
- If the warning appears and you are not encrypting files yourself: disconnect the internet, unplug backup
  drives, and switch the computer off if more files keep changing. `watch report` lists the files.
- Encrypting ten or more of your own files with a tool sets it off too. Mark that event as expected.
- For another folder: `watch add "/d/Work"`. For a file that should never change: `watch add PATH --unchanging`.
- `node_modules`, `.git`, `.venv` and similar folders inside are skipped. At most 100,000 files per folder.
- It only warns, after the first files are damaged. Keep a copy of important files on a drive that is not
  always plugged in. Windows itself can block unknown programs from changing your folders, under Windows
  Security, Virus and threat protection, Manage ransomware protection.

## Attack drill

For the phone, see [ANDROID_SETUP.md](ANDROID_SETUP.md#attack-drill). On a computer:

```bash
.venv/Scripts/sentinel-agent drill
```

- It takes about a minute. The dashboard shows the result under **Attack Drill**.
- It makes files and programs in a new temporary folder and in `AppData\Local\SENTINEL-X-DRILL`. For some seconds it also makes
  startup entries that lead to nothing harmful. All of it is removed at the end. After a power cut, the next drill removes what was left.
- Your antivirus may object to one of the made-up programs. The drill then says "BLOCKED", which is a good sign.
- With `--virus`, Microsoft Defender gets the official test virus, shows a warning and keeps it in its Protection history.
- If the Threat Center shows an event that begins with "Drill", a regular check ran at that moment. Mark it as expected. If you did
  not start a drill then, take it seriously.

## Privacy Guard

Nothing to turn on. While the agent runs, it reads Windows' own record every minute. To see it on the computer:

```bash
.venv/Scripts/sentinel-agent privacy
```

- A notification appears when a program uses the camera or microphone for the first time, up to a minute after it
  began. If it was you, mark the event as expected.
- To take access away, use Windows: Settings, Privacy, Camera or Microphone. SENTINEL X does not change it.
- For desktop programs Windows 10 has one switch for all of them together.

## Secure Vault

In the dashboard, open **Files**, then **Secure Vault**.

1. Choose a password of at least 12 characters that you use nowhere else.
2. Write the recovery code on paper. It is shown once. If you lose both, nobody can open the vault.
3. Drop files onto the open door. Download one again and look at it before you delete the original yourself.

The vault is the folder `.sentinel-x/vault` in your user folder. Copy it to a USB drive now and then. To open a copy, also without
the dashboard, with a name for a new folder:

```bash
.venv/Scripts/sentinel-backend open-vault "E:/vault" my-files
```

Add `--recovery` to use the recovery code. Restoring a copy: stop SENTINEL X and put the folder back in its place.

The phone has a vault of its own. See [ANDROID_SETUP.md](ANDROID_SETUP.md). To open a copy that it saved, name the file instead of a folder:

```bash
.venv/Scripts/sentinel-backend open-vault "C:/Users/you/Downloads/sentinel-phone-vault.zip" my-files
```

## Threat databases (optional)

1. In the dashboard, open **Threat Center** and scroll to **Threat databases**.
2. Choose **Turn on** next to a service, follow the link and create a free key.
3. Paste the key and choose **Save**.

Each works alone, so one is enough to start. AbuseIPDB is the simplest.

## AI analyst (optional)

There are two ways, and you can use both. The list next to **Model** on the page switches between them.

### Online, fast

Questions are answered by Groq, a company in the USA, with the open model `openai/gpt-oss-120b`.

1. Go to <https://console.groq.com/keys>, create a free account and create an API key. Groq's terms
   require an age of 18 or older.
2. In the dashboard, open **AI Analyst** and choose **Turn on online AI**.
3. Paste the key and choose **Save**.
4. Ask a question. You see what will be sent. Choose **Send to Groq**, or **Cancel**.

Never paste the key anywhere else, also not into a chat or a file of this project.

As read on 23 December 2026: the free plan allows 8,000 tokens a minute and 200,000 a day, which is
about one question a minute and roughly 40 a day. Groq's
[services agreement](https://console.groq.com/docs/legal/services-agreement) forbids it to train models
on what you send. It [does not keep requests by default](https://console.groq.com/docs/your-data), but can
keep them for up to 30 days to look into errors or misuse. You can turn that off in your account under
Data Controls. **Turn off and delete the key** on the page ends it here. Delete the key at Groq too.

### On this computer, private

Nothing leaves the computer, and it works without internet, but it is slower.

1. Install Ollama from <https://ollama.com/download>.
2. Download the model once, about 3.5 GB:

```bash
ollama pull qwen3.5:4b
```

3. Open **AI Analyst** in the dashboard. It notices Ollama by itself.

An answer takes minutes on a laptop without a graphics card, and uses about 5 GB of memory until five
minutes after the last one. If that is too much, `ollama pull qwen3.5:2b` needs about half and makes
more mistakes. Other models can be chosen, but were not tested with SENTINEL X. An answer is given up
after 15 minutes. To stop using it, delete the model with `ollama rm qwen3.5:4b` or uninstall Ollama.

Only models stored on this computer are used. To keep Ollama itself from offering models on its own
servers, set the Windows environment variable `OLLAMA_NO_CLOUD` to `1` and restart Ollama.

## Your phone

```bash
bash scripts/start.sh --phone
```

The icon does this by itself. In a window, this starts everything as usual and also opens an encrypted door for phones on your home network, at
the address it prints, such as `192.168.1.10:8766`. The app itself is described in
[ANDROID_SETUP.md](ANDROID_SETUP.md).

- Only device reports are accepted there. The dashboard stays at `http://127.0.0.1:8765`.
- When Windows asks, allow Python on **private** networks only.
- If the computer's address changes, the door moves along within about ten seconds, and the phone looks for it.
- If it picks the wrong network, for example with a VPN, add the address: `--phone 192.168.1.10`.
- The certificate is created once, in the data folder, and lasts ten years. If you delete it, enroll the
  phone again.
- Never forward this port on your router.

## Other computers on your home network

By default the backend listens only to the computer it runs on, and refuses to listen more widely
without TLS. To accept another computer, use this computer's LAN address (`192.168.1.10` here):

```bash
.venv/Scripts/sentinel-backend make-cert 192.168.1.10
```

```bash
SENTINEL_HOST=0.0.0.0 SENTINEL_ALLOWED_HOSTS=192.168.1.10 SENTINEL_TLS_CERT=~/.sentinel-x/tls-cert.pem SENTINEL_TLS_KEY=~/.sentinel-x/tls-key.pem bash scripts/start.sh
```

Copy only `tls-cert.pem` to the other device and enroll it with
`--server https://192.168.1.10:8765 --ca tls-cert.pem`. The agent then trusts that certificate and
no other. Browsers will warn about it until you import it.

Never forward this port on your router.

## Settings

Environment variables, read at start:

| Variable | Default | Meaning |
|---|---|---|
| `SENTINEL_DATA_DIR` | `~/.sentinel-x` | Database, server key, certificate |
| `SENTINEL_HOST`, `SENTINEL_PORT` | `127.0.0.1`, `8765` | Listening address |
| `SENTINEL_PHONE_HOST`, `SENTINEL_PHONE_PORT` | empty, `8766` | The door for phones at a fixed address. `--phone` finds the address by itself. |
| `SENTINEL_ALLOWED_HOSTS` | empty | Extra host names to accept, comma separated |
| `SENTINEL_TLS_CERT`, `SENTINEL_TLS_KEY` | empty | Turn on TLS |
| `SENTINEL_HEARTBEAT_INTERVAL_SECONDS` | `30` | How often devices report |
| `SENTINEL_ANDROID_INTERVAL_SECONDS` | `900` | How often phones are expected to report |
| `SENTINEL_HEARTBEAT_RETENTION_DAYS` | `7` | How long readings are kept |
| `SENTINEL_CONNECTION_RETENTION_DAYS` | `3` | How long the connection history behind the slider is kept, at most 30 |
| `SENTINEL_CHANGE_RETENTION_DAYS` | `90` | How long the change history is kept |
| `SENTINEL_OLLAMA_URL` | `http://127.0.0.1:11434` | Where Ollama listens. Only this computer is accepted. |
| `SENTINEL_SESSION_IDLE_MINUTES` | `60` | Sign out after inactivity |
| `SENTINEL_SESSION_ABSOLUTE_HOURS` | `24` | Sign out regardless of activity |

## Backup, recovery and repair

| Task | Command |
|---|---|
| Back up while running, with the vault | `sentinel-backend backup path/to/new-folder` |
| Restore | Stop the backend and point `SENTINEL_DATA_DIR` at a copy of the backup |
| Forgotten password | `sentinel-backend reset-password USERNAME` on the backend computer |
| Check the audit log | `sentinel-backend verify-audit` |

## Problems

| Message | Fix |
|---|---|
| The dashboard is not built | Run `scripts/setup.sh` |
| SENTINEL X is already running | Click the icon, or run `bash scripts/icon.sh stop` first |
| Windows treats the network "…" as public | If it is your home, run `bash scripts/icon.sh` there once |
| Refusing to listen without TLS | Follow the home network section |
| Phones cannot connect: … | The rest works. Read the reason after the colon, and try `--phone` with this computer's address |
| Invalid host header | Add the name you are using to `SENTINEL_ALLOWED_HOSTS` |
| The device clock differs too much | Turn on automatic time on both devices |
| Too many attempts | Wait the time shown |
| Ollama is not running on this computer | Start Ollama from the Start menu |
| Groq did not accept the key | Create a new key and copy all of it |
| The free limit of Groq is used up | Wait the time shown, or choose the model on this computer |
| Groq refused the connection | Turn a VPN off, or use the model on this computer |
| Not enough free memory for that model | Close programs, or use `qwen3.5:2b` |
| The agent is already running in another window | Use that window, or close it first |
| Notifications are turned off | Windows Settings, System, Notifications |
| No module named sentinel_core | Run `scripts/setup.sh` after updating |
| The owner revoked this device | Run `sentinel-agent forget`, then enroll again |
