# SENTINEL X

Personal security for devices you own. It runs on your own computer, needs no cloud account, and
says plainly what it can and cannot do.

**Status: 0.29.0, early.** You can enroll a computer and see its real status, processes, services,
startup items, software and connections, plus a history of what changed. Fixed rules point out
suspicious and unusual activity, with the reason, the evidence and what to do. Related events are
joined into incidents. If you add your own keys, threat databases on the internet can say what they
know about an address. With your approval for each change, it can block an address, a port or a
program in Windows Firewall, cut the computer off the internet in an emergency, and undo that. Each computer also checks itself: it warns when files in folders you choose are made unreadable, as ransomware does, shows which programs used the camera, microphone and location, keeps its own
history and shows Windows notifications while the backend is off. A language model can explain events
and answer questions, with the records behind each statement. It runs on your own computer with Ollama,
or online with your own key, after showing you what would be sent. It cannot change anything. Everything you do is kept in a
tamper-evident audit log. A timeline shows what happened in the last 90 days, and a security report of it can be printed or kept as one file.
Each computer can write its own report too. An attack drill, on computers and on the phone, imitates harmless attacks and shows which are noticed and which are missed. An encrypted vault, one on the computer and one on the phone, keeps documents. The Android app
looks around for cameras, tracking tags and devices near you when you open it, can keep a lookout for new devices on your Wi-Fi, tags that move with you and risky Wi-Fi, checks installed apps, their permissions and the phone's settings by itself, and can sound an alarm when it is moved, with or without a
computer. It has run on emulated phones only. Most other modules are **not built yet**. The dashboard marks them "Planned". See the
[feature matrix](docs/FEATURE_MATRIX.md).

It does not replace antivirus software. Keep Microsoft Defender on.

## Quick start

You need Python 3.11+, Node.js 20.9+ and Git Bash (on Windows).

```bash
bash scripts/setup.sh
```

```bash
bash scripts/start.sh
```

On Windows, `bash scripts/icon.sh` then makes an icon that starts and opens it with one click.

1. Open <http://127.0.0.1:8765> and enter the setup token printed in the terminal.
2. Choose **Enroll a device** and copy the command.
3. In a second terminal, run it with the path to the agent: `.venv/Scripts/sentinel-agent` on
   Windows, `.venv/bin/sentinel-agent` on Linux.
4. Start the checks: `.venv/Scripts/sentinel-agent run`. On Windows, `autostart on` instead of `run`
   starts it by itself each time you sign in.

## Layout

| Path | Contents |
|---|---|
| `backend/` | FastAPI service, database, migrations. Also serves the built dashboard. |
| `dashboard/` | Next.js dashboard, exported as static files |
| `agents/windows/` | Agent for Windows 10/11. Runs on Linux too. |
| `agents/android/` | Android app |
| `packages/security-core/` | Detection rules and the security report, shared by the backend and the agent |
| `scripts/` | Setup, start, development, tests, feature catalogue |
| `docs/` | Documentation |

## Documentation

[Installation](docs/INSTALLATION.md) ·
[Android](docs/ANDROID_SETUP.md) ·
[Architecture](docs/PROJECT_ARCHITECTURE.md) ·
[Feature matrix](docs/FEATURE_MATRIX.md) ·
[Device research](docs/COMPATIBILITY.md) ·
[API](docs/API_DOCUMENTATION.md) ·
[Database](docs/DATABASE_SCHEMA.md) ·
[Security model](docs/SECURITY_MODEL.md) ·
[Threat model](docs/THREAT_MODEL.md) ·
[Design system](docs/DESIGN_SYSTEM.md) ·
[Testing](docs/TESTING_GUIDE.md) ·
[Roadmap](docs/ROADMAP.md) ·
[Status](docs/PROJECT_STATUS.md) ·
[Decisions](docs/ENGINEERING_DECISIONS.md) ·
[Contributing](CONTRIBUTING.md) ·
[Reporting a flaw](SECURITY.md) ·
[Changelog](CHANGELOG.md)
