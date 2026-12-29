# Contributing

SENTINEL X watches only devices that their owner enrolled. Changes that hide it from the person at the device, collect biometric data,
or let the AI run commands are not accepted.

## Before you start

1. Read the [roadmap](docs/ROADMAP.md). One module is built at a time.
2. Read the code around your change, and [ENGINEERING_DECISIONS.md](docs/ENGINEERING_DECISIONS.md) for what was already tried.
3. Set up as in [INSTALLATION.md](docs/INSTALLATION.md).

## Rules

- Never show made-up data, a made-up state or a security score. Real, external, inferred and demo data carry their label.
- "Not checked" is an answer. Never turn it into "fine".
- A change to a computer comes from the fixed list, is approved with the password, and can be undone.
- No secrets, personal names, addresses or serial numbers in code, tests, pictures or commits. The repository is public.
- The server listens on this computer only, apart from the door for phones.
- A new thing the server or agent sends to the internet needs its own switch, off at first, and a line in the security model.
- Text on the screen is in plain words and full sentences.

## Checks

```bash
bash scripts/test.sh
```

Every one has to pass, also on Windows, Android 9 and Android 10 in GitHub's checks. [TESTING_GUIDE.md](docs/TESTING_GUIDE.md) describes them.
A new rule needs a test that it fires and one that it stays silent. A database change needs a migration that keeps the records.

Write in the pull request what was tested and what was not, above all on real devices. Then update `CHANGELOG.md`, the roadmap and,
through `scripts/build_catalog.py`, the feature matrix.
