# Changelog

## 0.2.0 (unreleased)

Windows security monitoring. Update the backend and the agent together.

- Agent: lists processes, services, startup items, scheduled tasks, installed software and network
  connections. Secrets in service and startup commands are masked before sending.
- Backend: keeps the newest list of each kind, and a 90-day history of changes to services, startup
  items and software.
- Dashboard: Windows Security and Network Radar show real data.
- Defender being off is no longer a problem when another antivirus is in charge.
- Fixed: setup did not recognise current Git Bash, and page prefetching failed on Windows.

## 0.1.0

First vertical slice.

- Backend: owner setup, sign-in, sessions, enrollment codes, signed agent API, capability reports,
  heartbeats, retention, live updates, hash-chained audit log, TLS, backup, account recovery.
- Agent for Windows and Linux: enrollment, capability detection, resource telemetry.
- Android app: enrollment with a Keystore key and a confirmed server fingerprint, capabilities,
  security settings, sensor registry, background reports. Not yet run on a real phone.
- Dashboard: overview, device intelligence, device detail, device manager, audit log, settings, and
  an honest page for each module that is not built yet.
