# Roadmap and checklist

## Done in 0.1.0

- [x] Repository, setup scripts, CI definition
- [x] Backend, migrations, authentication, audit log
- [x] Enrollment, signed agent API, capability detection
- [x] Dashboard, design system, live updates
- [x] Android app: enrollment, capabilities, security settings, sensor registry, heartbeats
- [x] TLS for the home network, backup, recovery

## Before calling 0.1.0 verified

- [ ] Run the agent on your Windows laptop and correct any check that misreads it
- [ ] Run the app on your Infinix using the list in [ANDROID_SETUP.md](ANDROID_SETUP.md)
- [ ] See CI pass, including the Windows job

## Next, in order

1. **Windows security:** processes, services, startup changes, software, Defender, connections
2. **Security events, detection and threat intelligence:** events, classification, incidents
3. **Policies, approvals and firewall changes**
4. **AI analyst** on Ollama, read-only
5. **Anti-theft, owner presence and the Qube adapter,** after the watch test in
   [COMPATIBILITY.md](COMPATIBILITY.md)
6. **Vault, file integrity, ransomware warning, reports**

## Technical debt

- Agent does not start with Windows
- Python dependencies are not locked to exact versions
- PostgreSQL untested
- No second factor for sign-in
