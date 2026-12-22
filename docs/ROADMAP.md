# Roadmap and checklist

## Done in 0.1.0

- [x] Repository, setup scripts, CI definition
- [x] Backend, migrations, authentication, audit log
- [x] Enrollment, signed agent API, capability detection
- [x] Dashboard, design system, live updates
- [x] Android app: enrollment, capabilities, security settings, sensor registry, heartbeats
- [x] TLS for the home network, backup, recovery

## Done in 0.2.0

- [x] Processes, services, startup items, scheduled tasks and installed software
- [x] History of changes to services, startup items and software
- [x] Defender and firewall state on one screen
- [x] Live connections by program

## Done in 0.3.0

- [x] Fixed detection rules, security events and the owner's verdict on them
- [x] Sign-ins and account changes from the Windows Security log
- [x] Threat Center, including what could not be checked

## Before calling it verified

- [ ] Run the agent on your Windows laptop and correct any check that misreads it
- [ ] Run the agent as administrator for a day and correct any rule that is too noisy
- [ ] Run the app on your Infinix using the list in [ANDROID_SETUP.md](ANDROID_SETUP.md)
- [x] See CI pass, including the Windows job

## Next, in order

1. **Threat intelligence and incidents:** opt-in lookups with your own keys, Defender's own
   detections, and events grouped into incidents
2. **Policies, approvals and firewall changes**
3. **AI analyst** on Ollama, read-only
4. **Anti-theft, owner presence and the Qube adapter,** after the watch test in
   [COMPATIBILITY.md](COMPATIBILITY.md)
5. **Vault, file integrity, ransomware warning, reports**

## Technical debt

- Rules for phones do not exist
- Program signatures are not checked, and Store apps are not listed
- Agent does not start with Windows
- Python dependencies are not locked to exact versions
- PostgreSQL untested
- No second factor for sign-in
