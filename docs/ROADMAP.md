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

## Done in 0.4.0

- [x] Opt-in lookups in AbuseIPDB, URLhaus and AlienVault OTX with your own keys
- [x] What Microsoft Defender detected, as security events
- [x] Related events joined into incidents, with notes

## Done in 0.5.0

- [x] Fixed policy on what may be changed, and requests that wait for your approval
- [x] Firewall rules listed. Block an address, port or program, undo it, and turn the firewall on
- [x] Optional policies that prepare a request

## Before calling it verified

- [x] Run the agent on a Windows 10 laptop. It read processes, services, startup items, connections,
  sign-ins, Defender and the firewall, and no rule gave a false alarm in the first 13 minutes.
- [ ] Compare what it shows with Windows itself, and correct any check that misreads it
- [x] Block and unblock one address on the Windows 10 laptop
- [ ] Try each threat database once with a real key
- [ ] Run the agent as administrator for a day and correct any rule that is too noisy
- [ ] Run the app on your Infinix using the list in [ANDROID_SETUP.md](ANDROID_SETUP.md)
- [x] See CI pass, including the Windows job

## Next, in order

1. **AI analyst** on Ollama, read-only
2. **Anti-theft, owner presence and the Qube adapter,** after the watch test in
   [COMPATIBILITY.md](COMPATIBILITY.md)
3. **Vault, file integrity, ransomware warning, reports**

## Technical debt

- Rules for phones do not exist
- Program signatures are not checked, and Store apps are not listed
- Agent does not start with Windows
- Python dependencies are not locked to exact versions
- PostgreSQL untested
- No second factor for sign-in
