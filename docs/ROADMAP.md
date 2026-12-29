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

## Done in 0.6.0

- [x] The agent runs the detection rules itself, also without a backend or an enrollment
- [x] Events and incidents kept on the computer, readable without the dashboard
- [x] Windows notifications for what is suspicious or worse
- [x] Events found while the backend is off arrive later, once
- [x] Automatic start, off until you turn it on

## Done in 0.7.0

- [x] The Android app checks installed apps, their permissions and special access, and the phone's settings
- [x] History and notifications on the phone, without a computer
- [x] Findings made away from home arrive later, once
- [x] A door for phones on the home network. The dashboard stays on the computer.

## Done in 0.8.0

- [x] AI analyst on Ollama: explains events and incidents and answers questions, on this computer only
- [x] Optional online AI (Groq) for the analyst: off by default, with a preview before each question
- [x] Every statement is checked against the records it points at, and shown next to them
- [x] Fixed list of recommendations. No tools, no commands, no route to any action.

## Done in 0.9.0

- [x] Guard on the phone: an alarm when it is moved, uncovered or unplugged and nobody unlocks it
- [x] Owner presence as a confidence with every sign shown, never as an identity
- [x] SIM changes, a test of the motion sensors, and a chosen Bluetooth device as a sign
- [x] Owner Presence and Anti-Theft in the dashboard

## Done in 0.10.0

- [x] Ransomware early warning for folders you choose, on the computer itself, with a drill
- [x] File integrity: chosen files and folders, the hosts file and PowerShell's start script
- [x] Ransomware and Files in the dashboard, without file or folder names

## Done in 0.11.0

- [x] Privacy Guard: who may use the camera, microphone and location, and when they last did, on the computer itself
- [x] A notification for a first use of the camera or microphone, and for an odd program

## Done in 0.12.0

- [x] The dashboard as an island city in 3D, without sidebar and boxes
- [x] The same city in the phone app, as pictures drawn beforehand

## Done in 0.13.0 (phone app only)

- [x] A look around each time the app opens: Wi-Fi networks, Bluetooth devices, tracking tags and possible cameras
- [x] The devices on your own Wi-Fi, after you confirm that it is yours

## Done in 0.14.0 (computer only)

- [x] Timeline of findings, changes, decisions and access, with the times without reports
- [x] Evidence file, and a check whether a saved file was changed
- [x] Security report in the dashboard, and one that a computer writes by itself

## Done in 0.15.0

- [x] An icon that starts, opens, stops and updates SENTINEL X on Windows, and a start with Windows
- [x] The door for phones follows the computer's address, and stays shut on unknown public networks
- [x] The phone finds the laptop again by itself, by its certificate

## Done in 0.16.0 (phone app only)

- [x] A lookout with the app closed: new devices on your own Wi-Fi, tags that move with you, and risky Wi-Fi

## Done in 0.17.0 (computer only)

- [x] An attack drill with harmless imitations that shows what is noticed and what is missed

## Done in 0.18.0 (computer only)

- [x] A warning when a new program without a valid signature starts with Windows from a folder any program can write to

## Done in 0.19.0 (computer only)

- [x] Encoded PowerShell commands are noticed while they run, without keeping any command

## Done in 0.20.0

- [x] An attack drill on the phone, which also shows what is switched off

## Done in 0.21.0 (computer only)

- [x] An encrypted vault for files, with its own password, a recovery code and copies that open without the dashboard

## Done in 0.22.0

- [x] An encrypted vault on the phone, which needs no laptop, and whose saved copy the laptop can open

## Done in 0.23.0 (computer only)

- [x] Search in everything that is recorded, notices, live activity, and diagnostics of SENTINEL X itself

## Done in 0.24.0 (computer only)

- [x] Data used by hour, names looked up, devices on the home network, and hardware

## Done in 0.25.0 (computer only)

- [x] A workspace for one incident, and written AI reports that compare two periods

## Done in 0.26.0 (computer only)

- [x] Cutting a computer off the internet, a leak check for passwords, a policy editor with one automatic policy, and a list of integrations

## Done in 0.27.0 (computer only)

- [x] Encrypted database and history, a second step at sign-in, and updates that must be signed by GitHub

## Done in 0.28.0 (computer only)

- [x] Screens for the security posture, programs, capabilities, sensors and biometrics
- [x] A measurement with 90 days of records, and the documents that were missing

## Done in 0.29.0 (phone only)

- [x] A lock for the app, turning as a sign of theft, the names that the phone looks up, blocking a name, and the data used by each app

## Before calling it verified

- [x] Run the agent on a Windows 10 laptop. It read processes, services, startup items, connections,
  sign-ins, Defender and the firewall, and no rule gave a false alarm in the first 13 minutes.
- [ ] Compare what it shows with Windows itself, and correct any check that misreads it
- [x] Block and unblock one address on the Windows 10 laptop
- [ ] Update the Windows 10 laptop to 0.6.0, see a test notification, turn automatic start on and
  see it survive a restart
- [ ] Try each threat database once with a real key
- [ ] Run the agent as administrator for a day and correct any rule that is too noisy
- [ ] Run the app on your Infinix using the list in [ANDROID_SETUP.md](ANDROID_SETUP.md)
- [ ] Ask the AI analyst on the Windows 10 laptop, and note how long an answer takes
- [ ] Turn the island on the Windows 10 laptop and on the Infinix, and note where it stutters
- [ ] On the Infinix: run the sensor test, guard the phone for a night, and note the battery used
- [ ] On the Infinix: move the guarded phone with the screen off, and hear the alarm
- [ ] On the Infinix: compare the look around with what you know is there, such as a real camera, headphones and the TV
- [ ] On the Infinix: keep the lookout on for two days. Note the battery used, false warnings, and whether a visitor's phone is noticed
- [ ] On the Infinix: run the attack drill, once now and once after the lookout has learned for a day with Bluetooth on
- [ ] On the Infinix: carry a tracking tag of somebody else, with their consent, through three places
- [ ] See whether the Qube appears among the paired devices and whether connecting is noticed
- [ ] On the Windows 10 laptop: run `watch test`, turn `watch on`, and use the laptop for a few days without
  a false alarm
- [x] On the Windows 10 laptop: run `drill`. With 0.18.0 it noticed 7 of 11, as many as on Windows Server.
- [ ] On the Windows 10 laptop: run `drill --virus`, and run `drill` again with 0.19.0
- [ ] On the Windows 10 laptop: see for a few weeks which ordinary programs start encoded PowerShell commands
- [ ] On the Windows 10 laptop: install and update a few ordinary programs over some weeks, and count false alarms about programs
  that start with Windows
- [ ] On the Windows 10 laptop: compare `sentinel-agent privacy` with Settings, Privacy, and see the notification of a first use
- [ ] On the Windows 10 laptop: sail through the timeline, save a report, print it, and run `sentinel-agent report`
- [ ] On the Windows 10 laptop: make the icon, restart, and see SENTINEL X open with one click and update from the Start menu
- [ ] On the Infinix: change the laptop's address in the router, and see the phone report again by itself
- [ ] On the Windows 10 laptop: make the vault, store a file, download it again, copy the folder to a USB drive and open the copy
- [ ] On the Infinix: make the vault, note how many seconds opening takes, add a photo, look at it, and see it lock when you leave the app
- [ ] On the Infinix: save a copy of the vault, and open it on the Windows 10 laptop
- [ ] On the Windows 10 laptop: open the bell, Live Activity, Search and Diagnostics, and compare Diagnostics with what you know
- [ ] On the Windows 10 laptop: turn on Network Discovery and compare the devices with the list in your router, then connect a new one
  on the next day and see the notice
- [ ] On the Windows 10 laptop: turn on DNS Intelligence, open a website and find its name. Compare Hardware Intelligence with Task Manager
- [ ] On the Windows 10 laptop: open the workspace of an incident, and let the AI write about the last 7 days. Note how long it takes
- [ ] On the Windows 10 laptop, with the agent started as administrator: cut the laptop off the internet under Emergency. See a website
  stop loading and the phone still report, then undo it
- [ ] On the Windows 10 laptop: check an old password under Leak Check
- [ ] On the Windows 10 laptop: update to 0.27.0, see that everything from before is still there, and that Diagnostics says "encrypted"
- [ ] On the Windows 10 laptop: turn on the second step under Settings with an authenticator app, sign out, and sign in with a code
- [ ] On the Windows 10 laptop: open Security Posture and Application Intelligence, and compare them with Windows Security and Task Manager
- [ ] On the Infinix: turn on the lock under Phone, leave the app for two minutes, and open it with your fingerprint
- [ ] On the Infinix: guard the phone, lift it level from the table, turn around with it, and see the warning
- [ ] On the Infinix: turn on "What your apps talk to" for a day. Open a website and find its name, block one, and note the battery used
  and whether the internet stays as fast as before
- [ ] On the Infinix: give "usage access" and compare the amounts with Android's own list of data usage
- [x] See CI pass, including the Windows job

## Next, in order

The master plan asks for devices that protect themselves (its phase 6) before the AI analyst (its
phase 7), so the order is:

1. **Laptop independence.** Built in 0.6.0. Still to be tried on the Windows 10 laptop.
2. **Phone independence.** Built in 0.7.0. The first check worked on an Infinix. Connecting it and its
   battery saving are still to be tried.
3. **AI analyst.** Built in 0.8.0, read-only. On Ollama it answered on the Windows 10 laptop. The online
   AI is still to be tried there.
4. **Sensors, owner presence and anti-theft.** Built in 0.9.0, still to be tried on the Infinix. The Qube
   needs the watch test in [COMPATIBILITY.md](COMPATIBILITY.md) first. Until then any paired Bluetooth
   device can be chosen as a sign. Locking, location and remote actions are left out on purpose.
5. **File integrity and ransomware warning.** Built in 0.10.0, still to be tried on the Windows 10 laptop.
6. **Privacy Guard.** Built in 0.11.0 for computers, still to be tried on the Windows 10 laptop.
7. **Forensics timeline and reports.** Built in 0.14.0, still to be tried on the Windows 10 laptop.
8. **One-click start.** Built in 0.15.0, still to be tried on the Windows 10 laptop. The owner moved it ahead of the vault
   on 2026-12-26.
9. **Lookout on the phone.** Built in 0.16.0, still to be tried on the Infinix. The owner chose it ahead of the vault on 2026-12-27.
10. **Attack drill.** Built in 0.17.0 for computers, and it ran on the Windows 10 laptop. The one for the phone was built in 0.20.0,
    still to be tried on the Infinix.
    One gap it showed, programs that start with Windows from an ordinary folder, was closed in 0.18.0 for programs without a signature.
    Another, encoded PowerShell commands, was closed in 0.19.0 for those that run when the agent looks.
11. **The vault.** Built in 0.21.0 for computers, still to be tried on the Windows 10 laptop. The one for the phone was built in 0.22.0,
    still to be tried on the Infinix. Opening it with a fingerprint is not built.
12. **Finding your way.** Built in 0.23.0: search, notices, live activity and diagnostics. Still to be tried on the Windows 10 laptop.
13. **The network and the hardware of the computer.** Built in 0.24.0, still to be tried on the Windows 10 laptop.
14. **Investigation workspace and AI reports.** Built in 0.25.0, still to be tried on the Windows 10 laptop.
15. **Emergency, leak check and policies.** Built in 0.26.0, still to be tried on the Windows 10 laptop.
16. **Stronger locks.** Built in 0.27.0: encryption, a second step at sign-in and checked updates. Still to be tried on the Windows 10 laptop.
17. **The missing screens.** Built in 0.28.0, still to be tried on the Windows 10 laptop.
18. **The rest of the phone.** Built in 0.29.0: a lock for the app, turning as a sign of theft, and what the apps talk to. Still to be tried on the Infinix.

## The whole master plan

Every section has a place here, so nothing gets lost. **Done** means built and tested, not that it
was tried on your own devices. **Partly** and **not started** mean what they say.

| Section of the plan | State | What exists, and what is missing |
|---|---|---|
| 1. Core vision | Partly | The twelve goals are covered by the sections below |
| 2. Independent nodes: Windows | Partly | Own checks, history, incidents, alerts, queue, automatic start, file integrity, camera and microphone use. Missing: checks before you sign in |
| 2. Independent nodes: Android | Partly | Own checks of apps, permissions and settings, history, alerts, offline queue. Also a guard with an alarm, owner presence, a lookout for new Wi-Fi devices, following tags and risky Wi-Fi, an encrypted vault, a lock for the app, and the names that the phone looks up. Android does not say which app asked |
| 2. Independent nodes: wearable, future devices | Not started | The contract any new agent must meet is written down |
| 2. Central dashboard is optional | Done | Laptop and phone check, record and alert without it |
| 2. Synchronization | Partly | Queue, retries, no duplicates, signed verdicts, device identity. Missing: change history from while the backend was off |
| 3. Device identity | Partly | Name, model, system, processor, memory, disks, network adapters, battery, own key. Missing: last completed scan |
| 4. Capability states | Done | All eight states, measured by each agent |
| 5. Android application | Partly | Modules A to F, with Room and WorkManager. Of network (C), the lookout, names, data used and blocking names, not single connections. The light sensor is left out on purpose |
| 6. Windows application | Partly | 10 of 12 modules, and the AI analyst in the dashboard. Incident response is limited to firewall changes, which include cutting off the internet. |
| 7. Network intelligence | Partly | Live connections, connection history (3 days), addresses, three threat databases. Since 0.24.0 also data used, names looked up and devices at home. Missing: bandwidth per program, and the levels "low risk" and "verified safe" |
| 8. AI security intelligence | Partly | Explains, summarises and answers with evidence, on Ollama or online. Since 0.25.0 also written reports that compare two periods. Missing: comparison over months |
| 9. Smartwatch | Partly | No public interface was found. A paired Bluetooth device can be followed for being connected. Not tried with the Qube. |
| 10. Owner presence and anti-theft | Partly | The five states with a confidence, a guard with an alarm, SIM changes. Missing: remote actions, a protective lock, handling patterns while the phone is unlocked |
| 11. Additional modules | Partly | Device enrollment, audit log, policies, investigation basics, ransomware warning, file integrity, privacy guard, forensics timeline, reports, vault on the computer and on the phone, investigation workspace, emergency, leak check for passwords, list of integrations. Missing: a watch over an email address, which needs a paid service |
| 12. Technology | Partly | As planned, except no Framer Motion yet. PostgreSQL is prepared but untested. |
| 12. Folder layout | Partly | One repository with `packages/security-core`. Other folders keep their names until there is a reason to move them. |
| 13. Colours | Replaced | The owner chose a new look on 2026-12-24. See [DESIGN_SYSTEM.md](DESIGN_SYSTEM.md). |
| 13. Fonts | Replaced | Outfit, Unbounded and JetBrains Mono |
| 13. Spacing, motion, responsive | Partly | 4 px spacing, reduced motion and phone layouts work. The app has its own simple screen. |
| 14. The 34 screens | Partly | See the table below |
| 15. Flagship experiences | Partly | Command Center, Live Map and Network Radar are built. The device page has the hardware, and an incident has a workspace. |
| 16. Shared components | Partly | Buttons, dialogs, states, charts, evidence, approvals, AI answers, search and notices |
| 17. Security and privacy | Partly | See [SECURITY_MODEL.md](SECURITY_MODEL.md). Missing: encryption of the phone's history by the app itself |
| 18. Testing | Partly | Unit, integration, browser, offline, synchronization, and speed with 90 days of records. Missing: runs of several days, and most checks on your own devices |
| 19. Workflow, phases 1 to 5 | Done | |
| 19. Phase 6 | Partly | Both built. Android has not run on a real phone. |
| 19. Phases 7 to 9 | Partly | Threat detection is built. The rest is in the order above. |
| 20. Documents | Partly | See the table below |
| 21. Quality requirements | Partly | Checked for each module before it is called done |
| 22. Final instruction | Ongoing | Engineering before appearance, one tested module at a time |

### Colours of the plan

Void `#090D14`, Graphite `#151E2B`, Elevated `#1C2938`, Signal Cyan `#18B8D5`, Intelligence Violet
`#8B72FF`, Success `#37C98A`, Warning `#E7AD52`, Critical `#F06470`, Frost `#E4EDF5`, Muted `#8292A5`.
Contrast must be checked when they are applied, because text needs enough of it to be readable.

### The 34 screens

| Screen | State | Today |
|---|---|---|
| 1. Main Command Center | Done | Everything the plan lists |
| 2. Security Posture | Built | Every protection in words, without a score, on purpose |
| 3. Live Activity Feed | Done | The last 24 hours, new records as they arrive |
| 4. Global Search | Done | Everything stored on the computer. The apps of a phone stay on the phone |
| 5. Device Manager | Done | |
| 6. Device Detail | Done | Readings, capabilities and hardware |
| 7. Hardware Intelligence | Built | Tested on Linux and with sample answers of Windows |
| 8. Capability Center | Built | What can be allowed, what is limited, what is impossible |
| 9. Application Intelligence | Built | For computers. The app list of a phone stays on the phone |
| 10. Network Radar | Done | Map and table of live connections, for computers |
| 11. Traffic Inspector | Built | By device and hour, not by program |
| 12. DNS Intelligence | Built | Without lookups that browsers encrypt themselves |
| 13. Network Discovery | Built | From the computer. The phone has its own |
| 14. Threat Center | Done | |
| 15. Threat Investigation | Done | Incidents with evidence, notes and a workspace |
| 16. Firewall Control | Done | |
| 17. Privacy Guard | Done | For computers. Android does not tell which other app uses the camera. Permissions are changed in Windows |
| 18. Ransomware and File Integrity | Done | Folders are chosen on the computer, not here |
| 19. Biometric Security Center | Partly | What the devices report, and a lock for the phone app. Failed unlocks are not counted |
| 20. Sensor Fusion Studio | Built | What each sensor tells and how the signs add up. Light is not used, on purpose |
| 21. Owner Presence Intelligence | Partly | The state, its confidence and every sign, as last reported. No history |
| 22. Anti-Theft Command | Partly | State of the guard, the last run and what to review. It is controlled on the phone only |
| 23. Security Policy Editor | Built | Five fixed policies to switch on or off. Writing your own is not possible, on purpose |
| 24. AI Security Analyst | Done | Questions, events, incidents and reports |
| 25. AI Investigation Workspace | Built | Evidence, what happened around it, notes and the AI |
| 26. Automation Center | Done | Approvals, blocks in place and what was done |
| 27. Approval Center | Done | Part of the Automation Center |
| 28. Digital Forensics Timeline | Done | Up to 90 days. A phone sends findings, but no list of changes |
| 29. Security Reports | Done | On the screen, as a file, on paper, and from the computer itself |
| 30. Audit Logs | Done | |
| 31. Integrations Hub | Built | Every outside service, its state and what it gets |
| 32. Device Enrollment | Done | A dialog |
| 33. System Settings | Built | Account, second step, sessions and system facts |
| 34. System Diagnostics | Done | The server and each device |

A screen that is not started has at most a page that says so. None shows made-up data.

### Documents

| Document in the plan | State | Today |
|---|---|---|
| PROJECT_STATUS.md | Done | [PROJECT_STATUS.md](PROJECT_STATUS.md) |
| FEATURE_COMPATIBILITY.md | Partly | [FEATURE_MATRIX.md](FEATURE_MATRIX.md) and [COMPATIBILITY.md](COMPATIBILITY.md) |
| ENGINEERING_DECISIONS.md | Done | [ENGINEERING_DECISIONS.md](ENGINEERING_DECISIONS.md), with what was rejected |
| README.md, INSTALLATION.md, API_DOCUMENTATION.md, CHANGELOG.md | Done | |
| SECURITY.md | Done | [SECURITY.md](../SECURITY.md), [SECURITY_MODEL.md](SECURITY_MODEL.md) and [THREAT_MODEL.md](THREAT_MODEL.md) |
| TESTING.md | Done | [TESTING_GUIDE.md](TESTING_GUIDE.md) |
| CONTRIBUTING.md | Done | [CONTRIBUTING.md](../CONTRIBUTING.md) |

## Technical debt

- Phone rules are written in Kotlin, separate from the shared Python package
- Phones do not check apps in a work profile or a second space
- The file watch does not see which program changed a file, and starts from new at each start of the agent
- Program signatures are not checked, and Store apps are not listed
- A server that crashes stays off until the next click on the icon or sign-in
- An agent that starts by itself has no administrator rights, so sign-ins are then not checked
- Python dependencies are not locked to exact versions
- PostgreSQL untested
- The names on the phone cannot be linked to an app. Linking whole connections would need all traffic to pass through the app
- The names on the phone are read only from questions over UDP. An app that asks over TCP waits in vain, which is rare
- Files in both vaults cannot be renamed or sorted into folders
- The vault on the phone shows pictures only. Other files must be taken out to be read
