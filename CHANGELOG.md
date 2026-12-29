# Changelog

## 0.29.0 (unreleased)

The rest of the phone app. Install the new app over the old one: everything it knows stays.

- A lock for the app, under Phone, off at first: it asks for your fingerprint or the screen lock when it was closed for a minute. Until
  then nothing of the app can be seen. Checks and warnings go on.
- What your apps talk to, on the Island, off at first: the names that the phone looks up, and a button that blocks one. Android calls this a VPN,
  but nothing goes to another computer, and the list never leaves the phone. No other VPN can run meanwhile. Android does not
  tell which app asked.
- On the same page, how much data each app used in the last day or 7 days, once you give "usage access" in Android's settings.
- The guard notices when the phone is carried away level and turned on the way, with the gyroscope or the compass. Carried away level in
  a straight line, it still notices nothing. The attack drill has an imitation for each.

## 0.28.0 (unreleased)

The screens that were still missing.

- Security Posture, under Threats: which protections are on, which are off, and what to do about each, for every device and for
  SENTINEL X itself. In words, without a score.
- Application Intelligence, under Programs: each running program once, with who it talks to, whether it starts by itself and whether it
  used the camera or microphone. What was installed, updated or removed stands below.
- Capability Center, under Devices: what you can still allow, and what a device can never do.
- Sensor Fusion Studio, under You: what each sensor of the phone can tell, and how the signs add up.
- Biometric Security Center, under You: what your devices report, and what no program ever gets.
- `scripts/measure.py` measures how fast it answers with 90 days of records, and whether its memory grows.

## 0.27.0 (unreleased)

Stronger locks. Update with "Update SENTINEL X" in the Start menu. The first start takes a little longer, because it encrypts what is there.

- The database of the server and the history on the computer are encrypted. A copy of those files is unreadable without its key, and
  Windows opens the key only for your account on that computer. Malware that runs as you can still read them.
- A second step at sign-in, under Settings, off at first: after the password, a code from an authenticator app on your phone.
  Eight spare codes open the door without the phone. If both are lost, `reset-password` on the computer itself turns it off.
- "Update SENTINEL X" installs a new version only if GitHub signed it, and otherwise changes nothing.
- Diagnostics tells whether the database is encrypted.

## 0.26.0 (unreleased)

What to do when something is wrong. Update with "Update SENTINEL X" in the Start menu or `bash scripts/setup.sh`.

- Emergency, under Firewall: what to do first, in order. One button cuts a computer off the internet while your home network keeps
  working, after your password, and can be undone at any time. It needs the agent to run as administrator. Another button signs out
  every other browser.
- When many files are being made unreadable, that cut is now prepared by itself and waits for your decision.
- Leak Check, under You: whether a password was stolen from some website. The password stays in the browser. Only 5 of the 40
  characters of its fingerprint go out, to Pwned Passwords, and nothing about the check is stored.
- Policy Editor, under Analyst: five rules for what may be prepared or done. One of them, off at first, blocks addresses that a threat
  database lists as malicious without asking each time. Turning it on takes your password, it stops at 10 a day, and each block can be undone.
- Integrations, under Devices: every outside service, whether it is on, and what it gets to see.

## 0.25.0 (unreleased)

A workspace for one incident, and reports in the AI's words.

- Investigation Workspace, under Threats: an incident with its evidence, what else happened on that device around then, your notes, and
  what the AI makes of it. Anything around it can be kept in the notes, and all of it saved as an evidence file.
- Under Reports, the AI can write about the last 7 or 30 days and compare them with the time before. Each statement names the records
  behind it, and those are printed below. What has no support in them is left out.
- Such a report can be saved as one file, like the other reports.

## 0.24.0 (unreleased)

The network around your laptop, and what the laptop is made of. Update with "Update SENTINEL X" in the Start menu or `bash scripts/setup.sh`.

- Traffic Inspector, under Network: data received and sent in each hour, for every device. It is not split by program, because Windows
  gives that only with a driver or administrator rights.
- DNS Intelligence, under Network: the names Windows remembers having looked up, and programs connected to those addresses now. Off until
  you turn it on. Only the newest list is kept, and turning it off deletes it.
- Network Discovery, under Network: devices on your home network. After a first day of learning, new ones ring the bell until you name them.
  Off until you turn it on, and never on a network that Windows treats as public. One empty packet to each address, no ports are tried.
- Hardware Intelligence, under Devices, and on each computer's own page: processor, memory, disks with their health, network adapters,
  Secure Boot and the security chip. Serial numbers and hardware addresses are not read.

## 0.23.0 (unreleased)

Finding your way: search, notices, live activity and diagnostics. Update with "Update SENTINEL X" in the Start menu or `bash scripts/setup.sh`.

- Search, under Analyst and in the bar that Ctrl and K opens: finds words in findings, your notes, the lists of your computers, changes,
  connections, decisions and the audit log. Nothing leaves the computer, and what you look for is not written to a log.
- A bell at the top holds what needs you: findings, decisions that wait, changes that failed, devices that fell silent and refused
  sign-ins. New ones are counted until you look. Looking does not mark a finding as dealt with.
- Live Activity, under Threats: what is recorded, as it arrives.
- Diagnostics, under Devices: whether SENTINEL X itself works, from the database and the audit log to the reports of each device. What
  could not be checked is never called fine.

## 0.22.0 (unreleased)

An encrypted vault in the phone app. Install the new app over the old one: everything it knows stays. Update the computer too, because
only then can it open a copy of the phone's vault.

- Secure Vault, on the Island: photos and documents of up to 2 GB each, encrypted on the phone with their names. It needs no laptop, sends
  nothing, and does not tell the laptop that it exists.
- It has a password of its own and a recovery code that is shown once. Without both, nobody can open it, SENTINEL X included.
- It locks when you leave its page or the app, when the screen goes dark, and after three minutes without use.
- Pictures can be looked at inside the vault, in memory only. Everything else can be taken out. Screenshots are blocked while it is open.
- "Save a copy" writes the whole vault, still encrypted, into one file. The app can bring it back, and says when a copy is missing or old.
- `sentinel-backend open-vault` also opens that file, so a broken or lost phone does not take the files with it.
- When you remove the app, Android 10 and later ask whether to keep its data.

## 0.21.0 (unreleased)

An encrypted vault for documents, on the computer. Update with "Update SENTINEL X" in the Start menu or `bash scripts/setup.sh`.
The phone app stays at 0.20.0.

- Secure Vault, under Files: drop files of up to 2 GB onto the open door. They are encrypted while they arrive, with their names, and
  nothing goes to the internet.
- It has a password of its own, and a recovery code that is shown once. Without both, nobody can open it, SENTINEL X included.
- It locks after 10 minutes without use, when you sign out, and when SENTINEL X stops. Only the browser that opened it gets in.
- The audit log and the timeline say that a file was stored, taken out or deleted, never which one.
- Damaged or shortened files are noticed and not handed out.
- `sentinel-backend backup` includes the vault, still encrypted. `sentinel-backend open-vault` opens a copy without the dashboard.
- `reset-password` no longer waits forever in a Git Bash window that cannot hide what you type.

## 0.20.0 (unreleased)

An attack drill for the phone. Install the new app over the old one: the lookout keeps what it has learned. The computer works without
an update, but only after one does its dashboard show the phone's result.

- Attack drill, under Safety and on the Island: imitates 20 attacks through apps, Wi-Fi, tracking tags and theft, and shows which
  were noticed and which got past.
- It installs nothing, sends nothing and sounds no alarm. It adds made-up attacks to a copy of what the phone knows at that moment,
  and the same rules as always judge them.
- What is switched off counts as missed, with a button that leads to the switch. So does a stranger on your Wi-Fi while the lookout is still learning.
- Six attacks get past in any case, such as a bad app from Google Play or a tag that changes its address. The drill says why.
- It ends with a real notification, and says so if Android did not show it.
- The Attack Drill page of the dashboard shows phones too.

## 0.19.0 (unreleased)

PowerShell commands that hide what they do are noticed while they run. Update the computer with "Update SENTINEL X" in the
Start menu or `bash scripts/setup.sh`. The phone app stays at 0.16.0.

- Encoded PowerShell commands are listed, with the program that started them. You get a notification only if the command
  does what malware does, such as loading something from the network and running it, or if a document started it.
- For this the agent looks at the command lines of PowerShell only, in memory. No part of a command is stored, shown or sent.
- What starts and ends between two looks, one minute apart, is still not seen.

## 0.18.0 (unreleased)

A warning for new programs that start with Windows. Update the computer with `bash scripts/setup.sh`. The phone app stays at 0.16.0.

- You are warned when something new starts with Windows from a folder any program can write to and has no valid signature.
  Until now only temporary, download and public folders, and hidden scripts, caused a warning.
- What already starts with Windows is the starting point and causes no warning. Signed programs, such as OneDrive, cause none either.
- Shortcuts in the Startup folder are followed to the program they open, so all rules look at that program. The list of changes
  may show these entries as changed once.
- The drill tries it with a program without a signature. It also shows the gap that stays: a program with a valid signature.
- "Update SENTINEL X" notices when an earlier update was interrupted, and finishes it. Before, it said that you have the
  newest version. A second update window stops instead of installing at the same time.

## 0.17.0 (unreleased)

An attack drill. Update the computer with `bash scripts/setup.sh`. The phone app stays at 0.16.0.

- `sentinel-agent drill` imitates ten attacks with harmless files, programs and startup entries of its own, and shows which
  were noticed and which were missed. The same checks and rules as always decide that.
- `drill --virus` also lets Microsoft Defender catch the official test virus.
- Attack Drill, a new room under Threats, shows the last result: what got past first, then what was noticed and what was not tried.
- Only you can start it, on the computer itself. It cleans up after itself, never touches your files and never weakens a protection.
- It also says why a real attack could pass anyway, for example because no folder of yours is watched.
- If a regular check runs during a drill, its event begins with "Drill".

## 0.16.0 (unreleased)

The phone keeps a lookout. Install the new app. The computer needs no update and stays at 0.15.0.

- The lookout goes on when the app is closed. It is off until you turn it on under Around, and always shows a notification.
- It warns you when a device joins your own Wi-Fi that was never there before. During the first day it only learns who belongs there.
- It warns you when the same tracking tag is near you in three different places within half an hour or more. "Find it" leads from
  the warning to the search. Places are told apart by the Wi-Fi networks around you, and your position is never read.
- It warns you when you join a Wi-Fi without a password or with outdated protection, and louder when that is an open copy of a
  network that has a password. It also notices when another device answers as your router.
- It says what it could not watch, for example because Bluetooth is off or battery saving held it back.

## 0.15.0 (unreleased)

One click instead of Git Bash. Update the computer with `bash scripts/setup.sh`, then run `bash scripts/icon.sh` once, at
home. Install the new app on the phone.

- An icon on the desktop and in the Start menu opens SENTINEL X, and starts it first if needed. No window stays open.
- It starts by itself when you sign in to Windows. Task Manager lists it under Startup, and `icon.sh off` undoes everything.
- "Update SENTINEL X" in the Start menu gets and installs the newest version. "Stop SENTINEL X" stops the server.
- The door for phones follows the computer's address. Before, it stayed at the address from the start, so a late or
  changed Wi-Fi connection kept phones out until the next start.
- Started by the icon, the door opens only on networks that are private in Windows, or where you ran `icon.sh`.
- The phone finds the laptop by itself when the router gave it another address. It accepts only the certificate that you
  confirmed when enrolling.
- Settings shows the address for phones, or why they cannot connect.
- Only one server runs at a time.

## 0.14.0 (unreleased)

Look back in time, and keep it on paper. Update the computer with `bash scripts/setup.sh`. The phone app stays at 0.13.0.

- Digital Forensics is a voyage: the city is now, and each device has a lane of light that leads out to sea. Pillars of
  light are findings, blue buoys changes, flags your decisions, lanterns sign-ins and other access. Drag the water, use
  the strip below it, or let it play. The list beside it has the same records in words, with search and filters.
- Fog lies where a device was silent. Where nobody knows any more, the lane is broken into dashes.
- "What else happened around then" leads there from every finding in the Threat Center.
- An evidence file with the stored records of a period. The audit log remembers its fingerprint, and "Check a saved file"
  says whether a letter was changed since.
- Reports: a security report of a day, a week, a month or three, on the screen, to print, or to save as one file. It
  opens in any browser without a network. Fixed rules write it, without AI and without a score.
- `sentinel-agent report` writes the computer's own report, without the dashboard.

## 0.13.0 (unreleased)

The phone app looks around. Install the new app. The computer needs no update and stays at 0.12.0.

- Around, the new first screen: each time you open the app it searches for Wi-Fi networks and Bluetooth devices near
  you, and shows them as lights on the sea around a lighthouse, which is your phone. Drag to turn it, tap a light.
- Possible cameras are listed first, each with the reason. The app also says why an empty list proves nothing.
- Tracking tags such as AirTag, SmartTag and Tile are pointed out. "Find it" leads you to one by its signal.
- Your own Wi-Fi: after you say that it is yours, the app asks each device on it who it is. It finds cameras, TVs, printers
  and your laptop, and warns about open Telnet and Android debugging. It never signs in or opens a video.
- Open networks, outdated protection and an open copy of a protected network's name are marked.
- The Island screen counted findings that you had not reviewed yet as "reviewed, but still true". That is corrected.
- Nothing of it is stored or sent. Android asks for the location permission, but the position is never read.

## 0.12.0 (unreleased)

A new look: SENTINEL X is an island city in 3D. Update with `bash scripts/setup.sh`, and
install the new app. The agent checks the same things as before.

- The Command Center is a city on the sea. Its landmarks lead to every part of SENTINEL X, and each of your
  devices is an island beside it, with its programs as towers, its walls as shields and its connections as boats.
- The sidebar, the top bar, the boxes and the dark blue and cyan are gone from every page. A line at the
  bottom leads to the landmarks, and "All rooms" lists every page by name.
- Something open and serious turns the evening red. An earlier moment is shown at night.
- Rewind, calm mode and sounds are round buttons on the picture.
- A computer that draws it slowly gets fewer pixels first, and then a picture that stands still. Without 3D
  in the browser, the earlier flat drawing appears. Both show the same facts.
- Phone app: the same city, which you turn with a finger. Safety, Guard, Apps, Laptop and Phone are its landmarks.
  The first screen lists what is open, who probably has the phone, and when the laptop was last reached.
- The city on the phone is a set of pictures drawn beforehand, because a cheap phone is too slow for live 3D.
  Its shield is whole, cracked or broken by what the last check found, and missing before the first check.

## 0.11.0 (unreleased)

Privacy Guard for the computer. Update with `bash scripts/setup.sh`. The app stays as it is.

- Agent: reads every minute which programs may use the camera, microphone and location, and when they last did,
  from the record Windows keeps for its own Settings pages. No administrator rights needed.
- A notification when a program uses the camera or microphone for the first time. What was in the record at the
  first look is the starting point. An update of a program does not count as a new one.
- A warning when a script tool, or a program in a temporary, download or public folder, uses them.
- "In use now" is shown only while the program that began the use still runs, because Windows writes no end after
  a crash.
- `sentinel-agent privacy` shows the same on the computer, without the dashboard.
- Dashboard: a new page, Privacy Guard. Changed permissions appear in the list of changes.
- It only reads. It never uses the camera or microphone, and does not change a permission.

## 0.10.0 (unreleased)

Ransomware early warning and file integrity for the computer. Update with `bash scripts/setup.sh`. The app stays as it is.

- Agent: watches folders you choose, and warns when about ten files in them were made unreadable within an
  hour. Off until you run `sentinel-agent watch on`, which takes Desktop, Documents and Pictures.
- It works without the dashboard, and does not wait for the other checks. The notification says what to do.
- It only warns. It never changes, moves, deletes or restores a file, and never stops a program.
- `watch add PATH --unchanging` reports every change to a file or folder. The Windows hosts file and
  PowerShell's start script are always checked that way.
- File and folder names stay on the computer. The dashboard and the AI analyst get "Documents" or
  "Folder 4" and counts. `watch report` shows the names on the computer.
- `watch test` makes and scrambles its own files in a temporary folder, to show that the warning works.
- Dashboard: a new page, Ransomware and Files.
- Commands no longer stop at a letter that Git Bash cannot show.

## 0.9.0 (unreleased)

Anti-theft for the phone. Install the new app over the old one, and update the computer with `bash scripts/setup.sh`.

- App: a new tab, Guard. It is off until you turn it on, and shows a notification as long as it is on.
- Owner presence: an estimate of how likely it is that you have the phone, from 5 to 95 of 100, with every
  sign and its points. Unlocking, a Bluetooth device you chose, and your laptop at home speak for it. Being
  carried away after a long rest, unplugging and a changed SIM card speak against it. It never proves a person.
- Guard: start it when you put the phone down. If it is moved, taken out of a pocket or unplugged, you
  have 10 seconds to unlock it before the alarm. Only unlocking ends it.
- After guarding, the app shows how much battery was used, and whether Android stopped the guard.
- A SIM card that is taken out, put in or from another operator is reported.
- Sensor test: shows which motion sensors answer, because being listed does not mean that they work.
- Dashboard: the pages Owner Presence and Anti-Theft show what the phone reported, and how old that is.
- Nothing locks or erases the phone, and its location is not recorded.

## 0.8.0 (unreleased)

The AI analyst, and the design of the master plan. Update the computer with `bash scripts/setup.sh`. The agent and the app stay as they are.

- AI Analyst: explains one event or incident, and answers questions about your devices, in plain words.
  It uses a language model that runs on your own computer through Ollama, and then nothing goes to the
  internet.
- Online AI, off until you add your own free key: Groq answers in seconds instead of minutes. Before each
  question you see exactly what will be sent, and nothing goes before you agree. Account names, device
  names, home network addresses, e-mail addresses and passwords in commands are replaced first.
- Every statement points at the records it is based on. Statements that name a file, address or number
  the records do not contain are left out and counted, and so are "it is safe", commands, and advice to
  turn protection off.
- What it recommends comes from a fixed list. It cannot change anything, approve anything or decide how
  serious an event is.
- Warns when a name in the records reads like an order to an AI.
- Models that Ollama would run on its own servers are refused.
- Says when a model was not tested with SENTINEL X, and offers Stop next to an answer that takes long.
- A record of a change names what changed, such as how a service starts. Before, it could show the same
  command twice.
- Threat Center: "Explain with AI" on events and incidents.
- Live Map: the newest AI answer in short, with what you can do and a link to its records.
- Without Ollama everything else works as before, and the page says how to set it up.
- Dashboard: the colours, fonts and spacing of the master plan on every screen.
- Command Center: replaces the Overview with a space you fly through. Your devices stand around
  SENTINEL X, each behind three walls made of its own checks. A protection that is off leaves holes in
  its wall. Fly into a device to see its programs, and into a program to see each address it is
  connected to. A panel says the same in words, with the buttons to review or block.
- Command Center: when a suspicious event arrives and nobody has touched the page for 20 seconds, the
  view flies to it. Otherwise it offers to.
- Ask bar on every page (Ctrl and K, or a slash): find a device, program, event or page by name, or ask
  "Is everything okay?", "What changed today?" or "What is talking to the internet?". Fixed rules answer
  from what your devices reported and lead to the place. Other questions can go to the AI analyst.
- Rewind: a slider under the Command Center shows which program was connected to which address at any
  moment of the last 24 hours or 3 days, and can play it. It says when nothing was reported.
- Connection history: new data behind the slider. For each computer it holds a program's name, the
  address and the time, and nothing else. It stays on this computer, is deleted after 3 days, and can be
  turned off or deleted in Settings.
- Threat replay: "Replay it step by step" on an event walks through its recorded moments: connections,
  changes shortly before, related events and your decisions. The picture shows each moment.
- Calm mode: a quiet full screen with the time. It wakes and flies there when something new needs you,
  and also ends when SENTINEL X stops answering.
- Sounds: two soft notes when something new needs you. Off until you turn them on.
- Live Map: the state in words, the protection of each device, pending approvals, recent activity, and
  the traffic and open events of the last 24 hours. It gives no score.
- Navigation: a slim rail of icons that opens when you point at it or reach it with the keyboard.
- Network Radar: a map of which program talks to which address, on the local network or the internet.
  It marks addresses that an open security event names. The table stays below it.

## 0.7.1 (unreleased)

Fixes for the computer agent and the phone. Update the computer with `bash scripts/setup.sh`.
Enrolled devices stay enrolled.

- Agent: with automatic start on, an update could leave the agent off until your next sign-in. Task
  Scheduler now starts it again within five minutes, whatever stopped it.
- Setup: starts that agent again at the end, replaces the older Task Scheduler entry, and says so if it
  could not. The old entry may need `sentinel-agent autostart on` in an administrator window once.
- Agent: keeps checking until setup has installed the new version, instead of stopping at `git pull`.
- App: a finding that you reviewed but that is still true stays visible at the top. Before, the screen
  said "Nothing found".
- App: says that it does not count itself among the apps, and whether it came from a store.
- Dashboard: the overview says "No open problems", because reviewed findings are not counted there.

## 0.7.0 (unreleased)

The Android app protects the phone by itself. Update the computer with `bash scripts/setup.sh`.
Enrolled computers stay enrolled.

- App: checks added apps, where they came from, their sensitive permissions and special access, and the
  screen lock, security patch, USB debugging and added certificates. About every 15 minutes, without a
  computer or internet.
- App: keeps findings on the phone for 90 days and shows a notification for the serious ones.
- App: "I know this" silences a finding on the phone. Verdicts from the dashboard arrive as well.
- App: says when no check ran for more than two hours, for example because of battery saving.
- App: findings made away from home are sent later, once. The list of apps never leaves the phone.
- App: new look with four tabs, in the colours of the master plan.
- Backend: `bash scripts/start.sh --phone` lets phones on the home network connect, encrypted. Only
  device reports are accepted there. The dashboard stays on the computer.
- Threat Center: shows what was checked on phones, and their rules.
- Tests: the app runs on emulated Android 9 and 10 against a real backend.

## 0.6.0 (unreleased)

The computer agent protects by itself. Update the backend and the agent together, then run
`bash scripts/setup.sh`. Enrolled computers stay enrolled.

- Agent: runs the detection rules itself, so it finds threats while the backend is off, or without
  any dashboard. It also notices when Defender's real-time protection or the firewall is off.
- Agent: keeps events and incidents on the computer for 90 days. `sentinel-agent events` shows them.
- Agent: shows a Windows notification for anything suspicious or worse. `sentinel-agent test-alert`
  shows a test.
- Agent: events wait until the backend confirms them. The same finding from both is one event.
- Agent: your verdicts reach the computer, signed by the backend, so it stays quiet about them too.
- Agent: `sentinel-agent autostart on` starts it at sign-in, without a window and without
  administrator rights. It is off by default, visible in Task Scheduler, and says so when it starts.
- Agent: a revoked computer stops reporting but keeps checking itself.
- Agent: reaches a returning backend within a minute instead of five.
- Setup: refuses to start while SENTINEL X still runs, because Windows then leaves the update half
  done, and says what to close. It also says when it is not finished and why. If the code was updated without it, the agent and the
  backend now say to run it, instead of stopping with "No module named 'sentinel_core'".
- Code: the rules are in `packages/security-core`, shared by the backend and the agent.
- Docs: the roadmap lists every section of the master plan.

## 0.5.0 (unreleased)

Approvals, policies and firewall changes. Update the backend and the agent together, then run
`bash scripts/setup.sh`.

- Firewall: shows every Windows Firewall rule. With your approval it can block an internet address,
  an incoming port or a program, undo its own blocks, and turn the firewall on. It cannot open a port,
  change other rules or turn the firewall off. Changes need the agent to run as administrator.
- Approvals: each change waits until you approve it with your password. It is then signed for one
  computer and valid for one hour.
- Policies: two optional ones prepare a request when a known malicious address is found or the
  firewall is off. None can approve anything.
- Threat Center: events offer a fitting block.
- Agent: `sentinel-agent remove-blocks` removes all SENTINEL X rules without the dashboard.
- Fixed: the form for a new block kept saying "already under way" after the block was in place, and
  long rules squeezed the last columns of the firewall list.

## 0.4.0 (unreleased)

Threat intelligence and incidents. Update the backend and the agent together, then run
`bash scripts/setup.sh`.

- Threat databases: AbuseIPDB, URLhaus and AlienVault OTX can say what they know about an internet
  address. Each is off until you add your own key. By default only addresses in security events are
  sent, and never which computer or program they belong to.
- Agent: reports what Microsoft Defender detected in the last 30 days.
- Incidents: events about the same file, address or account are joined, with a timeline and notes.
- "Known malicious" now exists. It needs a match in a threat database or a serious detection by
  Microsoft Defender.
- Fixed: the overview said "No problems" before the first checks had finished.
- Docs: record what was seen on a first Windows 10 laptop.

## 0.3.0 (unreleased)

Threat detection. Update the backend and the agent together, then run `bash scripts/setup.sh`.

- Backend: 12 fixed rules check each list a computer sends and record security events. Each event has
  a level, a reason, the evidence, what to do, and whether it was observed or inferred.
- Agent: counts sign-ins and account changes from the Windows Security log. This needs the agent to
  run as administrator. Names typed for accounts that do not exist are never sent.
- Dashboard: Threat Center lists the events, what was checked and what was not. The overview counts
  open events.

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
