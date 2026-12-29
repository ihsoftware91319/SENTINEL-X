# Threat model

**Protects:** device status and history, the ability to manage devices, and the audit record.
**Trusts:** the backend computer's operating system and the owner's account on it.

| Threat | Defence | Tested | What remains |
|---|---|---|---|
| Someone claims a fresh install first | Console token | Yes | Anyone who can see the console |
| Password guessing | Argon2id, rate limits, and a second step if you turn it on | Yes | Slow guessing without the second step |
| Somebody copies the files of the server or agent, or takes the disk | Encrypted database and history, with a key bound to the Windows account | Yes, on Linux and Windows Server | A backup lies next to its key. Malware that runs as you. |
| A false version of SENTINEL X is offered as an update | Only versions signed by GitHub are installed | Yes | A taken-over GitHub account, and the packages it installs |
| Stolen session cookie | HttpOnly, expiry, password for critical actions | Yes | Reading data until expiry |
| Malicious website targets the local server | Header, origin and host checks | Yes | A browser flaw |
| Fake device enrolls | One-time code, key possession, fingerprint shown | Yes | Someone who sees a live code. Compare the fingerprint. |
| Forged or altered agent request | Signature | Yes | Stolen device key |
| Recorded request sent again | Nonce and time window | Yes | None known |
| Eavesdropping on the LAN | TLS required, pinned certificate | Yes | Copying the wrong certificate at setup |
| Other devices at home probe the door for phones | Only signed agent requests are answered, limited enrollment attempts | Yes | Flooding it |
| Something poses as the computer when the phone looks for it | Confirmed certificate and its key, checked before anything is sent | Yes | It learns that a phone looked for port 8766 |
| Somebody takes the phone from a table or bag | The guard, with an alarm after 10 seconds without unlocking | Yes, on emulated phones | Switching it off, a known PIN, a guard stopped by battery saving |
| A hidden camera or tracking tag near you | The look around lists devices that give themselves away, with reasons | Yes, with made-up devices | Cameras without a radio or on another network, tags that copy an ordinary device |
| A hidden tag travels with you | The lookout, after three different places | Yes, with made-up tags and places | Tags with other formats, trackers with a SIM card, phones stopped by battery saving |
| A stranger joins your Wi-Fi | The lookout knows hardware addresses | Yes, on emulated phones with one router | A copied address, Android 13 and later |
| The same, seen from the computer | Network Discovery tells of devices that arrive after the first day | Yes, with made-up devices | One that was there from the start, a copied address, a sleeping or silent device |
| A fake or open Wi-Fi | The lookout compares name and protection when you join | Yes, with made-up networks, and an open one on emulated phones | A copy that knows the password |
| A spying app on the phone | Rules on origin, special access and hidden icons | Yes, on emulated phones | Apps from a store, and preinstalled ones |
| Lost or stolen device | Revoke | Yes | Data already on the device |
| Audit log edited or truncated | HMAC chain and head record | Yes | Attacker with the server key |
| Password guessing against the computer | Rule on failed sign-ins | Yes, with made-up lists | Slow guessing, and Windows not recording failures |
| Malware that starts with Windows | Rules on folders and commands, and on new entries without a valid signature | Yes, with made-up lists, and with real files and entries on Windows Server | Signed programs, a file swapped under a known entry, entries older than the first look, and up to 15 minutes delay |
| A hidden PowerShell command | A look at the commands of PowerShell once a minute | Yes, with a harmless real one on Windows Server | What ends within a minute, commands hidden in other ways, and those of other accounts without administrator rights |
| Ransomware on the computer | Warning after about ten files, on the computer itself | Yes, with made-up files, never with real ransomware | The first files, and the limits in the security model. Keep a backup that is not plugged in. |
| A protection that quietly does not work | The attack drill, which shows misses too | Yes, on Windows Server and emulated phones | Attacks it does not imitate. On the phone, a radio or sensor that hears nothing |
| A program listens or watches secretly | Notice of a first or odd use, from Windows' record | Yes, with made-up entries | Programs that bypass or erase the record, and websites inside the browser |
| Someone reads your documents on a stolen or shared computer, disk or copy | The vault: AES-256-GCM, a password of its own stretched with Argon2id and 256 MB, locks by itself | Yes | A weak password, malware while it is open or that records the keyboard, originals that were not deleted |
| Someone reads your photos and documents on your phone, or on a lost one | The vault of the app, with a password of its own. It locks when it leaves the screen | Yes, on emulated phones | As above, with 64 MB. Originals in the gallery stay readable until you delete them, also from its bin. |
| A file in the vault is changed, cut or exchanged | Every piece, its order, its end and its place are authenticated | Yes | Deleting a file, or putting back an older copy of the whole vault |
| Names of private files reach the backend or the online AI | Rules get neutral labels and counts only | Yes | Labels show that you watch, say, Documents |
| A compromised device hides or floods events | At most 500 open events per device | Yes | A device can always leave things out |
| A threat database is hostile or broken | Fixed addresses, no redirects, size limit, strict reading | Yes, with stand-ins | It can still lie about an address |
| A device makes the backend ask about many addresses | Daily limit, limited queue, public addresses only | Yes | That day's lookups are used up |
| Someone makes the backend change a computer | Password per change, only blocking changes exist | Yes | Unwanted blocks, by someone who knows the password |
| A false backend gives an agent orders | Signed changes, bound to device and time | Yes | First contact after updating an old agent |
| The backend is off, blocked or replaced by an impostor | The computer checks and alerts by itself, and keeps its queue until your backend signs for it | Yes | Threat database matches need the backend |
| A taken-over computer silences its own events | Verdicts are accepted only in the dashboard | Yes | It can still leave things out |
| A block cuts the computer off | Router, DNS, DHCP, home network and Windows files are refused | Yes | Blocking an address or program you need. Undo it. |
| Oversized or malformed input | Size limit, strict schemas | Yes | Sustained flooding from the LAN |
| A file or program name gives the AI analyst orders | Names are cleaned, answers are checked against the records, advice comes from a fixed list, no route to any action, warning on the screen | Yes, with a hostile stand-in and with two real models | A misleading but plausible sentence. The records are shown next to it. |
| The online AI gets more than the owner wants | Off without a key, exact preview, one sending per preview, private names replaced, no redirects | Yes, with a stand-in | A private detail that is not recognised and that you overlook. What Groq does with it. |
| The key of the online AI leaks | Encrypted in the database, never returned, logged or audited, sent only to Groq | Yes | Whoever can open `server.key` |
| Records leave the computer through the local AI | Loopback only, no proxy, no redirects, models on other servers refused | Yes | Ollama itself, or another program on its port, being malicious |
| Compromised dependency | Lock file for npm, audits in CI | Audited | Python versions are ranges, not locked |

**Out of scope:** an attacker with administrator rights on the backend computer, and physical
attacks on an unlocked computer.

The phone's own VPN was reviewed with 0.29.0: only names pass through it, it parses them without trust, and stopping it brings the usual
network back. Future modules need their own review before release, above all remote lock and wipe, the honeypot and any AI model outside this computer.
