# Architecture

Solid boxes exist. Dashed boxes are planned.

```mermaid
flowchart LR
  subgraph PC[Your computer]
    B[FastAPI backend] --- DB[(SQLite)]
    D[Dashboard, static files] -. served by .- B
    O[Ollama, optional]
    R[Detection rules]
    G[Rules, history and alerts of its own]
    E[Policy and approvals]
  end
  Browser -- HTTPS or loopback, session cookie --> B
  B -- WebSocket: what changed --> Browser
  G --- W
  W[Windows / Linux agent] -- signed requests --> B
  A[Android app] -- signed requests, TLS on the home network --> B
  P[Rules, history and alerts of its own] --- A
  Q[Wearable adapter]:::plan --- A
  R --- B
  E --- B
  B -- chosen records --> O
  O -- text, checked before it is shown --> B
  B -. only with your key, addresses only .-> T[Threat databases on the internet]
  B -. only with your key, after you saw and sent it .-> N[Online AI, Groq]
  classDef plan stroke-dasharray: 5 5
```

## Decisions

| Decision | Reason |
|---|---|
| Dashboard is a static export served by the backend | One process and one origin on a 16 GB laptop. No CORS. |
| Agents push, the backend never connects to a device | No listening port on devices. Works behind NAT. |
| Device keys are ECDSA P-256 | Supported by hardware keystores on every Android version targeted, unlike Ed25519 |
| Every agent request is signed, as well as using TLS | Identity does not depend on a shared secret, and a revoked key stops at once |
| Capability and build state are separate facts | "Your laptop can do this" and "we have built this" must never be confused |
| Phones show the certificate fingerprint and you confirm it | Safer than ignoring warnings and simpler than installing a certificate on the phone |
| Phones are expected every 15 minutes, computers every 30 seconds | The shortest background period Android allows |
| Missing readings are null | Zero would be a false measurement |
| No overall security score yet | With no detection engine, any number would be invented |
| The WebSocket carries topics, not data | Every read goes through the same authorised endpoints |
| SQLite writers take the lock at the start | A read upgraded to a write can fail regardless of timeout |

## Enrollment and reporting

```mermaid
sequenceDiagram
  actor Owner
  participant D as Dashboard
  participant B as Backend
  participant A as Agent
  Owner->>D: Enroll a device
  D->>B: Create code
  B-->>D: One-time code, 10 minutes
  Owner->>A: enroll --code
  A->>A: Generate key pair
  A->>B: Public key + code, signed with the new key
  B->>B: Check code, check signature, audit
  B-->>A: Device id
  loop every 30 s
    A->>B: Signed heartbeat
    B-->>D: "devices" changed
  end
```

## Device adapter contract

Any agent, in any language, must:

1. Generate a P-256 key on the device and never export it.
2. Sign `SENTINELX-V1 \n device id \n METHOD \n path \n unix time \n nonce \n sha256(body)` with
   ECDSA-SHA256, DER encoded, sent as base64. The device id is `enroll` during enrollment.
3. Report each capability with one of the eight statuses and a plain explanation. A check that
   could not run is `NOT_TESTED`, never `AVAILABLE`.
4. Send `null` for anything it cannot measure.
5. Stop reporting when told `device_revoked`. Local checks go on.
6. Accept verdicts only from its own backend, and forget a queued event only after such an answer. The
   signature proves that without TLS. With a pinned certificate, as on Android, TLS proves it.

`backend/tests/test_agent_contract.py` runs the real agent against the real backend.

## Detection

When a list arrives, `sentinel_core/rules.py` checks it and `services/detection.py` stores the findings in
the same transaction. Rules are plain functions with no database, network or shell access.

| Decision | Reason |
|---|---|
| Rules read whole lists, not only changes | Malware may be older than the agent |
| The same finding is one event, seen again | A task that runs every minute must not bury the rest |
| "Expected" silences repeats, "dealt with" does not | One means it is fine, the other that it should be gone |
| Rules about behaviour say suspicious or unusual, never malicious | They cannot prove intent. That level needs a match in a threat database or a serious detection by Microsoft Defender. |
| An address is never a reason by itself | Neither its country nor being unfamiliar says anything about intent |
| The screen lists what was not checked | An empty list would otherwise read as safe |

To add a rule, write one function with `@rule` and add cases to `backend/tests/test_detection.py`,
including ordinary software it must not report.

## A computer that protects itself

The agent runs the same rules on the same lists before it sends them. `guard.py` checks and alerts,
`history.py` keeps events and incidents in SQLite, and `runner.py` reports when there is a backend.

```mermaid
flowchart LR
  L[Lists and protection state] --> R[Rules from security-core]
  R --> H[(history.db)]
  H --> N[Windows notification]
  H -- events not confirmed yet --> B[Backend]
  L -- newest list of each kind --> B
  B -- signed verdicts --> H
```

| Decision | Reason |
|---|---|
| One package holds the rules | Two copies would drift apart and find different things |
| Checks come before sending and never wait for it | A backend that is slow, off or replaced by something else must not weaken them |
| Both sides compute the same fingerprint | The same finding from both is one event, and sending twice changes nothing |
| Incidents are not sent | Both sides join the same events in the same way, so there is nothing to merge |
| Events go up, verdicts come down, never the other way | No conflicts to solve, and a taken-over computer cannot silence an event in the dashboard |
| Missed lists and readings are not sent later | The newest list replaces older ones. A gap in the chart is the truth. |
| Threat database matches stay in the backend | It alone holds your keys and contacts the internet |
| Automatic start has no administrator rights | The program files can be changed by any of your programs, so malware could use such a task to gain full control |
| A window takes over from the background | Two agents would report everything twice, and administrator checks need a window |

## Watching files

`files.py` compares a folder with its last state and decides whether a changed file still looks like a file.
`watch.py` holds the owner's choice, the files that should stay the same, and a thread that repeats the look.

| Decision | Reason |
|---|---|
| Compare names, sizes and times instead of listening for events | Windows drops events under load, which is when ransomware runs. A look at 90,000 files took 0.2 s on a Linux server. |
| Wait 30 times as long as a look took, 10 s to 5 min | The cost stays near 3% of one processor core, however many files there are |
| Only a file of a known kind that turned into noise counts | Unzipping, git, npm and copying create or change thousands of files, but these stay readable |
| A new file is read only where a known one vanished | So a large installation is not read at all |
| Its own thread, history connection and alert | The other checks can take a minute |
| The rules get "Folder 4", never a path | What a rule says reaches the dashboard and, if you use it, the online AI |
| Folders are chosen on the computer, not in the dashboard | The backend would have to learn the names, and could turn the watch off |
| No decoy files | They would clutter your folders, and the rule needs few files anyway |
| It never stops a program or changes a file | It cannot tell which program did it, and a wrong guess would lose your work |

## New programs that start with Windows

`newcomers.py` remembers which commands started with Windows before, and looks at the files of new ones.

| Decision | Reason |
|---|---|
| The first list is the starting point | Warnings about everything that is already there would teach you to ignore them |
| Tasks have a second starting point when the agent first runs as administrator | It then sees tasks of other accounts, which are not new |
| No warning for a valid signature | OneDrive, Discord and many others start from a folder in your account |
| A known command stays known, also in another version folder | Programs renew their entries with every update |
| The agent looks, not the backend | Only the computer itself can read a file and its signature |
| A file on another computer is never opened | Asking for it would sign in there |

## Hidden PowerShell commands

`shells.py` looks at running PowerShell and says whether its command was encoded, and what in it is typical of malware.

| Decision | Reason |
|---|---|
| Only PowerShell, only in memory, only the answer is kept | Command lines often hold passwords |
| Encoded alone is listed without a notification | Ordinary programs encode commands too, to avoid trouble with special characters |
| A harmless one counts once per program that starts it | Marking that program as expected then ends it, but never hides a command that looks harmful |
| Commands that are not encoded are not judged | People and installers often type "download this and run it" |

## Attack drill

`drill.py` makes the imitations, reads them with the regular collectors and judges them with the regular rules.

| Decision | Reason |
|---|---|
| The result is what the rules said, never what was expected | A rule that breaks must show as a miss |
| Started only by a command on the computer | A backend that can start programs on a computer is a danger |
| It judges by itself instead of waiting for the running agent | That could take 15 minutes for startup entries. The result names the regular pace. |
| Findings about its things keep their level and get "Drill" in front | Hiding them would give malware a name to hide behind |
| The result is sent as the capability `agent.drill` | Only the last drill counts, so no table is needed |
| No open port, wrong password, camera use or switched off protection | Imitating these would be the real thing. The result lists them as not tried. |

On the phone, `Drill.kt` adds each attack to a copy of the real app list, the lookout's memory and the SIM state, and hands it to the
regular rules.

| Decision | Reason |
|---|---|
| Made-up readings instead of made-up apps, networks and tags | Android installs nothing without a dialog, and a phone cannot hear its own tag |
| The real memory of the lookout is used, as a copy | A lookout that still learns must show as a gap, and the drill must not teach it anything |
| A sense that is off is a miss, not "not tried" | A real attack would pass at that moment |
| Known gaps name no switch, also while something is off | Turning it on would not close them |
| The last step is a real notification | Whether a warning reaches the screen is part of the protection |

## Vault

`services/vault.py` in the backend knows nothing of HTTP or the database, so `open-vault` works on a bare copy.

| File | Content |
|---|---|
| `vault.json` | The random master key, encrypted twice with AES-256-GCM: under the password and under the recovery code. Each is stretched with Argon2id (3 rounds, 256 MB, 4 lanes) and its own salt. The associated data is `<vault id>:password` or `:recovery`. |
| `<id>.sealed` | `SXVAULT1`, a 12-byte nonce, and a description of 4096 bytes plus tag, encrypted with the master key and bound to the id. It holds the name, size, time and a random key for this file. Then the content in pieces of 1 MB plus tag, encrypted with that key. The nonce is the number of the piece in 11 bytes and a byte that is 1 for the last. |

| Decision | Reason |
|---|---|
| A password of its own, unlike the sign-in | The sign-in can be reset on the computer. This one must not be. |
| Each file describes itself | A damaged list would lose every file. This way damage stays with one. |
| Encrypted in the backend, not in the browser | It is the same computer, and a browser cannot do Argon2 or stream large files |
| The file's name travels in a header | Addresses of requests are written to the server's log |
| A download is never shown in the dashboard | A web page from the vault could otherwise act as you |
| Nothing deletes the original | A mistake would be final, and a browser may not do it |
| Losing both secrets sets the vault aside | The paper may turn up again |

The phone has a vault of its own in `Vault.kt`, in the same format with one difference: `format` is 2, and `argon2` names the cost, which is
64 MB, 3 rounds and 4 lanes. An app may not use 256 MB on every phone. `open-vault` reads both formats and refuses costs that no phone uses.

| Decision about the phone | Reason |
|---|---|
| Not synchronized with the laptop's vault | Each device must work alone, and what is not sent cannot leak |
| The same format as the laptop | A copy can be read when the phone is gone |
| Locked as soon as it leaves the screen | A phone is handed around. Only choosing a file in Android's own window keeps it open, for up to three minutes. |
| Argon2 from Bouncy Castle, all other encryption from Android | Android has no Argon2 |
| Deleting a vault whose secrets are lost, instead of setting it aside | Nobody could reach it in the app's storage. The page offers a copy first. |

## Privacy Guard

`privacy.py` reads the registry key `CapabilityAccessManager\ConsentStore`, for the computer and for the account.

| Decision | Reason |
|---|---|
| Read Windows' record instead of watching devices | Watching would need a driver or administrator rights |
| A use without an end counts only while its program runs | Windows writes no end after a crash, and "in use" would stay forever |
| Folders with a version number count as one | Many programs move to a new folder with each update |
| The agent remembers which programs it has seen, in `history.db` | "For the first time" must also work without the backend |
| Uses older than 30 days make no event | Windows keeps them for years, and purged events would come back |
| Location makes no first-use event | Many parts of Windows ask for it |
| It does not switch a permission off | Changes need an approval and an undo, and Windows has its own page for it |

## A phone that protects itself

The Android app has the same parts: `Apps.kt` reads, `Rules.kt` judges, `History.kt` keeps events in
Room and is the queue, `Guard.kt` alerts, and `Reporter.kt` sends when it can. For anti-theft, `Motion.kt` and `Presence.kt`
decide without any Android calls, and `Watch.kt` feeds them.

| Decision | Reason |
|---|---|
| Phone rules live in the app only | The backend never gets the list of apps, so it has nothing to judge |
| The list of apps stays on the phone | It says much about a person. A finding is enough. |
| Where an app came from matters more than its permissions | Many good apps need much access. Malware rarely comes from a store. |
| The first check only sets a starting point | Otherwise every app would be "new" |
| Apps that came with the phone are not judged | They cannot be removed, and the maker gave them their rights |
| "I know this" stays on the phone | The dashboard must not lose an event because of a tap on a phone that someone else may hold |
| WorkManager every 15 minutes, no permanent service | The shortest period Android allows without a permanent notification |
| The anti-theft watch is a service with a permanent notification, off by default | Android gives sensors to nothing else, and it can never run in secret |
| Only unlocking ends the guard | Android has then checked the fingerprint or PIN, so the app needs no second check |
| Movement is judged by which way is down | Knocks and vibration are short or go back and forth. A turn stays. |
| A sum of points with every part shown, between 5 and 95 | It can be read and doubted. Signals from a pocket cannot prove a person. |
| Nothing locks, erases or alerts because of the estimate | A lost watch or a long walk would lock the owner out |
| The dashboard cannot start or stop the guard | Whoever has the laptop must not be able to silence the phone |
| Gaps of more than two hours are shown | Makers stop background apps to save power. Silence would read as safe. |

`phone.py` in the backend opens a second listener for phones. It has its own certificate, accepts only
private addresses and serves only `/api/v1/agent/`. Turning the whole backend to the network would have
exposed the dashboard's sign-in to every device at home.

## Without a window

`desktop.py` makes the shortcuts and starts the server. `running.py` holds a lock, so that only one server runs, and tells
the others where it answers.

| Decision | Reason |
|---|---|
| Shortcuts, not a Windows service or scheduled task | They need no administrator, and you can see and delete them |
| The server is stopped through a file | Windows cannot send Ctrl+C to a program without a window |
| The icon starts `python.exe`, not `pythonw.exe` | Windows Firewall allows each program by itself, and that one was allowed already |
| The door checks the address every ten seconds | At sign-in the Wi-Fi often comes later, and a router can give another address |
| The phone searches, the computer does not announce itself | Nothing new listens, and an announcement would tell every network that SENTINEL X is there |

## Threat databases and incidents

`services/intel.py` and the optional online AI in `services/online.py` are the only code that connects to
the internet. `intel.py` looks addresses up in the
background and stores the answers. The rule `intel.listed` then reads those answers like any other
input, so rules still have no network access.

| Decision | Reason |
|---|---|
| Off until you add a key, then only addresses in events | Sending every address reveals where you go online |
| OTX never makes an address malicious | Anyone can publish there, and harmless addresses appear in many reports |
| A failed or unreadable answer is a problem, not "not listed" | Silence would read as safe |
| Events are joined by file, address or account, never by time | A first report delivers everything at once, so time would join unrelated things |
| Only unusual events do not make an incident | They are common, and joining them would raise false alarms |
| An incident is open while one of its events is | One state cannot contradict the other |

## Changing a computer

```mermaid
sequenceDiagram
  actor Owner
  participant B as Backend
  participant A as Agent (administrator)
  Owner->>B: Ask for a change, or a policy suggests one
  B->>B: Fixed rules: allowed at all?
  Owner->>B: Approve with password
  A->>B: Heartbeat
  B-->>A: Something is waiting
  A->>B: Collect
  B-->>A: The change, signed for this device, valid one hour
  A->>A: Check signature, time and its own rules
  A->>A: Change Windows Firewall and read it back
  A->>B: Result
```

`services/policy.py` decides what is allowed, `services/actions.py` keeps the requests, and the
agent's `firewall.py` is the only code that changes a computer.

| Decision | Reason |
|---|---|
| A short list of changes, no command field | A stolen session or a wrong rule cannot do more than the list |
| Only block, undo own blocks, or turn on | No approval, however mistaken, can open the computer up |
| The agent checks again with stricter rules | It knows its DNS server and real file paths, and need not trust the backend |
| Changes are signed with the server's key | Another program that takes over the backend's port cannot give orders |
| Undo needs approval too | Taking a block back lowers protection |
| Carrying out twice equals once | An answer can be lost, so an approved change is offered again until answered |
| Home network addresses cannot be blocked | Blocking the router would cut the computer off |
| Cutting off the internet spares the home network | The phone and the undo button must still reach the backend |
| It is refused when the backend is on the internet | Nobody could undo it from the dashboard |
| One policy may approve, for single listed addresses only | The master plan allows reversible blocks that the owner configured. Everything larger still asks |
| A policy never repeats what was declined | Asking again and again teaches people to click yes |

To add a change, extend `ActionKind`, `policy.py`, the `Change` schema and the agent's `apply`.

## The AI analyst

```mermaid
flowchart LR
  DB[(Stored records)] --> E[evidence.py: choose, clean, number]
  E --> O[Ollama on this computer]
  E --> X[redact.py: replace private names]
  X --> V{You read it and send it}
  V --> N[Groq, online.py]
  N -- JSON --> C
  O -- JSON --> C[analyst.py: check every statement]
  E --> C
  C --> S[(Answer with its records)]
```

`services/evidence.py` picks at most 30 records and 9,000 characters, the most serious first, and counts
what it left out. `services/analyst.py` asks the model, checks the answer and stores it as text.

| Decision | Reason |
|---|---|
| No code acts on an answer | A model can be steered by a file name, so nothing may depend on it |
| Recommendations are names from a fixed list, with words written here | Advice in the model's own words could be an attacker's |
| Each statement must point at records, and names, addresses and numbers must be in them | Small models invent details. A blunt check that sometimes drops a true statement is better than a false one. |
| "It is safe" and "you are hacked" are dropped | Records cannot prove either. Only a database match or Defender may say malicious. |
| The rule's level is shown, never the model's opinion of it | One place decides how serious something is |
| Records are cleaned of control characters and of the marks models use themselves | Otherwise a name could end its record and speak as the system |
| What could not be checked is listed by the backend | The model might forget it |
| Ollama models on other servers are refused, and only a loopback address is accepted | What is called private must stay on the computer |
| The answer keeps a copy of its records | They can change or expire, and the answer must stay checkable |
| One answer at a time, without a thinking phase | It takes the whole processor of a laptop |

The online AI, added because a laptop needs minutes for an answer:

| Decision | Reason |
|---|---|
| Two requests: a preview, then sending that preview by its token | The server cannot send what the owner has not been shown. The stored bytes are sent, not built again. |
| A preview works once and for 10 minutes, and is held in memory | No old question can go out later |
| Nothing switches to it by itself, for example after a failure of Ollama, without that preview | Sending is the owner's choice each time |
| Names become placeholders such as `user-A`, and the answer gets them back here | The AI needs to know that it is the same account, not whose |
| The answer is checked against the records as sent | The same rules as for a local model |
| Groq | It has a free plan and its terms forbid training on what is sent. Google's free plan uses what is sent to improve its products and lets people read it. |
| Plain HTTP requests without the company's library | One dependency less, and exactly what is sent can be shown |

## Finding your way

`services/search.py`, `services/notices.py` and `services/diagnostics.py` read what other modules stored. Only the moment you last
opened the notices is kept.

| Decision | Reason |
|---|---|
| The words of a search travel in the body, and in the page address behind `#` | Addresses of requests are written to the server's log |
| A search reads the newest 5,000 records of a kind | It stays quick without a second copy of private data in an index |
| A notice comes from a record and goes away with it | A list of its own could disagree with the Threat Center |
| Seeing a notice is not a verdict on the finding | Opening a menu must not hide a threat |
| A diagnostic that breaks says "cannot say" | One broken check must not hide the others, or look fine |

## The network around the computer

| Decision | Reason |
|---|---|
| Names and home devices are off until the owner turns them on | They say which sites somebody visits and who is at home |
| The backend tells the agent which private lists are wanted, and throws away others | An old or altered agent cannot bring in what the owner refused |
| Off deletes the list | Otherwise the switch would only hide it |
| Nobody is asked on a network that Windows treats as public | Such a network belongs to somebody else |
| One empty packet to each of at most 254 addresses, no ports | It is enough for the system to learn hardware addresses, and it opens nothing |
| A first day of learning | Many devices sleep, so one look would call half the home new. Somebody who was there from the start is not noticed, which the page says |
| Data used is shown by device and hour | Windows gives numbers per program only with a driver or administrator rights. A guess would be a made-up number |
| Data that moved while no report came is in the total only | Its hour is not known |
| No serial numbers or own hardware addresses | They identify the computer and help nobody here |

## Looking back

`backend/services/timeline.py` reads four tables that existed before: findings, changes, the audit log and the times of reports. It
stores nothing of its own, so the timeline cannot disagree with the other pages.

| Decision | Reason |
|---|---|
| One renderer, `sentinel_core/report.py`, for the dashboard and the agent | Both reports look and speak alike, and the agent needs no server |
| The report is one HTML file with its fonts inside and a policy that forbids scripts and every request | It opens without a network and without SENTINEL X, and a program's name cannot run anything |
| The dashboard shows that same file in a frame without scripts | What is saved and printed is what was seen |
| Fixed sentences, no AI | A report that is kept as evidence must not contain guesses |
| The audit log holds the SHA-256 of each saved file, not the file | A change is noticed later without keeping a copy |
| A silence is reported as a silence | A computer that is off looks the same as one that was silenced |

## Stronger locks

| Decision | Reason |
|---|---|
| SQLCipher for whole files, not encrypted columns | Search and rules keep working on ordinary SQL, and no column can be forgotten |
| The key is protected by Windows for the account, without a question at start | The agent and server start by themselves. A password at each start would end that. |
| The server refuses to start when it cannot open its key | A new, empty database would hide that the records are out of reach |
| The agent starts a new history when it cannot open its key, and keeps the old one aside | Checking the computer matters more than the past |
| An authenticator app, not a text message | Works without a service, a phone number or a network |
| `reset-password` turns the second step off | Whoever runs programs on the computer owns the data anyway, and a lost phone must not lock the owner out |
| GitHub's signature on the merge, not a key of our own | There is no safe place for a private key of the project. Rejected: a key in the repository's secrets, which anybody with the account could use too |

## Planned boundaries

- **Other engines** read stored events and write findings. They have no network or shell access.
- **Wearables** implement `connected`, `battery` and `notify`, each with a capability status. Owner
  presence reads that interface, never a brand.
