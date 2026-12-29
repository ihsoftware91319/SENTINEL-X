# Security model

## In place

| Area | How |
|---|---|
| First owner | Needs a token shown only on the backend console |
| Passwords | Argon2id, 12 characters minimum |
| Sessions | Random 256-bit token, stored hashed. HttpOnly, SameSite=Strict, Secure under TLS. Idle and absolute limits. |
| Second step | Off until you turn it on. TOTP (RFC 6238), each code works once, tries are limited like passwords. The secret is encrypted with `server.key`, eight spare codes are stored hashed. |
| Files on the disk | The database and the computer's history are encrypted (SQLCipher, AES-256). Windows (DPAPI) opens the key only for your account on that computer. On Linux only file permissions protect the key. |
| Updates | `update.sh` installs a new version only if its last commit carries GitHub's signature |
| Guessing | 5 attempts per account and address in 5 minutes, 30 per address |
| Cross-site requests | Required custom header, origin check, no CORS |
| DNS rebinding | Unknown host names are rejected |
| Page injection | Content Security Policy allows only the dashboard's own scripts, by hash |
| Device identity | P-256 key generated on the device. One-time enrollment code. |
| Agent requests | Signed over method, path, time, nonce and body. Replays rejected. |
| Transport | Loopback only, unless TLS is configured. Agents pin the certificate. |
| Phones | Second listener, off until you start with `--phone` or make the icon. TLS, private addresses only, agent endpoints only. The dashboard and sign-in are not there. |
| Start without a window | Off until you make the icon. Ordinary shortcuts, normal rights. The door for phones opens only on networks that are private in Windows or that you named as home. |
| A phone that looks for its computer | Accepts only the confirmed certificate, proven in the handshake, before it sends anything |
| Critical actions | Revoke, delete and every change to a computer ask for the password again |
| Changes to a computer | Fixed list, fixed policy, one approval per change, signed, one hour, checked again by the agent |
| Checks without the backend | The agent judges, records and alerts by itself. A false or silent backend cannot stop that. |
| Watched files | Off until you choose folders on the computer itself. Read only. Names and contents stay there; the backend gets counts and neutral labels. |
| Attack drill | Started only by you on the computer. Harmless things of its own, removed again. No protection is turned off, nobody is contacted. Malware cannot hide behind its name, because such findings still alert. On the phone it works on a copy in memory and records no finding. |
| Camera, microphone and location | Only Windows' record of their use is read. Program, times and permission go to your backend, never a picture, a sound or a place. |
| Names looked up and devices at home | Two switches, off at first. The newest names only. Off deletes them. Never on a network that Windows treats as public. Names the owner gives do not reach the audit log. |
| Vault | Off until you make it. Files and names encrypted on this computer, key only in memory, for one session, 10 minutes after the last use. No name reaches the database, a log or the AI. |
| Vault on the phone | A separate one, off until you make it, in storage that only the app can read. The key is in memory only while the vault is on the screen. Screenshots are blocked. Nothing about it is reported. |
| Lock for the phone app | Off at first. Android asks for the fingerprint or the screen lock and answers yes or no. Turning it on or off asks too. It hides the app, it encrypts nothing. |
| Names that the phone looks up | Off at first, and Android asks before it starts. Questions for names are read on the phone, sent on to the server that the network names, and an answer is passed on only if it fits its question. Packets that are not understood are dropped. |
| Verdicts sent to a computer | Signed, bound to the device, older ones ignored |
| Automatic start | Off by default, visible, normal rights only |
| Audit | HMAC chain with a key kept outside the database, written in the same transaction as the action |
| Internet use | None by default. Threat databases need a key you add, and receive addresses only. The leak check sends 5 of 40 characters of a password's fingerprint, and only when you press its button. Redirects are refused, answers limited in size. |
| Automatic changes | One policy, off at first, may block an address that a threat database lists as malicious. Turning it on takes the password, it stops at 10 a day for each computer, and each block is audited and can be undone. |
| AI analyst | Optional. Runs on this computer only, gets numbered records, returns text that is checked. No tools, no commands, no route to an action. |
| Saved reports and evidence | One file without scripts that may load nothing. Its SHA-256 goes into the audit log, and a check reads the file in the browser only. |
| API keys | Encrypted with `server.key`, never shown again, never logged |
| Input | Strict schemas, unknown fields rejected, 512 KB body limit |

## Known limits

- **Encryption on the disk does not stop malware that runs as you.** It can ask Windows for the same key. It stops somebody who
  copies the files, uses another account or takes the disk out.
- **What was stored before 0.27.0 was not encrypted.** The old files are replaced, but parts of them may stay on the disk until
  Windows writes over them, and older backups stay readable. BitLocker or device encryption covers those.
- **A backup holds its key next to it,** or it could not be opened on a new computer. Keep it where only you can reach it.
- **The keys belong to your Windows account.** After Windows is installed again, only a backup can be opened.
- **The audit log detects tampering. It cannot prevent it.** Someone who can read `server.key` can
  forge entries, and someone who can write the database can restore an older copy of it.
- **A device can lie.** The signature proves which device sent a reading, not that it is true. An
  administrator-level attacker on that device controls what it reports.
- **The Windows device key uses DPAPI, not a TPM.** Malware running as you could use it.
- **Change history has blind spots.** A change made and undone between two reports is not seen. The
  first report, and the first one after switching the agent to or from administrator, only set a
  starting point.
- **Detection finds only what its rules describe.** Fixed rules look at names, folders, commands,
  ports and sign-in counts. They do not search files for malware, and check signatures only of
  new programs that start with Windows. No event does not mean no malware, so keep Defender on.
- **The ransomware warning comes after the first files are damaged, and stops nothing.** It notices known
  kinds of files that turn into noise. It misses ransomware that leaves the start of each file intact, damages
  fewer than ten files an hour, writes its output as text, only deletes files, or works outside the folders you chose. It
  does not see which program did it, nor what happened while the agent was not running.
- **Privacy Guard knows what Windows recorded, not more.** Windows keeps only the latest use of each program. A
  program with its own driver may stay out of the record, and one that runs as you can erase its entry. A website shows up
  as the browser. Only the account the agent runs in is read.
- **The names of affected and kept files are stored on the computer,** encrypted, in the agent's folder. The names of
  affected files go after 90 days, or when 2,000 newer ones exist.
- **Files that exist only in the cloud are not opened,** because that would download them, so they are not judged.
- **Sign-ins are checked only when the agent runs as administrator.** Windows may also be set not to
  record failed sign-ins. The Threat Center says so when either applies.
- **Security events are not chained like the audit log.** Someone who can write the database can
  remove one. Your verdicts are in the audit log.
- **Masking of secrets in commands is a best effort.** It covers names such as `password`, `token`
  and `api-key`, not a bare secret without a name.
- **The agent runs from a folder you can write to.** Malware running as you could change the agent
  itself, and with it get administrator rights the next time you start it as administrator. The
  signature does not protect against that. Automatic start therefore never uses those rights.
- **Malware running as you can stop the agent,** turn automatic start off or edit its history. It
  cannot remove events the backend already has.
- **Automatic start begins when you sign in,** not when Windows starts, and checks no sign-ins,
  because reading them needs an administrator.
- **A notification can be missed.** Do Not Disturb hides it, and it may appear on the lock screen.
  Merely unusual findings are recorded without one.
- **The history on the computer** is encrypted like the backend's database. It holds what the rules found, not the lists.
- **An agent updated from before 0.5.0 trusts the first server key it receives.** New enrollments get
  the key together with the one-time code.
- **A block stops an address, port or program, not an attacker.** Malware can use another address or
  file name. A program that updates into another folder is no longer covered.
- **Cutting off the internet leaves your home network open,** so that you can still use SENTINEL X. A harmful program could still
  reach other devices at home, or send something out through one that has internet. It also does not stop the program.
- **An automatic block is only as good as the threat database.** A wrong entry blocks a harmless website until you undo it.
- **The leak check knows only leaks that became public** and that Pwned Passwords collected.
- **Blocks stay when you revoke or delete a device.** Undo them first, or run
  `sentinel-agent remove-blocks` on that computer as administrator.
- **The phone app judges by origin and access, not by content.** It does not scan files or look inside
  apps. Malware from a store, or one that came with the phone, is not found. Keep Play Protect on.
- **A preinstalled app that may install others silently counts as a store.** That is how the maker's own
  store is recognised, and a preinstalled file sharing app with the same right would count too.
- **Android or the phone's maker may stop the background checks.** The app then shows the gap at the next
  check. Force-stopping the app ends the checks until you open it.
- **Apps in a work profile or second space are not seen.**
- **The phone's history is in the app's private storage** and not encrypted by the app itself. Backups
  leave it out.
- **Anti-theft is an alarm, not a lock.** Whoever switches the phone off or knows the PIN gets past it. The
  estimate of who has the phone is a sum of signs with points chosen by us, not measured.
- **The look around misses cameras and can be fooled.** A camera that records to a card, uses mobile data, is off or is on
  another network stays invisible. Names, makers and types are what devices claim, and any device can lie.
- **The lookout can be evaded.** Whoever copies the hardware address of a known device is not new. A tag that changes its address
  often, or that uses an unknown format, is not recognised. During the first day new devices are learned without a warning, so
  look through the list once. "Three places" and "30 minutes" were chosen by us, not measured.
- **The app trusts your word that a Wi-Fi is yours.** It remembers the transmitter and the name, which somebody could
  imitate. It would then ask the devices on that network the same harmless questions.
- **A home network is known by its name in Windows.** Somebody could give another network the same name. The door for phones
  would then open there, and still answer only signed requests.
- **The setup token needs a window.** Without an owner account, a start by the icon is refused, so the token never lands in
  a file.
- **Rate limits reset** when the backend restarts.
- **The second step does not stop a page that asks you for the code** and uses it at once, or malware on this computer. Whoever can run
  programs as you can also turn it off, with `reset-password`.
- **A signed update proves that GitHub made the merge,** not that the change is good. Somebody who took over the GitHub account could
  still publish one. `git pull` by hand checks nothing, and the packages that setup installs have no signature of their own.
- **Viewer role** is enforced by the API, but there is no screen to add viewers.

- **The AI analyst can be wrong.** The checks catch invented names, addresses and numbers, false
  reassurance and dangerous advice. They do not understand meaning, so a wrong conclusion made of right
  words can pass. Read the records next to it.
- **The checks know English only.** The model is told to answer in English.
- **The online AI, if you turn it on, gets the records of each question you send.** Groq then knows
  program names, file names, public addresses, versions and what is weak on your devices, and your home's
  internet address. Private names are replaced by patterns and by the names SENTINEL X knows, which cannot
  find everything: a surname in a file name stays, for example. Read the preview before you send.
- **Groq's promises are its own.** That it does not train on requests, and how long it keeps them, cannot
  be checked from here.
- **Any program on this computer could pose as Ollama** by taking its port. It would then see the records
  that you ask about, as any program running as you can already read the database.
- **Answers quote records** and are kept for 30 days, the last 50 at most. Deleting a device deletes the
  answers that quote it. The audit log notes that you asked, not what.
- **Threat databases learn what you ask.** With "every internet address" turned on, a service can see
  much of where your computers connect. The default sends only addresses from security events. Each
  service also sees your home's own internet address.
- **A listing can be wrong.** Addresses are reused and shared. An address that is not listed is not
  proven safe either, and addresses found while a service is paused may not be checked.
- **Incidents are an inference.** Sharing a file, address or account suggests that events are related.
  It does not prove it.
- **Reports and evidence files are not encrypted** and name programs, accounts and addresses. Once saved, they are ordinary
  files. The fingerprint shows a later change. It does not show who made it, and it is no legal proof.
- **A computer's own report has no fingerprint in the audit log,** because it is written without the dashboard.
- **The vault cannot be opened without its password or code.** There is no back door, so losing both loses the files.
- **An open vault is open to malware that runs as you.** It could read the key from memory, or the password from the keyboard. Python
  cannot promise to wipe a key from memory, and Windows may write memory to its page file or hibernation file. BitLocker covers those.
- **The vault shows how many files it has, their rough sizes and when they were stored.** It does not notice a deleted file, or an older
  copy put in its place.
- **Changing the vault password does not change older copies.** They still open with the old password or code.
- **Originals and downloads are ordinary files.** SENTINEL X does not delete them, and a deleted file can often be restored.
- **A guess at the phone's vault costs less than at the laptop's:** 64 MB of memory instead of 256, the value that RFC 9106 names for
  devices with little memory. A longer password makes up for it.
- **Anyone who can use the unlocked phone can delete its vault,** or remove the app. Only a saved copy helps against that.
- **An app that controls the screen or is the keyboard can read along** while the phone's vault is open. The check of the apps points such
  apps out, but only those that did not come from a store.
- **Ransomware can destroy the vault like any other file.** Keep a copy on a drive that is not plugged in.
- **A backup holds `server.key` next to the database,** so whoever has it can read the API keys.

## Never collected

The list of apps on a phone stays there. Only an app that a rule points out is sent, by name.

With "What your apps talk to" on, the phone stores which names were looked up, how often and when, for 3 days, and deletes it when you
say so. That tells a lot about you, so it is in storage only the app can read, is in no backup, and your computer learns only whether
it is on. The amounts of data are read from Android when you open the page, and not stored.

With anti-theft on, the phone keeps only the latest time of each sign, such as the last unlock, and no history
of them. The estimate goes to your computer with each report, which keeps the newest one. The phone's
location is never read, and the SIM's number is not read.

What the look around finds is kept in the phone's memory until the app closes. It is not stored, not compared with earlier
scans and not sent to your computer. Only which Wi-Fi you called yours is stored, on the phone. Devices nearby are listened to,
never connected to. On your own Wi-Fi, the app asks who is there with the usual searches of phones and TVs, tries twelve doors
of each device, and greets a video server without a password. It opens no picture.

The lookout, if you turn it on, has to remember. It stores on the phone the name, hardware address and times of each device on your
own Wi-Fi, for 180 days after it was last seen; tags that were near, for a day; and places, for a day, as scrambled codes of
the Wi-Fi transmitters there, which cannot be turned into a position without the key on the phone. Of the network you are on it keeps the name, of earlier ones only a scrambled name. To count
who is on your Wi-Fi it sends one empty message to each address, and asks new devices who they are. Turning it off deletes all
of it. Your computer gets only the warnings, each with the name and address of the device, tag or Wi-Fi.

Of watched files, the first 4 KB of those that changed are read on the computer to see whether they turned into
noise, and files you keep unchanged are read whole to compare them. Neither content nor names are sent.

Command lines of running programs are not collected. The agent looks at those of PowerShell once a minute, in memory, to see whether a
command was made unreadable and does what malware does. It keeps and sends the answer and the program that started it, never the command.

Fingerprint or face data, passwords from other apps, message or web content, keystrokes. Encrypted
traffic is not decrypted.

The name typed in a failed sign-in is not sent when no such account exists, because people type
passwords there by accident. Email addresses used as account names are shortened.

Which program of a computer was connected to which address, and when, is kept for 3 days for the slider
in the Command Center. That shows roughly which services were used, though not pages or content. It
stays in this database, and you can turn it off or delete it in Settings. Phones send no connections.
Two other places hold addresses. A connection that matches a detection rule leaves up to 20 addresses in its
event, for 90 days after it was last seen. Answers from threat databases are kept for 7 days with the
address they are about.
