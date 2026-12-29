"""Single source for the feature inventory. Writes the backend catalogue and docs/FEATURE_MATRIX.md.

Edit the tables below, then run:  python scripts/build_catalog.py
"""

import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]

CLASSES = {
    "NOW": "Implement now",
    "LIMITED": "Implement with limitations",
    "ADAPTER": "Build adapter for future hardware",
    "VENDOR": "Await manufacturer integration",
    "NOT_POSSIBLE": "Not possible under current permissions",
}
STATES = {"WORKING": "Working", "PARTIAL": "Partly working", "PLANNED": "Not built yet"}

MODULES = [
    (
        "overview",
        "Command Center",
        "Your devices, their protection and their connections as islands, or ask.",
    ),
    ("devices", "Capability Center", "What each enrolled device is and can do."),
    ("android", "Android Security", "Security posture of enrolled Android phones."),
    ("windows", "Windows Security", "Processes, services, startup and Defender state."),
    ("network", "Network Radar", "Live connections, attribution and discovery."),
    (
        "threats",
        "Threat Center",
        "What the detection rules found, why it matters and what to do.",
    ),
    (
        "biometric",
        "Biometric Security Center",
        "Fingerprint and face, handled by the device alone.",
    ),
    (
        "sensors",
        "Sensor Fusion Studio",
        "What the sensors can tell, and what they add up to.",
    ),
    (
        "presence",
        "Owner Presence",
        "An estimate, never proof, that the owner has the device.",
    ),
    ("wearable", "Smartwatch Integration", "Qube companion and wearable adapters."),
    (
        "antitheft",
        "Anti-Theft",
        "An alarm when your guarded phone is moved, and SIM changes.",
    ),
    (
        "apps",
        "Application Intelligence",
        "What runs, connects, starts by itself and changes.",
    ),
    ("firewall", "Firewall", "Windows Defender Firewall rules with approval."),
    (
        "files",
        "Ransomware and Files",
        "Warns when files in folders you choose are made unreadable, or change when they should not.",
    ),
    (
        "privacy",
        "Privacy Guard",
        "Which programs may use the camera, microphone and location, and when they last did.",
    ),
    (
        "drill",
        "Attack Drill",
        "Harmless imitations of attacks, to see what is noticed and what is missed.",
    ),
    ("forensics", "Digital Forensics", "What happened, when, and the evidence for it."),
    (
        "vault",
        "Secure Vault",
        "An encrypted place for documents that nobody else should read.",
    ),
    ("analyst", "AI Analyst", "Local-first explanation of recorded evidence."),
    ("automation", "Automation Center", "Policies, approvals and actions."),
    ("reports", "Reports", "A security report to read, print or keep."),
    ("manager", "Device Manager", "Enroll, rename, revoke and delete devices."),
    ("settings", "Settings", "Account, sessions, system and audit log."),
]

SERVER_ONLY = (
    "Tested on GitHub's Windows Server machine, not yet seen on Windows 10 or 11."
)
WIN10 = "Read on a Windows 10 laptop and on Windows Server, not yet on Windows 11."

# id, module, name, class, state, windows capability, android capability, note
F = [
    ("status", "overview", "Live device status", "NOW", "PARTIAL", "system.info", "system.info",
     "From signed heartbeats. Run on Linux, Windows Server and Windows 10, not yet on a real phone. Android hides total CPU use from apps."),
    ("activity", "overview", "Recent activity", "NOW", "WORKING", None, None,
     "Read from the tamper-evident audit log."),
    ("fly", "overview", "Island city in 3D", "NOW", "PARTIAL", "net.connections", "system.info",
     "Draws only what devices reported. The phone app does not collect connections. Tested in a browser on Linux and Windows Server, not yet on the laptop."),
    ("rewind", "overview", "Rewind of connections", "NOW", "PARTIAL", "net.connections", None,
     "Program, address and time for 3 days, on this computer only. Can be turned off and deleted. Not yet tried on the laptop."),
    ("replay", "overview", "Threat replay", "NOW", "PARTIAL", "net.connections", None,
     "Only recorded moments. Which program started another is not recorded. Not yet tried on the laptop."),
    ("search", "overview", "Search", "NOW", "PARTIAL", None, None,
     "Finds words in everything that was recorded, on this computer only. Phones keep their app list to themselves. Not yet tried on the laptop."),
    ("live-activity", "overview", "Live activity and notices", "NOW", "PARTIAL", None, None,
     "New records as they arrive, and one list of what needs you. Needs the dashboard to be open. Not yet tried on the laptop."),
    ("calm", "overview", "Calm mode and sounds", "NOW", "PARTIAL", None, None,
     "Needs the dashboard to be open. Sounds are off by default. Not yet tried on the laptop."),
    ("ask", "overview", "Ask bar", "NOW", "PARTIAL", None, None,
     "Fixed rules answer from stored reports. Other questions need the AI analyst. Not yet tried on the laptop."),
    ("capabilities", "devices", "Capability detection", "NOW", "PARTIAL", "system.info", "system.info",
     "Run on Linux, Windows Server and Windows 10. The Android checks have not run on a real phone."),
    ("hardware", "devices", "Hardware", "NOW", "PARTIAL", "system.info", None,
     ("Processor, memory, disks and their health, Secure Boot and the security chip. No serial numbers. Not yet tried "
     "on the Windows 10 laptop.")),
    ("history", "devices", "Resource history", "NOW", "WORKING", "system.info", "system.info",
     "Up to 24 hours. Gaps are shown as gaps."),
    ("android-info", "android", "Device and OS facts", "NOW", "PARTIAL", None, "system.info",
     "Patch level, encryption, screen lock and USB debugging. Run on emulated Android 9 and 10, not yet on a real phone."),
    ("android-config", "android", "Security configuration review", "LIMITED", "PARTIAL", None, "guard.local",
     ("The app checks screen lock, patch level, USB debugging, added certificates and which added apps have special "
     "access. It works without a computer. Run on emulated Android 9 and 10, not yet on a real phone.")),
    ("privacy-indicators", "android", "Camera and microphone use by other apps", "NOT_POSSIBLE", "PLANNED", None, None,
     "Normal apps cannot see which other app is using the camera or microphone."),
    ("processes", "windows", "Process monitoring", "NOW", "PARTIAL", "system.processes", None,
     "Details of protected processes need an elevated agent. Command lines are not collected, only PowerShell is checked for hidden commands. "
     + WIN10),
    ("services", "windows", "Service monitoring", "NOW", "PARTIAL", "system.services", None,
     "Lists services and records added, removed and altered ones. " + WIN10
     + " No change has been seen there yet."),
    ("startup", "windows", "Startup and scheduled task changes", "NOW", "PARTIAL", "system.startup", None,
     "Other accounts' tasks need an elevated agent. " + WIN10),
    ("software", "windows", "Installed software inventory", "NOW", "PARTIAL", "system.software", None,
     "Store apps are not included. " + SERVER_ONLY),
    ("defender", "windows", "Microsoft Defender status", "NOW", "PARTIAL", "defender.status", None,
     "Reads Defender's own state. Does not replace antivirus. " + WIN10),
    ("security-events", "windows", "Sign-ins and account changes", "LIMITED", "PARTIAL", "events.security", None,
     "Counted from the Windows Security log for the last 24 hours. Needs an elevated agent, and Windows "
     "must be set to record failed sign-ins. " + WIN10),
    ("local-protection", "windows", "Protection without the dashboard", "NOW", "PARTIAL", "system.info", None,
     "The agent runs the detection rules itself, keeps events and incidents for 90 days, and sends what is new when "
     "the dashboard is back. Threat database matches still need the dashboard. " + SERVER_ONLY),
    ("local-alerts", "windows", "Alerts on the computer", "NOW", "PARTIAL", "agent.alerts", None,
     "A Windows notification for anything suspicious or worse. " + SERVER_ONLY),
    ("autostart", "windows", "Automatic start", "LIMITED", "PARTIAL", "agent.autostart", None,
     "Off until you run: sentinel-agent autostart on. Visible in Task Scheduler. Starts when you sign in, with normal "
     "rights, so sign-ins and firewall changes still need the agent in an administrator window. " + SERVER_ONLY),
    ("icon", "windows", "One-click start", "NOW", "PARTIAL", None, None,
     "An icon starts, opens, stops and updates SENTINEL X, and it starts when you sign in. Off until you run: "
     "bash scripts/icon.sh. " + SERVER_ONLY),
    ("connections", "network", "Live connections by application", "NOW", "PARTIAL", "net.connections", "net.vpn",
     "A map and a table. Computers only, one snapshot a minute. A phone shows the names it looks up in its own app, not by which app. " + WIN10),
    ("bandwidth", "network", "Bandwidth per device", "NOW", "PARTIAL", "net.bandwidth", "net.usage",
     ("By hour for up to 7 days, not split by program. The phone app also shows the amounts of each app, on the phone only. Not yet seen "
     "from a real phone or on the Windows 10 laptop.")),
    ("dns", "network", "DNS visibility", "LIMITED", "PARTIAL", "net.dns", "net.vpn",
     ("Off until you turn it on. Apps that use their own encrypted DNS are not visible. On the phone it cannot tell which app asked. It uses Android's VPN switch, so no "
     "other VPN can run, and it can refuse names that you block. Its list stays on the phone. Not yet tried on the Windows 10 laptop or "
     "a real phone.")),
    ("capture", "network", "Packet metadata capture", "LIMITED", "PLANNED", "net.capture", None,
     "Needs Npcap. Encrypted payloads stay unreadable."),
    ("discovery", "network", "Unknown devices on your network", "LIMITED", "PARTIAL", None, "around.lookout",
     ("Off until you turn it on, and only on a network that Windows calls private. The phone app does it too, also when "
     "it is closed. Both learn for a day who is there, and then tell you of new devices. The phone does it only on "
     "a Wi-Fi that you call yours, and up to Android 12. Not yet tried on the Windows 10 laptop.")),
    ("honeypot", "network", "Decoy services", "LIMITED", "PLANNED", None, None,
     "Isolated listeners on private addresses only."),
    ("intel", "threats", "Threat intelligence lookups", "NOW", "PARTIAL", None, None,
     ("AbuseIPDB, URLhaus and AlienVault OTX, each off until you add your own key. Only addresses are sent. "
     "Tested with stand-ins, not yet with a real key.")),
    ("defender-detections", "threats", "Microsoft Defender's detections", "NOW", "PARTIAL", "defender.status", None,
     ("What Defender found in the last 30 days and what became of it. Seen reading a real detection only on "
     "Windows Server. A Windows 10 laptop reads the list too, but had nothing on it to show.")),
    ("detect", "threats", "Detection rules and security events", "NOW", "PARTIAL", "system.info", None,
     ("Fixed rules over startup items, services, programs, connections, sign-ins and Defender's detections. "
     "Phones have their own rules in the app. The rules for computers have run on a Windows 10 laptop and found nothing there, so no rule has been seen "
     "to catch something on Windows 10.")),
    ("classify", "threats", "Threat classification", "NOW", "PARTIAL", None, None,
     ("Rules about behaviour say suspicious or unusual. Known malicious needs a match in a threat database or a "
     "serious detection by Microsoft Defender. Country alone is never a reason.")),
    ("incidents", "threats", "Incident tracking", "NOW", "PARTIAL", None, None,
     "Joins events about the same file, address, account or app. Tested with made-up events, not yet with a real incident."),
    ("breach", "threats", "Data breach checks", "LIMITED", "PARTIAL", None, None,
     ("Says whether a password is in a known leak. Only 5 of 40 characters of its fingerprint leave the browser. Watching an "
     "email address needs a paid key, so it is not built. Tested against a stand-in, not yet with the real service.")),
    ("workspace", "threats", "Investigation workspace", "NOW", "PARTIAL", None, None,
     "One incident with its evidence, what happened around it, notes and the AI. Not yet tried on the laptop."),
    ("emergency", "firewall", "Emergency: cut off the internet", "NOW", "PARTIAL", "firewall.manage", None,
     ("Two rules in Windows Firewall, after your password. The home network stays open. The rules were tried on Windows Server "
     "for one program, never yet on a whole computer.")),
    ("bio-state", "biometric", "What the devices report", "NOW", "PARTIAL", "biometric.hello", "biometric.prompt",
     "Whether a sensor is there and set up. Nothing about whose finger or face it is, because no program is told."),
    ("bio-gate", "biometric", "Lock for the phone app", "LIMITED", "PARTIAL", None, "biometric.prompt",
     ("Off until you turn it on. The app then asks for your fingerprint or the screen lock when it was closed for a minute. Android says only "
     "yes or no, so whoever knows your PIN gets in too. Not yet tried on a real phone.")),
    ("bio-events", "biometric", "Device unlock events", "LIMITED", "PLANNED", None, "security.config",
     "Failed unlock counts need the device admin role."),
    ("sensor-registry", "sensors", "Sensor registry", "NOW", "PARTIAL", None, "sensors.registry",
     "Vendor, type, rate and power for each sensor the phone lists. A test in the app shows which of them answer. Not yet run on a real phone."),
    ("fusion", "sensors", "Motion fusion", "LIMITED", "PARTIAL", None, "sensors.motion",
     ("While you guard the phone, it combines the accelerometer, the proximity sensor and the charger to tell being "
     "taken from a knock or a vibration. The gyroscope, or the compass where there is none, notices being turned. The light sensor is not used. Run on emulated Android 9 "
     "and 10, not yet on a real phone.")),
    ("around-look", "sensors", "Look around when the app opens", "LIMITED", "PARTIAL", None, None,
     ("The phone app lists Wi-Fi networks, Bluetooth devices, tracking tags and possible cameras near it, with the reason "
     "for each. Cameras without a radio or on another network stay invisible. The result stays on the phone. Not yet run "
     "on a real phone, and Bluetooth only with made-up devices.")),
    ("around-home", "sensors", "Devices on your own Wi-Fi", "LIMITED", "PARTIAL", None, None,
     ("The phone app asks each device who it is, only after you confirm that the network is yours. It never signs in or "
     "opens a video. Tested with stand-ins, not yet with a real camera or TV.")),
    ("around-find", "sensors", "Search for a tag by its signal", "LIMITED", "PARTIAL", None, None,
     "Hot and cold by signal strength, for tracking tags and possible cameras over Bluetooth. Not yet run on a real phone."),
    ("lookout-tag", "sensors", "Tags that move with you", "LIMITED", "PARTIAL", None, "around.lookout",
     ("With the app closed, the phone warns when the same tracking tag was near in three different places. Places are told "
     "apart by the Wi-Fi around, without a position. Off until you turn it on. Tested with made-up tags, not yet with a "
     "real one.")),
    ("lookout-wifi", "sensors", "Risky Wi-Fi on the phone", "LIMITED", "PARTIAL", None, "around.lookout",
     ("Warns when the phone joins a Wi-Fi without a password, with outdated protection, or an open copy of a protected one, "
     "and when another device answers as the router. Not yet run on a real phone.")),
    ("presence-score", "presence", "Owner confidence", "LIMITED", "PARTIAL", None, "presence.estimate",
     ("An inference with every sign and its points shown. The points are a judgement, not measured. Never treated as "
     "identity. Off until you turn it on. Run on emulated Android 9 and 10, not yet on a real phone.")),
    ("qube-link", "wearable", "Qube connection monitoring", "ADAPTER", "PARTIAL", None, "bluetooth.companion",
     ("The app can follow whether one paired Bluetooth device that you choose is connected. That works for the Qube only "
     "if it keeps a standard Bluetooth bond. Not tried with the watch or any other device yet.")),
    ("qube-notify", "wearable", "Alerts on the Qube", "LIMITED", "PLANNED", None, "notifications.post",
     "Indirect: the vendor app mirrors phone notifications. Needs a test with the watch."),
    ("qube-battery", "wearable", "Qube battery level", "ADAPTER", "PLANNED", None, "bluetooth.companion",
     "Only if the watch exposes the standard Battery Service."),
    ("qube-health", "wearable", "Qube health data", "VENDOR", "PLANNED", None, None,
     "No public API or SDK from Zero Lifestyle was found."),
    ("lock", "antitheft", "Protective screen lock", "LIMITED", "PLANNED", None, "security.config",
     "Needs the device admin role, which you grant and can remove at any time."),
    ("theft-score", "antitheft", "Guard with an alarm", "LIMITED", "PARTIAL", None, "theft.guard",
     ("You start it when you put the phone down. If it is moved, uncovered or unplugged and not unlocked within 10 seconds, "
     "an alarm sounds. It never locks or erases the phone. Run on emulated Android 9 and 10, not yet on a real phone.")),
    ("sim", "antitheft", "SIM change notice", "LIMITED", "PARTIAL", None, "telephony.sim",
     ("Notices a card taken out, put in, or from another operator. Android hides which card it is, so another card of the "
     "same operator is not noticed. Tested with made-up cards only.")),
    ("locate", "antitheft", "Device location", "LIMITED", "PLANNED", None, "location.gps",
     "Needs location permission, power and a connection. Left out until you decide on it."),
    ("app-inventory", "apps", "App inventory and changes", "NOW", "PARTIAL", "system.software", "apps.inventory",
     ("Computers send their software list. A phone keeps its list to itself and reports new apps that did not come from "
     "a known store, and apps replaced by another maker's. Not yet run on a real phone.")),
    ("app-permissions", "apps", "Permission analysis", "NOW", "PARTIAL", None, "apps.inventory",
     ("Sensitive permissions and special access of added apps, judged on the phone by where the app came from. "
     "Run on emulated Android 9 and 10, not yet on a real phone.")),
    ("fw-view", "firewall", "View firewall state and rules", "NOW", "PARTIAL", "firewall.read", None,
     "Every rule in Windows Firewall, read every 15 minutes. " + WIN10),
    ("fw-manage", "firewall", "Block, undo and turn on", "LIMITED", "PARTIAL", "firewall.manage", None,
     ("Blocks an address, a port or a program, takes its own blocks back, and turns the firewall on. Needs an "
     "elevated agent and your approval for each change. It never opens a port or changes other rules. "
     "Tested on GitHub's Windows Server machine. On a Windows 10 laptop, blocking an address and undoing "
     "that worked. Ports, programs and turning the firewall on have not been tried there, and nothing on "
     "Windows 11.")),
    ("ransomware", "files", "Ransomware early warning", "LIMITED", "PARTIAL", "files.watch", None,
     ("Off until you choose folders on the computer. Warns within seconds to a few minutes, after about ten files became "
     "unreadable. It cannot stop the program or restore files, and does not see which program did it. Tested with "
     "made-up files on Linux and Windows Server, never with real ransomware and not yet on the laptop.")),
    ("fim", "files", "File integrity monitoring", "NOW", "PARTIAL", "files.watch", None,
     ("Reports any change to files or folders you name, and to the Windows hosts file and PowerShell's start script. "
     "Tested on Linux and Windows Server, not yet on the laptop.")),
    ("privacy-use", "privacy", "Camera, microphone and location use", "LIMITED", "PARTIAL", "privacy.usage", None,
     ("Read every minute from the record Windows keeps, with the switches in Windows Settings. Windows keeps only the "
     "latest use of each program, and may not see a program that brings its own driver. Only for the account the agent "
     "runs in. Tested with made-up entries on Windows Server, not yet on the laptop.")),
    ("privacy-warn", "privacy", "Notice of a first or odd use", "LIMITED", "PARTIAL", "privacy.usage", None,
     ("A notification when a program uses the camera or microphone for the first time, or when a script tool or a "
     "program in a download or temporary folder does. Up to a minute after it began. It does not stop the program. "
     "Not yet seen on the laptop.")),
    ("drill-computer", "drill", "Attack drill on a computer", "LIMITED", "PARTIAL", "agent.drill", None,
     ("Twelve imitations, judged by the same checks and rules as everything else. You start it on the computer itself, and "
     "it removes what it made. It cannot imitate an attack on the network, on your password, or with the camera. Tested "
     "on Windows Server and the laptop.")),
    ("drill-phone", "drill", "Attack drill on the phone", "LIMITED", "PARTIAL", None, "agent.drill",
     ("Twenty-one imitations, started in the app. Made-up attacks are added to a copy of what the phone knows, and the regular "
     "rules judge them. It shows how the phone judges and which senses are off, not whether its radio hears a real device or "
     "its sensor feels a real thief. Tested on emulated Android 9 and 10, not yet on the Infinix.")),
    ("timeline", "forensics", "Event timeline", "NOW", "PARTIAL", "system.info", "system.info",
     ("Findings, changes, your decisions and sign-ins to the dashboard in one order, up to 90 days back, with the times "
     "in which a device was silent. A phone sends findings but no list of changes. Tested on Linux and Windows Server, "
     "not yet on the laptop.")),
    ("evidence", "forensics", "Evidence file", "NOW", "PARTIAL", None, None,
     ("The stored records of a period as one file, with a fingerprint in the audit log, so that a later change to the "
     "file is noticed. It does not prove that a device told the truth. Not yet tried on the laptop.")),
    ("vault-files", "vault", "Encrypted vault on this computer", "NOW", "PARTIAL", None, None,
     ("Files of up to 2 GB, encrypted with their names (AES-256-GCM). It has a password of its own and a recovery code, and "
     "locks after 10 minutes without use. A copy opens without the dashboard. It cannot keep out malware that runs while it is "
     "open. Tested on Linux and Windows Server, not yet on the laptop.")),
    ("vault-phone", "vault", "Vault on the phone", "NOW", "PARTIAL", None, None,
     ("A separate vault in the app, which needs no computer. Photos and documents of up to 2 GB each, encrypted with their "
     "names. It locks when you leave it. A saved copy opens in the app and on a computer. Run on emulated Android 9 and 10, "
     "not yet on a real phone. The app does not report that the vault exists.")),
    ("ai-explain", "analyst", "Explain recorded evidence", "LIMITED", "PARTIAL", None, None,
     ("Explains an event or incident, and answers questions about your devices. Runs on Ollama on this computer. "
     "Read-only: it can never run commands. Answered on Linux and on a Windows 10 laptop.")),
    ("ai-cloud", "analyst", "Online AI", "LIMITED", "PARTIAL", None, None,
     ("Optional and off until you add your own key for Groq. Shows what will be sent before each question, with "
     "private names replaced. Tested against a stand-in, not yet with the real service.")),
    ("ai-report", "analyst", "Written AI reports", "LIMITED", "PARTIAL", None, None,
     ("The last 7 or 30 days compared with the time before, each statement with its records. What has no support is left out. "
     "Tested with a stand-in for the model.")),
    ("policies", "automation", "Policies and approvals", "NOW", "PARTIAL", None, None,
     ("Fixed rules decide what may be asked, and only you can approve. Four optional policies prepare requests, and one, off at first, may block listed addresses. "
     "So far the only changes are to the firewall. AI output never triggers an action.")),
    ("wipe", "automation", "Remote wipe", "LIMITED", "PLANNED", None, "security.config",
     "Always needs approval. Recent Android versions limit it to managed devices."),
    ("reports-export", "reports", "Security report", "NOW", "PARTIAL", None, None,
     ("One file that opens in any browser without a network, or prints to PDF. Fixed rules write it, without AI and "
     "without a score. Tested on Linux and Windows Server, not yet on the laptop.")),
    ("reports-local", "reports", "A computer's own report", "NOW", "PARTIAL", "system.info", None,
     ("Written by the agent from its own records, without the dashboard. It has no changes of programs and services, "
     "because only the dashboard compares those. Not yet tried on the laptop.")),
    ("enroll", "manager", "Secure enrollment", "NOW", "WORKING", "identity.key", "identity.key",
     "One-time code plus a private key that never leaves the device."),
    ("revoke", "manager", "Rename, revoke and delete", "NOW", "WORKING", None, None, ""),
    ("account", "settings", "Account and sessions", "NOW", "WORKING", None, None, ""),
    ("second-step", "settings", "Second step at sign-in", "NOW", "PARTIAL", None, None,
     ("Off until you turn it on. After the password, a code from an authenticator app, or one of eight spare codes. "
     "Not yet tried with a real app.")),
    ("disk-encryption", "settings", "Encryption on disk", "NOW", "PARTIAL", None, None,
     ("The database and the history of the agent, with a key that Windows opens only for your account. It does not stop malware "
     "that runs as you. Tested on Linux and Windows Server, not yet on the laptop.")),
    ("signed-updates", "settings", "Checked updates", "NOW", "PARTIAL", None, None,
     ("The update installs only a version that GitHub signed. It cannot notice a taken-over GitHub account.")),
    ("diagnostics", "settings", "Diagnostics", "NOW", "PARTIAL", None, None,
     "Checks the database, audit log, disk, background work and the reports of each device. Not yet tried on the laptop."),
    ("audit", "settings", "Tamper-evident audit log", "NOW", "WORKING", None, None, ""),
]  # fmt: skip


def main() -> None:
    modules = [dict(zip(("id", "name", "summary"), m, strict=True)) for m in MODULES]
    features = [
        {
            "id": f[0], "module": f[1], "name": f[2], "classification": f[3], "state": f[4],
            "capability": {"windows": f[5], "android": f[6]}, "note": f[7],
        }
        for f in F
    ]  # fmt: skip
    ids = {m["id"] for m in modules}
    assert all(f["module"] in ids for f in features), "unknown module"
    assert len({f["id"] for f in features}) == len(features), "duplicate id"
    out = ROOT / "backend/sentinel_backend/data/catalog.json"
    out.write_text(
        json.dumps({"modules": modules, "features": features}, indent=1) + "\n",
        encoding="utf-8", newline="\n",
    )  # fmt: skip

    lines = [
        "# Feature matrix", "",
        "Generated by `scripts/build_catalog.py`. The dashboard shows the same data.", "",
        "**Plan** is what can honestly be built. **Build state** is what exists today.", "",
        "Whether a device supports a feature is measured by its agent, not assumed here.", "",
    ]  # fmt: skip
    for m in modules:
        rows = [f for f in features if f["module"] == m["id"]]
        lines += [
            f"## {m['name']}",
            "",
            "| Feature | Plan | Build state | Notes |",
            "|---|---|---|---|",
        ]
        lines += [
            f"| {f['name']} | {CLASSES[f['classification']]} | {STATES[f['state']]} | {f['note']} |"
            for f in rows
        ]
        lines.append("")
    (ROOT / "docs/FEATURE_MATRIX.md").write_text(
        "\n".join(lines), encoding="utf-8", newline="\n"
    )
    counts = {s: sum(f["state"] == s for f in features) for s in STATES}
    print(f"{len(features)} features: {counts}")


if __name__ == "__main__":
    main()
