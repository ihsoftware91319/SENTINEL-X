import type { Action, ActionChange, Actions, AnalystRecord, AuditEntry, Capability, Change, Coverage, Detection, Device, Evidence, Item, Reading } from "./api";

export const CAPABILITY_TEXT: Record<Capability, string> = {
  AVAILABLE: "Available",
  LIMITED: "Limited",
  UNAVAILABLE: "Unavailable",
  PERMISSION_REQUIRED: "Needs permission",
  HARDWARE_REQUIRED: "Needs hardware",
  OS_RESTRICTED: "Blocked by OS",
  FUTURE_COMPATIBLE: "Future device",
  NOT_TESTED: "Not tested",
};

export const PRESENCE_TEXT: Record<Device["presence"], string> = {
  online: "Reporting",
  delayed: "Late",
  offline: "Not reporting",
  never: "Never reported",
  revoked: "Revoked",
};

export const PLATFORM_TEXT = { android: "Android", windows: "Windows", linux: "Linux" } as const;

export const EVIDENCE_TEXT: Record<Evidence, string> = {
  REAL_OBSERVATION: "Real observation",
  EXTERNAL_INTEL: "External intelligence",
  INFERRED: "Inferred from real data",
  DEMO: "Demo data",
};

/** Names for the capability keys agents report. */
export const CAPABILITY_NAME: Record<string, string> = {
  "system.info": "System information",
  "system.processes": "Running processes",
  "system.services": "Services",
  "system.startup": "Startup entries and tasks",
  "system.software": "Installed software",
  "net.connections": "Network connections",
  "net.bandwidth": "Traffic counters",
  "net.dns": "DNS cache",
  "net.capture": "Packet capture (Npcap)",
  "firewall.read": "Firewall state",
  "firewall.manage": "Firewall changes",
  "defender.status": "Microsoft Defender status",
  "events.security": "Windows Security log",
  "files.watch": "Watching files",
  "agent.drill": "Attack drill",
  "privacy.usage": "Record of camera, microphone and location use",
  "power.battery": "Battery",
  "bluetooth.adapter": "Bluetooth",
  "biometric.hello": "Windows Hello sensor",
  "identity.key": "Device key protection",
  "agent.autostart": "Automatic start",
  "agent.alerts": "Alerts on the computer itself",
  "security.config": "Security settings",
  "biometric.prompt": "Biometrics",
  "sensors.motion": "Motion sensors",
  "sensors.registry": "Sensor list",
  "presence.estimate": "Owner presence",
  "theft.guard": "Anti-theft guard",
  "around.lookout": "Lookout around the phone",
  "bluetooth.companion": "Bluetooth",
  "location.gps": "GPS",
  "telephony.sim": "SIM",
  "notifications.post": "Notifications",
  "apps.inventory": "Installed apps",
  "guard.local": "Checks on the phone itself",
  "net.vpn": "Connection monitoring",
  "net.usage": "Traffic counters",
};

export interface Finding {
  id: string;
  device: Device;
  level: "bad" | "warn";
  title: string;
  action: string;
}

export interface SensorRow {
  name: string; vendor: string; type: string;
  max_rate_hz: number | null; power_ma: number | null; max_range: number | null; resolution: number | null;
}

export function sensors(device: Device): SensorRow[] {
  const rows = device.capabilities.find((c) => c.key === "sensors.registry")?.data.sensors;
  return Array.isArray(rows) ? (rows as SensorRow[]) : [];
}

/** Only states a device directly reported, or the absence of its reports. No scoring. */
export function findings(devices: Device[], now = Date.now()): Finding[] {
  const out: Finding[] = [];
  for (const device of devices) {
    if (device.status === "revoked") continue;
    const add = (id: string, level: Finding["level"], title: string, action: string) =>
      out.push({ id: `${device.id}:${id}`, device, level, title, action });
    const data = (key: string) => device.capabilities.find((c) => c.key === key)?.data;

    if (device.presence === "offline" || device.presence === "never") {
      add("silent", "warn", "Not reporting", "Start the agent on this device, or check that it is switched on.");
    }
    const phone = data("security.config");
    // An app that judges these itself reports them as events, which keep your verdict.
    const judged = data("guard.local") !== undefined;
    if (!judged && phone?.screen_lock === false) {
      add("lock", "bad", "No screen lock is set", "Set a PIN, pattern or password in the phone's security settings.");
    }
    if (phone?.storage_encrypted === false) {
      add("encryption", "bad", "Storage is not encrypted", "Turn on encryption in the phone's security settings, if it offers it.");
    }
    if (!judged && typeof phone?.security_patch === "string") {
      const months = Math.floor((now - Date.parse(phone.security_patch)) / (30.44 * 86_400_000));
      if (months >= 6) {
        add("patch", "warn", `Android security patch is ${months} months old`,
          "Check for a system update. If none exists, avoid banking and unknown apps on this phone.");
      }
    }
    if (!judged && phone?.usb_debugging === true) {
      add("adb", "warn", "USB debugging is on", "Turn it off in Developer options when you are not using it.");
    }
    const defender = data("defender.status");
    // In passive mode another antivirus is in charge, and Defender being off is normal.
    if (defender?.realtime_enabled === false && !/passive/i.test(String(defender.running_mode ?? ""))) {
      add("defender", "bad", "Defender real-time protection is off",
        "Turn it on in Windows Security, unless another antivirus is in charge.");
    }
    const age = defender?.signature_age_days;
    if (typeof age === "number" && age > 7) {
      add("signatures", "warn", `Defender definitions are ${age} days old`, "Check for updates in Windows Security.");
    }
    const profiles = data("firewall.read")?.profiles;
    if (profiles && typeof profiles === "object") {
      const off = Object.entries(profiles).filter(([, on]) => on === false).map(([name]) => name);
      if (off.length) {
        add("firewall", "bad", `Firewall is off for ${off.join(", ")} networks`,
          "Turn it on in Windows Security under Firewall and network protection.");
      }
    }
  }
  return out.sort((a, b) => a.level.localeCompare(b.level));
}

/** Devices whose protection was never actually checked. Silence about them would read as "fine". */
export function unchecked(devices: Device[]): { device: Device; missing: string }[] {
  return devices.filter((d) => d.status === "active").flatMap((device) => {
    const seen = (key: string) =>
      device.capabilities.some((c) => c.key === key && (c.status === "AVAILABLE" || c.status === "LIMITED"));
    const missing = device.platform === "android" ? [!seen("security.config") && "security settings", !phoneChecks(device) && "apps"].filter((x) => x !== false) : [
      !seen("defender.status") && "antivirus",
      !seen("firewall.read") && "firewall",
    ].filter((x) => x !== false);
    return missing.length ? [{ device, missing: missing.join(" and ") }] : [];
  });
}

export interface Check { label: string; state: "ok" | "warn" | "bad" | "unknown"; text: string }

/** Six checks per device, as the device itself reported them. The map draws them as the sides of a hexagon. */
export function nodeChecks(device: Device, rows: Coverage[], now = Date.now()): Check[] {
  const data = (key: string) => device.capabilities.find((c) => c.key === key)?.data;
  const flag = (label: string, v: unknown, yes: string, no: string, wrong: Check["state"] = "bad"): Check =>
    v === true ? { label, state: "ok", text: yes } : v === false ? { label, state: wrong, text: no } : { label, state: "unknown", text: "Not checked" };
  const reports: Check = { label: "Reporting", text: { online: "Yes", delayed: "Late" }[device.presence as string] ?? "No",
    state: device.presence === "online" ? "ok" : device.presence === "delayed" ? "warn" : "unknown" };
  if (device.platform === "android") {
    const own = phoneChecks(device), settings = data("security.config");
    const patched = typeof settings?.security_patch === "string" ? settings.security_patch : null;
    return [
      reports,
      own ? { label: "Own checks", state: own.missing.length ? "warn" : "ok", text: own.missing.length ? "Partly done" : "Done" }
        : { label: "Own checks", state: "unknown", text: "Not done yet" },
      flag("Screen lock", settings?.screen_lock, "Set", "Not set"),
      flag("Storage", settings?.storage_encrypted, "Encrypted", "Not encrypted"),
      flag("USB debugging", typeof settings?.usb_debugging === "boolean" ? !settings.usb_debugging : undefined, "Off", "On", "warn"),
      patched ? { label: "Security patch", state: now - Date.parse(patched) < 6 * 30.44 * 86_400_000 ? "ok" : "warn", text: patched.slice(0, 7) }
        : { label: "Security patch", state: "unknown", text: "Not checked" },
    ];
  }
  const defender = data("defender.status"), profiles = data("firewall.read")?.profiles;
  const on = profiles && typeof profiles === "object" ? Object.values(profiles) : [];
  const mine = rows.filter((r) => r.device_id === device.id);
  const read = mine.filter((r) => r.status === "AVAILABLE" || r.status === "LIMITED").length;
  const age = defender?.signature_age_days;
  const other = defender?.realtime_enabled === false && /passive/i.test(String(defender.running_mode ?? ""));
  return [
    reports,
    other ? { label: "Antivirus", state: "ok", text: "Another one" } : flag("Antivirus", defender?.realtime_enabled, "On", "Off"),
    flag("Firewall", on.length ? !on.includes(false) : undefined, "On", "Partly off"),
    { label: "Threat rules", state: read === 0 ? "unknown" : read < mine.length ? "warn" : "ok",
      text: read === 0 ? "Not run yet" : read < mine.length ? `${read} of ${mine.length} lists` : "Running" },
    flag("Tamper lock", defender?.tamper_protected, "On", "Off", "warn"),
    typeof age === "number" ? { label: "Virus list", state: age > 7 ? "warn" : "ok", text: age === 0 ? "Today" : `${age} ${age === 1 ? "day" : "days"} old` }
      : { label: "Virus list", state: "unknown", text: "Not checked" },
  ];
}

/** Average rate per slot over a period. Null where the device sent nothing. */
export function slots(points: Point[], from: number, to: number, count: number): (number | null)[] {
  const sums = Array.from({ length: count }, () => [0, 0]);
  for (const p of points) {
    const slot = sums[Math.floor(((p.t - from) / (to - from)) * count)];
    if (slot && p.value !== null) { slot[0]! += p.value; slot[1]!++; }
  }
  return sums.map(([sum, n]) => (n ? sum! / n : null));
}

export interface PhoneChecks { at: string; read: string[]; missing: string[]; rules: string[] }

/** What the app checked on the phone itself. Null for an app that does not do that yet. */
export function phoneChecks(device: Device): PhoneChecks | null {
  const data = device.capabilities.find((c) => c.key === "guard.local")?.data;
  const texts = (v: unknown) => (Array.isArray(v) ? v.filter((x) => typeof x === "string") : []);
  if (typeof data?.checked_at !== "string") return null;
  return { at: data.checked_at, read: texts(data.read), missing: texts(data.missing), rules: texts(data.rules) };
}

const HOLDERS = ["owner_likely_present", "owner_presence_uncertain", "device_handoff_suspected", "unusual_movement", "trusted_wearable_disconnected"] as const;
export interface PresenceReport { state: (typeof HOLDERS)[number]; confidence: number; at: string; running: boolean; reasons: { text: string; points: number }[] }

/** What the phone itself estimated. Null while that is off, so that no page guesses. */
export function presenceReport(device: Device): PresenceReport | null {
  const data = device.capabilities.find((c) => c.key === "presence.estimate")?.data;
  const state = HOLDERS.find((s) => s === data?.state);
  if (!data || !state || typeof data.confidence !== "number" || typeof data.at !== "string") return null;
  const reasons = (Array.isArray(data.reasons) ? data.reasons : []).filter((r) => typeof r?.text === "string" && typeof r?.points === "number");
  return { state, confidence: data.confidence, at: data.at, running: data.running === true, reasons };
}

const PHASES = ["off", "waiting", "guarding", "warning", "alarm"] as const;
export interface GuardRun { from: string; to: string; ended: string; battery_from: number; battery_to: number; charged: boolean; alarms: number }
export interface GuardReport { phase: (typeof PHASES)[number]; since: string | null; sound: boolean; last: GuardRun | null; problem: string | null }

export function guardReport(device: Device): GuardReport | null {
  const found = device.capabilities.find((c) => c.key === "theft.guard");
  const phase = PHASES.find((p) => p === found?.data.phase);
  if (!found || !phase) return null;
  const { since, sound, last } = found.data;
  return {
    phase, since: typeof since === "string" ? since : null, sound: sound === true,
    last: last && typeof last === "object" ? (last as GuardRun) : null, problem: found.status === "AVAILABLE" ? null : found.detail,
  };
}

export interface Watched { label: string; files: number | null; problem: string | null; unchanging: boolean }
export interface WatchReport { on: boolean; watched: Watched[]; lookedAt: string | null; checkedAt: string }

/** Which folders a computer watches, by the names it is willing to tell. Null for an agent that cannot. */
export function watchReport(device: Device): WatchReport | null {
  const found = device.capabilities.find((c) => c.key === "files.watch");
  if (typeof found?.data.on !== "boolean") return null;
  const { on, watched, looked_at } = found.data;
  const rows = (Array.isArray(watched) ? watched : []).filter((r) => typeof r?.label === "string").map((r): Watched => ({
    label: r.label, files: typeof r.files === "number" ? r.files : null, problem: typeof r.problem === "string" ? r.problem : null, unchanging: r.unchanging === true,
  }));
  return { on, watched: rows, lookedAt: typeof looked_at === "string" ? looked_at : null, checkedAt: found.checked_at };
}

const OUTCOMES = ["caught", "missed", "stopped", "untried"] as const;
export type Outcome = (typeof OUTCOMES)[number];
export interface Imitation { id: string; name: string; detail: string }
export interface DrillReport { at: string; warnings: string[]; left: string[]; results: Record<Outcome, Imitation[]> }

/** The last attack drill on a device. "old" for an agent or app that has none, null when none has run. */
export function drillReport(device: Device): DrillReport | "old" | null {
  const found = device.capabilities.find((c) => c.key === "agent.drill");
  if (!found) return "old";
  const { at, results, warnings, left } = found.data;
  if (typeof at !== "string" || !Array.isArray(results)) return null;
  const texts = (value: unknown) => (Array.isArray(value) ? value : []).filter((t): t is string => typeof t === "string");
  const of = (outcome: Outcome) => results.filter((r) => r?.outcome === outcome && [r.id, r.name, r.detail].every((t) => typeof t === "string"));
  return { at, warnings: texts(warnings), left: texts(left), results: Object.fromEntries(OUTCOMES.map((o) => [o, of(o)])) as DrillReport["results"] };
}

export const RESOURCES = ["camera", "microphone", "location"] as const;
export type Resource = (typeof RESOURCES)[number];
type Value = Item[string] | null;
export interface Use { key: string; name: string; path: string | null; access: Value; start: string | null; stop: string | null; now: boolean }
export interface ResourceUse {
  /** What Windows' own switches say. Null when it does not say. */
  switches: { label: string; access: Value }[];
  /** With a recorded use, the one going on and the latest first. */
  used: Use[];
  /** Listed by Windows, without any recorded use. */
  unused: Use[];
}

/** Windows' record for the camera, the microphone or the location, ready to show. */
export function resourceUse(items: Item[], resource: Resource): ResourceUse {
  const mine = items.filter((i) => i.resource === resource);
  const label: Record<string, string> = { computer: "This computer", account: "Apps", desktop: "Desktop programs" };
  const str = (v: Item[string] | undefined) => (typeof v === "string" ? v : null);
  const all = mine.filter((i) => i.entry !== "switch").map((i): Use => ({
    key: i.key, name: String(i.name), path: str(i.path), access: i.access ?? null, start: str(i.last_start), stop: str(i.last_stop), now: i.in_use === true,
  }));
  return {
    switches: ["computer", "account", "desktop"].flatMap((k) => mine.filter((i) => i.key === `${resource}|switch|${k}`).map((i) => ({ label: label[k]!, access: i.access ?? null }))),
    used: all.filter((u) => u.start).sort((a, b) => Number(b.now) - Number(a.now) || Date.parse(b.start!) - Date.parse(a.start!)),
    unused: all.filter((u) => !u.start).sort((a, b) => a.name.localeCompare(b.name)),
  };
}

const READS: Partial<Record<Item["key"], string>> = {
  processes: "running programs", connections: "connections", services: "services",
  startup: "startup items", security_log: "sign-ins and accounts", defender: "Defender's detections", privacy: "camera, microphone and location use",
};

/** What the rules could read on one computer. "Nothing found" is only true for these. */
export function coverage(rows: Coverage[]): { read: string[]; partly: string[]; missing: string[] } {
  const out = { read: [] as string[], partly: [] as string[], missing: [] as string[] };
  for (const c of rows) {
    const name = READS[c.kind] ?? c.kind;
    if (c.status === "AVAILABLE") out.read.push(name);
    // Programs and connections are almost always LIMITED: Windows hides a few protected ones.
    else if (c.status === "LIMITED") out.partly.push(`${name}: ${c.detail}`);
    else out.missing.push(c.status === null ? `${name}: not reported yet` : `${name}: ${c.detail}`);
  }
  return out;
}

/** Computers whose first lists have not all arrived. Until then "no problems" would be a guess. */
export function waiting(rows: Coverage[]): Set<string> {
  return new Set(rows.filter((c) => c.status === null).map((c) => c.device_id));
}

export interface Situation {
  issues: Finding[]; skipped: { device: Device; missing: string }[]; pending: Set<string>;
  events: number; decisions: number; incidents: number; attention: number; serious: boolean;
  posture: Check["state"]; headline: string;
}

/** Everything that waits for the owner, in one place. Detection is undefined until it has loaded. */
export function situation(active: Device[], detection: Detection | undefined, actions: Actions | undefined): Situation {
  const issues = findings(active), skipped = unchecked(active), open = detection?.open;
  const events = open ? open.malicious + open.suspicious + open.unusual : 0;
  const pending = waiting(detection?.coverage ?? []);
  const decisions = actions?.waiting.filter((a) => a.state === "waiting").length ?? 0;
  const attention = issues.length + events + decisions;
  const serious = issues.some((f) => f.level === "bad") || (open?.malicious ?? 0) + (open?.suspicious ?? 0) > 0;
  const posture = serious ? "bad" : attention > 0 ? "warn" : !detection || pending.size || skipped.length ? "unknown" : "ok";
  const headline = attention > 0 ? `${attention} ${attention === 1 ? "thing needs" : "things need"} you`
    : pending.size ? "First checks are running" : posture === "unknown" ? "Not every check has run" : "Nothing needs you";
  return { issues, skipped, pending, events, decisions, incidents: detection?.open_incidents ?? 0, attention, serious, posture, headline };
}

const SUBJECT: Record<string, string> = { file: "the file", address: "the address", account: "the account", app: "the app" };

/** Why events were put together: "the file \\users\\public\\x.exe". */
export function describeSubject(subject: string): string {
  const at = subject.indexOf(":");
  return `${SUBJECT[subject.slice(0, at)] ?? subject.slice(0, at)} ${subject.slice(at + 1)}`;
}

/** Chart window: the chosen range, shortened while a device has less history than that. */
export function timeWindow(times: number[], minutes: number, now: number): [from: number, to: number] {
  const to = Math.max(now, times.at(-1) ?? 0);
  const start = to - minutes * 60_000;
  const first = times[0];
  return [first === undefined ? start : Math.max(start, Math.min(first, to - 5 * 60_000)), to];
}

const RECORD: Partial<Record<AnalystRecord["kind"], string>> = {
  note: "Written by you", count: "Counted by SENTINEL X", history: "Looked up by SENTINEL X",
};

/** Where a record that the AI was given comes from. */
export const recordSource = (r: Pick<AnalystRecord, "kind" | "evidence">): string =>
  RECORD[r.kind] ?? (r.evidence ? EVIDENCE_TEXT[r.evidence] : "Source not recorded");

const ACTIONS: Record<string, [success: string, denied?: string]> = {
  "auth.setup": ["Created the owner account"],
  "auth.login": ["Signed in", "Failed sign-in attempt"],
  "auth.logout": ["Signed out"],
  "auth.password_changed": ["Changed the password"],
  "auth.second_step_on": ["Turned on the second step at sign-in"], "auth.second_step_off": ["Turned off the second step at sign-in"],
  "auth.password_reset_locally": ["Password was reset from the backend computer"],
  "auth.session_ended": ["Ended another session"],
  "auth.other_sessions_ended": ["Signed out every other browser"],
  "enrollment.code_created": ["Created an enrollment code"],
  "device.enroll": ["Enrolled", "Enrollment refused"],
  "device.renamed": ["Renamed a device"],
  "device.revoked": ["Revoked a device"],
  "device.deleted": ["Deleted a device and its data"],
  "device.capabilities_reported": ["Reported its capabilities"],
  "device.capabilities_changed": ["Capabilities changed"],
  "report.saved": ["Saved a security report"],
  "evidence.saved": ["Saved an evidence file"],
  "home.device_known": ["Said whose a device on the home network is"],
  "history.deleted": ["Deleted the connection history"],
  "vault.created": ["Made the vault"],
  "vault.opened": ["Opened the vault", "Wrong password or code for the vault"],
  "vault.locked": ["Locked the vault"],
  "vault.file_added": ["Put a file into the vault"],
  "vault.file_taken": ["Took a file out of the vault"],
  "vault.file_deleted": ["Deleted a file in the vault"],
  "vault.password_changed": ["Changed the vault password"],
  "vault.recovered": ["Opened the vault with the recovery code and set a new password"],
  "vault.set_aside": ["Set the vault aside to start a new one"],
};

const TITLED: Record<string, string> = {
  "action.requested": "Asked for a change", "action.approved": "Approved a change", "action.declined": "Declined a change",
  "action.done": "Changed the firewall", "action.failed": "Could not make a change",
  "incident.started": "Started an incident", "incident.closed": "Closed an incident",
  "incident.reopened": "Reopened an incident", "incident.noted": "Added a note to an incident",
};

const VERDICT: Record<string, string> = {
  expected: "Marked as expected", resolved: "Marked as dealt with", open: "Moved back to review",
};

export function describeAudit(e: AuditEntry): string {
  const [success, denied] = ACTIONS[e.action] ?? [e.action];
  const text = e.outcome === "denied" ? (denied ?? `${success} (denied)`) : success;
  if (e.action === "event.reviewed") return `${VERDICT[String(e.detail.to)] ?? "Reviewed"}: ${e.detail.title}`;
  if (TITLED[e.action]) return `${TITLED[e.action]}: ${e.detail.title}`;
  if (e.action === "analyst.asked") return `Asked the AI analyst${e.detail.about === "question" ? "" : ` about an ${e.detail.about}`}${e.detail.sent_to ? `, sent to ${e.detail.sent_to}` : ""}`;
  if (e.action === "analyst.online_on") return `Turned on the online AI, ${e.detail.name}`;
  if (e.action === "analyst.online_off") return `Turned off the online AI, ${e.detail.name}`;
  if (e.action === "policy.changed") return `Turned ${e.detail.enabled ? "on" : "off"} a policy: ${e.detail.name}`;
  if (e.action === "intel.turned_off") return `Turned off ${e.detail.name}`;
  if (e.action === "intel.turned_on") {
    return `${e.detail.new_key ? "Turned on" : "Changed"} ${e.detail.name}, ${e.detail.every_address ? "every internet address" : "addresses in events only"}`;
  }
  if (e.action === "history.switched") return `Turned ${e.detail.enabled ? "on" : "off"} the connection history`;
  if (e.action === "list.switched") return `Turned ${e.detail.enabled ? "on" : "off"} ${e.detail.list === "names" ? "the list of names looked up" : "looking for devices on the home network"}`;
  if (e.action === "device.renamed") return `Renamed ${e.detail.from} to ${e.detail.to}`;
  if (e.action === "device.revoked" || e.action === "device.deleted") return `${text}: ${e.detail.name}`;
  return text;
}

export const ACTION_TEXT: Record<Action["state"], string> = {
  waiting: "Waiting for your decision", approved: "Approved, not collected by the computer yet",
  sent: "The computer is making the change", done: "Done", failed: "Not done", declined: "Declined",
  undone: "Undone", expired: "Expired, nothing was changed",
  unconfirmed: "The computer did not answer, so this may or may not be in force",
};

/** The same change on the same computer that already waits, is being made, or is in place. */
export function ongoing(actions: Actions | undefined, deviceId: string, change: ActionChange): Action | undefined {
  // As the backend compares them: ignoring case, and with IPv6 addresses in their short spelling.
  const plain = (key: string, v: string | number) => {
    const text = String(v).toLowerCase();
    const url = `http://[${text}]`;
    return key === "address" && text.includes(":") && URL.canParse(url) ? new URL(url).hostname.slice(1, -1) : text;
  };
  const { kind, ...target } = change;
  const same = (a: Action) => a.device_id === deviceId && a.kind === kind
    && Object.entries(target).every(([k, v]) => a.target[k] !== undefined && plain(k, a.target[k]) === plain(k, v));
  return actions?.waiting.find(same) ?? actions?.blocks.find((a) => a.state === "done" && a.present !== false && same(a));
}

/** Why the firewall of this computer cannot be changed right now, or null when it can. */
export function cannotManage(device: Device): string | null {
  if (device.platform !== "windows") return "Only the firewall of a Windows computer can be changed.";
  const found = device.capabilities.find((c) => c.key === "firewall.manage");
  if (!Array.isArray(found?.data.actions)) return "Update the agent on this computer to change its firewall from here.";
  if (found.status === "AVAILABLE") return null;
  return "To change the firewall from here, stop the agent, open Git Bash with “Run as administrator” and start the agent again.";
}

export interface Point { t: number; value: number | null }

/** Breaks the line wherever reports are missing, so an outage never looks like a flat reading. */
export function withGaps(points: Point[], intervalSeconds: number): Point[] {
  const out: Point[] = [];
  for (const p of points) {
    const prev = out.at(-1);
    if (prev && p.t - prev.t > intervalSeconds * 3000) out.push({ t: prev.t + 1, value: null });
    out.push(p);
  }
  return out;
}

/** Bytes per second between consecutive counters. A counter that went backwards means a restart. */
export function rates(readings: Reading[]): Point[] {
  const out: Point[] = [];
  let prev: { t: number; total: number } | null = null;
  for (const r of readings) {
    const t = Date.parse(r.received_at);
    if (r.net_recv_bytes === null || r.net_sent_bytes === null) {
      prev = null;
      out.push({ t, value: null });
      continue;
    }
    const total = r.net_recv_bytes + r.net_sent_bytes;
    if (prev && t > prev.t) {
      out.push({ t, value: total >= prev.total ? ((total - prev.total) * 1000) / (t - prev.t) : null });
    }
    prev = { t, total };
  }
  return out;
}

export function bytes(n: number | null): string {
  if (n === null) return "Not measured";
  const units = ["B", "KB", "MB", "GB", "TB"];
  let i = 0;
  while (n >= 1024 && i < units.length - 1) { n /= 1024; i++; }
  return `${n < 10 && i > 0 ? n.toFixed(1) : Math.round(n)} ${units[i]}`;
}

export function percent(n: number | null | undefined): string {
  return n === null || n === undefined ? "Not measured" : `${Math.round(n)}%`;
}

export function duration(seconds: number | null | undefined): string {
  if (seconds === null || seconds === undefined) return "Not measured";
  const d = Math.floor(seconds / 86400), h = Math.floor((seconds % 86400) / 3600), m = Math.floor((seconds % 3600) / 60);
  if (d) return `${d} d ${h} h`;
  return h ? `${h} h ${m} min` : `${m} min`;
}

export function ago(iso: string | null, now = Date.now()): string {
  if (!iso) return "Never";
  const s = Math.max(0, Math.round((now - Date.parse(iso)) / 1000));
  if (s < 10) return "Just now";
  if (s < 60) return `${s} s ago`;
  if (s < 3600) return `${Math.floor(s / 60)} min ago`;
  if (s < 86400) return `${Math.floor(s / 3600)} h ago`;
  return `${Math.floor(s / 86400)} d ago`;
}

export function dateTime(iso: string): string {
  return new Date(iso).toLocaleString(undefined, { dateStyle: "medium", timeStyle: "medium" });
}

const THING: Record<string, string> = { services: "Service", software: "Program" };
const FIELD: Record<string, string> = {
  start_type: "Starts", path: "Command", command: "Command", account: "Account", user: "Account",
  enabled: "On", version: "Version", publisher: "Publisher", name: "Name", access: "Access",
};
const said = (v: Item[string] | undefined) => (v === true ? "yes" : v === false ? "no" : String(v));

export function describeChange(c: Change): { title: string; lines: string[] } {
  const item = c.after ?? c.before;
  const thing = c.kind === "startup" ? (item?.source === "task" ? "Scheduled task" : "Startup entry") : c.kind === "privacy" ? `${String(item?.resource).replace(/^./, (l) => l.toUpperCase())} access` : (THING[c.kind] ?? c.kind);
  const lines: string[] = [];
  if (c.change === "changed") {
    for (const [field, label] of Object.entries(FIELD)) {
      const a = c.before?.[field], b = c.after?.[field];
      // Null means unreadable, which the backend does not count as a change either.
      if (a === undefined || b === undefined || a === null || b === null || a === b) continue;
      lines.push(`${label}: ${said(a)} → ${said(b)}`);
    }
  } else {
    const what = item?.command ?? item?.path ?? item?.publisher;
    if (what) lines.push(String(what));
  }
  return { title: `${thing} ${c.change}: ${item?.display_name ?? c.name}`, lines };
}

export function endpoint(address: Item[string] | undefined, port: Item[string] | undefined): string {
  const host = String(address);
  return `${host.includes(":") ? `[${host}]` : host}:${port}`;
}

/** What an open port without a peer means. A firewall may still block it, so this claims no more. */
export function exposure(i: Item): string {
  if (i.protocol === "tcp" && i.state !== "listen") return "None";
  const host = String(i.local_address);
  if (host === "::1" || host.startsWith("127.") || host.startsWith("::ffff:127.")) return "Open to this device only";
  return "Open to the network, unless a firewall blocks it";
}

export function matches(i: Item, search: string): boolean {
  const words = search.toLowerCase().split(/\s+/).filter(Boolean);
  const all = Object.entries(i).filter(([k]) => k !== "key").map(([, v]) => v).join(" ").toLowerCase();
  return words.every((w) => all.includes(w));
}
