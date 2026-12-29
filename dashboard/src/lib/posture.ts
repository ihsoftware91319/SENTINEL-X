import type { Coverage, Device, Policy, SecondStep, Vault } from "./api";
import { findings, nodeChecks, sensors, watchReport, type Check } from "./facts";

/** One thing that protects, or does not. Never a score: a number would hide which part is missing. */
export interface Guarded extends Check { /** What to do about it, when something can be done. */ advice?: string; href?: string }

const ADVICE: Record<string, [advice: string, href?: string]> = {
  "Reporting": ["Start the agent on it, or check that it is switched on.", "/diagnostics"],
  "Antivirus": ["Turn on real-time protection in Windows Security."],
  "Firewall": ["Turn it on for every kind of network.", "/m/firewall"],
  "Threat rules": ["Some lists cannot be read. Diagnostics says which, and why.", "/diagnostics"],
  "Tamper lock": ["Turn on Tamper Protection in Windows Security, so that malware cannot switch Defender off."],
  "Virus list": ["Look for updates in Windows Security."],
  "Own checks": ["Open the app on the phone and allow what it asks for."],
  "Screen lock": ["Set a PIN, pattern or password on the phone."],
  "Storage": ["Turn on encryption in the phone's settings, if it offers it."],
  "USB debugging": ["Turn it off in the phone's Developer options."],
  "Security patch": ["Look for a system update on the phone."],
};

/** The checks of the map, and those that only SENTINEL X itself adds. */
export function deviceGuards(device: Device, rows: Coverage[], now = Date.now()): Guarded[] {
  const out: Guarded[] = nodeChecks(device, rows, now).map((c) => {
    const [advice, href] = ADVICE[c.label] ?? [];
    if (c.state === "unknown" && c.label !== "Reporting") return { ...c, advice: "It could not be read, so nobody knows. The Capability Center says why.", href: "/devices" };
    return c.state === "ok" || !advice ? c : { ...c, advice, href };
  });
  const found = (key: string) => device.capabilities.find((c) => c.key === key);
  if (device.platform === "android") {
    const guard = found("theft.guard"), lookout = found("around.lookout");
    if (guard) out.push(typeof guard.data.phase === "string" ? { label: "Guard", state: "ok", text: "Set up" }
      : { label: "Guard", state: guard.status === "HARDWARE_REQUIRED" ? "unknown" : "warn", text: guard.status === "HARDWARE_REQUIRED" ? "Not possible" : "Off", advice: "Turn it on in the app, so that the phone sounds an alarm when somebody takes it.", href: "/m/antitheft" });
    if (lookout) out.push(lookout.status === "AVAILABLE" ? { label: "Lookout", state: "ok", text: "On" } : typeof lookout.data.running === "boolean" ? { label: "Lookout", state: "warn", text: "On, with gaps", advice: lookout.detail } : { label: "Lookout", state: "warn", text: "Off", advice: "Turn it on in the app, so that it looks for new devices, tags and risky Wi-Fi." });
    return out;
  }
  const start = found("agent.autostart")?.data.on, watch = watchReport(device);
  if (typeof start === "boolean") out.push(start ? { label: "Starts by itself", state: "ok", text: "Yes" } : { label: "Starts by itself", state: "warn", text: "No", advice: "Turn it on once, as INSTALLATION.md describes. Until then nothing is checked before you start the agent." });
  if (watch) out.push(watch.on ? { label: "File warning", state: watch.watched.some((w) => w.problem) ? "warn" : "ok", text: `${watch.watched.length} ${watch.watched.length === 1 ? "folder" : "folders"}`, href: "/m/files" }
    : { label: "File warning", state: "warn", text: "Off", advice: "Choose folders on the computer, so that it warns when files are made unreadable.", href: "/m/files" });
  return out;
}

export function ownGuards(second: SecondStep, sessions: number, vault: Vault, policies: Policy[], encrypted: Check["state"]): Guarded[] {
  const asks = policies.filter((p) => p.enabled && !p.automatic).length;
  return [
    second.enabled ? { label: "Second step at sign-in", state: second.spare_codes_left ? "ok" : "warn", text: second.spare_codes_left ? "On" : "On, no spare codes left", href: "/settings", advice: second.spare_codes_left ? undefined : "Turn it off and on again to get new spare codes." }
      : { label: "Second step at sign-in", state: "warn", text: "Off", advice: "With it, a stolen password is not enough to get in.", href: "/settings" },
    { label: "Signed-in browsers", state: sessions > 3 ? "warn" : "ok", text: String(sessions), href: "/settings", advice: sessions > 3 ? "Sign out those that you do not use." : undefined },
    { label: "Records on the disk", state: encrypted, text: encrypted === "ok" ? "Encrypted" : encrypted === "unknown" ? "Not known" : "Not encrypted", href: "/diagnostics", advice: encrypted === "ok" ? undefined : "Diagnostics says why." },
    vault.state === "none" ? { label: "Vault", state: "unknown", text: "Not made", advice: "Only if you have documents that nobody else should read.", href: "/m/vault" } : { label: "Vault", state: "ok", text: vault.state === "open" ? "Open" : "Locked", href: "/m/vault" },
    { label: "Policies that prepare help", state: asks ? "ok" : "warn", text: `${asks} on`, href: "/policies", advice: asks ? undefined : "With one on, a fix waits for your decision when something is found." },
  ];
}

export interface Tally { bad: number; warn: number; unknown: number; ok: number }
export function tally(rows: Check[]): Tally {
  const out: Tally = { bad: 0, warn: 0, unknown: 0, ok: 0 };
  for (const r of rows) out[r.state]++;
  return out;
}

const ORDER = { bad: 0, warn: 1, unknown: 2, ok: 3 } as const;
export const worstFirst = <T extends Check>(rows: T[]): T[] => [...rows].sort((a, b) => ORDER[a.state] - ORDER[b.state]);

/** What each sign of the phone can and cannot tell. Only sensors the phone reported are named. */
export interface Source { name: string; there: boolean | null; tells: string; limit: string }
export function sources(device: Device): Source[] {
  const list = sensors(device).map((s) => s.type.toLowerCase());
  const has = (...words: string[]) => (list.length ? list.some((t) => words.includes(t)) : null);
  const status = (key: string) => { const c = device.capabilities.find((x) => x.key === key); return c ? c.status === "AVAILABLE" || c.status === "LIMITED" : null; };
  return [
    { name: "Acceleration", there: has("accelerometer"), tells: "Picked up, put down, carried or dropped", limit: "Not who moved it" },
    { name: "Turning", there: has("gyroscope"), tells: "Whether the guarded phone is turned while it stays level", limit: "Used only while you guard the phone" },
    { name: "Nearness", there: has("proximity"), tells: "Covered, as in a pocket, or lying open", limit: "A hand and a pocket look the same" },
    { name: "Light", there: has("light"), tells: "Whether it went from a dark place to a bright one", limit: "Not used. A lamp that is switched on looks the same as a phone taken from a pocket" },
    { name: "Compass", there: has("magnetic_field"), tells: "Which way it points", limit: "Disturbed by metal. Used while you guard a phone that cannot measure turning" },
    { name: "Bluetooth device", there: status("bluetooth.companion"), tells: "Whether your headphones or watch are near", limit: "Two people walking together look like one" },
    { name: "SIM card", there: status("telephony.sim"), tells: "Whether the card was changed", limit: "Not a new card of the same operator" },
  ];
}

/** Whether anything serious stands open, in one sentence. */
export function verdict(rows: Guarded[], devices: Device[], now = Date.now()): { state: Check["state"]; text: string } {
  const t = tally(rows), serious = findings(devices, now).filter((f) => f.level === "bad").length;
  if (t.bad || serious) return { state: "bad", text: `${Math.max(t.bad, serious)} ${Math.max(t.bad, serious) === 1 ? "protection is" : "protections are"} off that should be on` };
  if (t.warn) return { state: "warn", text: `${t.warn} ${t.warn === 1 ? "thing" : "things"} could be stronger` };
  if (t.unknown) return { state: "unknown", text: `Nothing found missing, ${t.unknown} not known` };
  return { state: "ok", text: "Every protection that can be checked is on" };
}
