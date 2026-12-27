import { describe, expect, it } from "vitest";
import type { Action, Actions, AuditEntry, Change, Coverage, Device, Item, Reading } from "./api";
import { ago, bytes, coverage, describeAudit, describeChange, describeSubject, duration, endpoint, exposure, findings, matches, percent, rates, slots, timeWindow, unchecked, waiting, withGaps, cannotManage, ongoing, nodeChecks, phoneChecks, guardReport, presenceReport, recordSource, watchReport, resourceUse, drillReport } from "./facts";

const device = (over: Partial<Device>): Device =>
  ({ id: "d", name: "PC", status: "active", presence: "online", capabilities: [], ...over }) as Device;
const cap = (key: string, data: Record<string, unknown>) =>
  ({ key, data, status: "AVAILABLE" }) as unknown as Device["capabilities"][number];
const reading = (sec: number, total: number | null) =>
  ({ received_at: new Date(sec * 1000).toISOString(), net_recv_bytes: total, net_sent_bytes: total === null ? null : 0 }) as Reading;

describe("findings", () => {
  it("reports nothing when nothing was observed", () => {
    expect(findings([device({})])).toEqual([]);
  });
  it("lists serious facts first and ignores revoked devices", () => {
    const caps = [
      cap("defender.status", { realtime_enabled: true, signature_age_days: 12 }),
      cap("firewall.read", { profiles: { Domain: true, Public: false } }),
    ];
    const found = findings([device({ presence: "offline", capabilities: caps }), device({ id: "r", status: "revoked", capabilities: caps })]);
    expect(found.map((f) => f.title)).toEqual([
      "Firewall is off for Public networks", "Not reporting", "Defender definitions are 12 days old",
    ]);
  });
});

it("accepts Defender being off while another antivirus is in charge", () => {
  const at = (running_mode: string) => findings([device({ capabilities: [cap("defender.status", { realtime_enabled: false, running_mode })] })]);
  expect(at("Passive Mode")).toEqual([]);
  expect(at("Normal")).toHaveLength(1);
});

it("describes a change by what differs, and ignores unreadable fields", () => {
  const before = { key: "a", name: "a", display_name: "Helper", start_type: "manual", path: "C:\\a.exe", account: null };
  const c = { kind: "services", change: "changed", name: "a", before, after: { ...before, start_type: "automatic", account: "x" } } as unknown as Change;
  expect(describeChange(c)).toEqual({ title: "Service changed: Helper", lines: ["Starts: manual → automatic"] });
  const task = { key: "t", name: "Up", source: "task", command: "up.exe" };
  expect(describeChange({ kind: "startup", change: "added", name: "Up", before: null, after: task } as unknown as Change))
    .toEqual({ title: "Scheduled task added: Up", lines: ["up.exe"] });
});

it("says who an open port is reachable from", () => {
  const port = (local_address: string, over = {}) => exposure({ key: "k", protocol: "tcp", state: "listen", local_address, ...over } as Item);
  expect(port("127.0.0.1")).toBe("Open to this device only");
  expect(port("::1")).toBe("Open to this device only");
  expect(port("0.0.0.0")).toMatch(/^Open to the network, unless/);
  expect(port("192.168.1.4", { state: "close" })).toBe("None");
  expect(endpoint("fe80::1", 80)).toBe("[fe80::1]:80");
});

it("searches every word in every shown field", () => {
  const item = { key: "hidden", name: "Chrome.exe", user: "Sam" };
  expect(matches(item, "sam chrome")).toBe(true);
  expect(matches(item, "hidden")).toBe(false);
});

it("reads phone security settings", () => {
  const config = { screen_lock: false, storage_encrypted: true, usb_debugging: true, security_patch: "2020-06-05" };
  const phone = device({ platform: "android", capabilities: [cap("security.config", config)] });
  expect(findings([phone], Date.parse("2020-08-01")).map((f) => f.id)).toEqual(["d:lock", "d:adb"]);
  expect(findings([phone], Date.parse("2021-07-01")).map((f) => f.title)).toContain("Android security patch is 12 months old");
  expect(unchecked([phone])[0]?.missing).toBe("apps");
  expect(unchecked([device({ platform: "android" })])[0]?.missing).toBe("security settings and apps");
});

it("leaves the verdict to a phone that checks itself", () => {
  const config = { screen_lock: false, storage_encrypted: true, usb_debugging: true, security_patch: "2020-06-05" };
  const guard = { checked_at: "2026-12-23T10:00:00Z", read: ["12 apps"], missing: [], rules: ["No screen lock is set"] };
  const phone = device({ platform: "android", capabilities: [cap("security.config", config), cap("guard.local", guard)] });
  expect(findings([phone])).toEqual([]);
  expect(unchecked([phone])).toEqual([]);
  expect(phoneChecks(phone)?.read).toEqual(["12 apps"]);
  expect(phoneChecks(device({ platform: "android" }))).toBeNull();
});

it("reads which folders are watched, and does not guess for an older agent", () => {
  expect(watchReport(device({ capabilities: [cap("files.watch", {})] }))).toBeNull();
  const row = { label: "Documents", files: 12, problem: null, unchanging: false };
  const report = watchReport(device({ capabilities: [cap("files.watch", { on: true, watched: [row, { files: 1 }, { label: "Folder 4", files: "x" }], looked_at: null })] }));
  expect(report?.watched).toEqual([row, { label: "Folder 4", files: null, problem: null, unchanging: false }]);
  expect(report?.lookedAt).toBeNull();
});

it("reads the last attack drill, and tells an old agent from one that never ran it", () => {
  expect(drillReport(device({}))).toBe("old");
  expect(drillReport(device({ capabilities: [cap("agent.drill", {})] }))).toBeNull();
  const row = (id: string, outcome: string) => ({ id, outcome, name: id, detail: "why" });
  const report = drillReport(device({ capabilities: [cap("agent.drill", { at: "2026-12-27T10:00:00Z", results: [row("a", "caught"), row("b", "missed"), row("c", "invented"), { outcome: "missed" }, null], warnings: ["one", 2] })] }));
  if (!report || report === "old") throw new Error("no report");
  expect(report.results.caught.map((r) => r.id)).toEqual(["a"]);
  expect(report.results.missed.map((r) => r.id)).toEqual(["b"]);
  expect([report.results.stopped, report.results.untried, report.warnings, report.left]).toEqual([[], [], ["one"], []]);
});

it("sorts who used the microphone, with the use going on first", () => {
  const item = (over: Partial<Item>): Item => ({ key: "k", resource: "microphone", entry: "desktop", name: "x.exe", path: null, access: null, last_start: null, last_stop: null, in_use: false, ...over });
  const use = resourceUse([
    item({ key: "microphone|switch|desktop", entry: "switch", access: "denied" }), item({ name: "never.exe" }),
    item({ name: "new.exe", last_start: "2026-12-24T10:00:00Z" }), item({ name: "live.exe", last_start: "2026-12-24T09:00:00Z", in_use: true }),
    item({ resource: "camera", name: "other.exe", last_start: "2026-12-24T11:00:00Z" }),
  ], "microphone");
  expect(use.used.map((u) => u.name)).toEqual(["live.exe", "new.exe"]);
  expect(use.unused.map((u) => u.name)).toEqual(["never.exe"]);
  expect(use.switches).toEqual([{ label: "Desktop programs", access: "denied" }]);
});

it("names devices whose protection was not checked", () => {
  const untested = { ...cap("firewall.read", {}), status: "NOT_TESTED" as const };
  expect(unchecked([device({ capabilities: [cap("defender.status", {}), untested] })]).map((u) => u.missing)).toEqual(["firewall"]);
  expect(unchecked([device({ capabilities: [cap("defender.status", {}), cap("firewall.read", {})] })])).toEqual([]);
});

describe("series", () => {
  it("shortens the window for a new device but never below five minutes", () => {
    const m = 60_000;
    expect(timeWindow([90 * m], 60, 100 * m)).toEqual([90 * m, 100 * m]);
    expect(timeWindow([99 * m], 60, 100 * m)).toEqual([95 * m, 100 * m]);
    expect(timeWindow([1 * m], 60, 100 * m)).toEqual([40 * m, 100 * m]);
    expect(timeWindow([], 60, 100 * m)).toEqual([40 * m, 100 * m]);
  });
  it("breaks the line across missing reports only", () => {
    const p = (t: number) => ({ t: t * 1000, value: 1 });
    expect(withGaps([p(0), p(30), p(300)], 30).map((x) => x.value)).toEqual([1, 1, null, 1]);
  });
  it("computes rates and never shows a negative one after a restart", () => {
    expect(rates([reading(0, 1000), reading(10, 2000), reading(20, 50), reading(30, 150)]).map((p) => p.value))
      .toEqual([100, null, 10]);
  });
  it("keeps unmeasured counters unmeasured", () => {
    expect(rates([reading(0, 0), reading(10, null), reading(20, 500)]).map((p) => p.value)).toEqual([null]);
  });
});

it("formats, without turning missing values into zero", () => {
  expect(percent(null)).toBe("Not measured");
  expect(bytes(null)).toBe("Not measured");
  expect(bytes(0)).toBe("0 B");
  expect(bytes(1536)).toBe("1.5 KB");
  expect(duration(90061)).toBe("1 d 1 h");
  expect(ago(new Date(0).toISOString(), 125_000)).toBe("2 min ago");
});

it("separates what the rules read from what they could not", () => {
  const row = (kind: string, status: string | null, detail: string | null = "why") =>
    ({ device_id: "d", kind, status, detail, collected_at: null }) as Coverage;
  expect(coverage([row("services", "AVAILABLE"), row("processes", "LIMITED"), row("security_log", "PERMISSION_REQUIRED"), row("startup", null)])).toEqual({
    read: ["services"], partly: ["running programs: why"],
    missing: ["sign-ins and accounts: why", "startup items: not reported yet"],
  });
});

it("describes a verdict on an event in the audit log", () => {
  const entry = { action: "event.reviewed", outcome: "success", detail: { to: "expected", title: "Port 22" } } as unknown as AuditEntry;
  expect(describeAudit(entry)).toBe("Marked as expected: Port 22");
});

it("knows when the first checks are still missing", () => {
  const row = (device_id: string, status: string | null) => ({ device_id, kind: "services", status, detail: null, collected_at: null }) as Coverage;
  expect([...waiting([row("a", null), row("b", "AVAILABLE"), row("a", "AVAILABLE")])]).toEqual(["a"]);
  // A check that failed has reported, and is listed separately.
  expect(waiting([row("b", "NOT_TESTED")]).size).toBe(0);
});

it("says in words what events share, and what was sent where", () => {
  expect(describeSubject("file:\\users\\public\\x.exe")).toBe("the file \\users\\public\\x.exe");
  expect(describeSubject("address:2606:2800::1")).toBe("the address 2606:2800::1");
  const entry = (action: string, detail: object) => describeAudit({ action, outcome: "success", detail } as unknown as AuditEntry);
  expect(entry("intel.turned_on", { name: "URLhaus", every_address: false, new_key: true })).toBe("Turned on URLhaus, addresses in events only");
  expect(entry("incident.closed", { title: "x" })).toBe("Closed an incident: x");
});

it("says whether a computer's firewall can be changed, and what to do if not", () => {
  const pc = (status: string, data: object, platform = "windows") =>
    ({ platform, capabilities: [{ key: "firewall.manage", status, data }] }) as unknown as Device;
  const actions = { actions: ["block_port"] };
  expect(cannotManage(pc("AVAILABLE", actions))).toBeNull();
  expect(cannotManage(pc("PERMISSION_REQUIRED", actions))).toContain("Run as administrator");
  expect(cannotManage(pc("AVAILABLE", {}))).toContain("Update the agent");
  expect(cannotManage(pc("AVAILABLE", actions, "linux"))).toContain("Windows");
});

it("describes changes and policies in the audit log", () => {
  const entry = (action: string, detail: object) => describeAudit({ action, outcome: "success", detail } as unknown as AuditEntry);
  expect(entry("action.approved", { title: "Block 192.0.2.1" })).toBe("Approved a change: Block 192.0.2.1");
  expect(entry("policy.changed", { name: "x", enabled: false })).toBe("Turned off a policy: x");
});

it("finds the change that is already waiting, being made or in place", () => {
  const act = (over: object) => ({ id: "a", device_id: "d", kind: "block_address", target: { address: "2606:2800::1" }, state: "done", present: null, ...over }) as unknown as Action;
  const all = (waiting: Action[], blocks: Action[] = []): Actions => ({ waiting, blocks, history: [] });
  const change = { kind: "block_address", address: "2606:2800:0:0::1" } as const;
  expect(ongoing(all([act({ state: "waiting" })]), "d", change)?.state).toBe("waiting");
  expect(ongoing(all([], [act({ present: true })]), "d", change)?.state).toBe("done");
  // Someone removed the rules in Windows, it may not have happened, or it is something else.
  expect(ongoing(all([], [act({ present: false }), act({ state: "unconfirmed" })]), "d", change)).toBeUndefined();
  expect(ongoing(all([act({ state: "sent" })]), "other", change)).toBeUndefined();
  expect(ongoing(all([act({ kind: "unblock" })]), "d", change)).toBeUndefined();
  expect(ongoing(undefined, "d", change)).toBeUndefined();
  const program = act({ kind: "block_program", target: { path: "C:\\Games\\game.exe" }, state: "approved" });
  expect(ongoing(all([program]), "d", { kind: "block_program", path: "c:\\games\\GAME.exe" })).toBe(program);
});

it("says where a record of the AI analyst comes from", () => {
  expect(recordSource({ kind: "event", evidence: "INFERRED" })).toBe("Inferred from real data");
  expect(recordSource({ kind: "note", evidence: null })).toBe("Written by you");
  expect(recordSource({ kind: "event", evidence: null })).toBe("Source not recorded");
});

it("names the subject of a question to the AI, never the question", () => {
  const asked = (about: string, sent_to?: string) => describeAudit({ action: "analyst.asked", outcome: "success", detail: { about, sent_to } } as unknown as AuditEntry);
  expect([asked("question"), asked("event"), asked("question", "Groq")]).toEqual(["Asked the AI analyst", "Asked the AI analyst about an event", "Asked the AI analyst, sent to Groq"]);
});

it("shows six checks per device as reported, and unknown when they were not", () => {
  const now = Date.parse("2026-12-23T12:00:00Z");
  const device = (platform: string, capabilities: object[], presence = "online") => ({ id: "d", platform, capabilities, presence }) as unknown as Device;
  const states = (d: Device, rows: object[] = []) => Object.fromEntries(nodeChecks(d, rows as Coverage[], now).map((c) => [c.label, c.state]));
  for (const platform of ["windows", "android"]) {
    const nothing = Object.values(states(device(platform, [], "offline")));
    expect(nothing).toEqual(Array(6).fill("unknown"));
  }
  const pc = device("windows", [
    { key: "defender.status", data: { realtime_enabled: true, tamper_protected: false, signature_age_days: 9 } },
    { key: "firewall.read", data: { profiles: { Private: true, Public: false } } },
  ]);
  expect(states(pc, [{ device_id: "d", status: "LIMITED" }, { device_id: "d", status: null }, { device_id: "other", status: null }]))
    .toEqual({ Reporting: "ok", Antivirus: "ok", Firewall: "bad", "Threat rules": "warn", "Tamper lock": "warn", "Virus list": "warn" });
  const passive = device("windows", [{ key: "defender.status", data: { realtime_enabled: false, running_mode: "Passive Mode" } }]);
  expect(states(passive).Antivirus).toBe("ok");
  const phone = device("android", [
    { key: "guard.local", data: { checked_at: "2026-12-23T10:00:00Z", read: ["apps"], missing: [] } },
    { key: "security.config", data: { screen_lock: false, storage_encrypted: true, usb_debugging: true, security_patch: "2022-04-05" } },
  ], "delayed");
  expect(states(phone)).toEqual({ Reporting: "warn", "Own checks": "ok", "Screen lock": "bad", Storage: "ok", "USB debugging": "warn", "Security patch": "warn" });
});

it("averages rates per slot and keeps times without a report empty", () => {
  expect(slots([{ t: 0, value: 10 }, { t: 5, value: 20 }, { t: 25, value: null }, { t: 30, value: 4 }, { t: 99, value: 1 }], 0, 40, 4)).toEqual([15, null, null, 4]);
});

describe("anti-theft reports of a phone", () => {
  const off = device({ platform: "android", capabilities: [{ key: "presence.estimate", data: {}, status: "PERMISSION_REQUIRED" }, { key: "theft.guard", data: {}, status: "PERMISSION_REQUIRED" }] as unknown as Device["capabilities"] });
  it("shows no estimate while it is off or unreadable", () => {
    expect(presenceReport(off)).toBeNull();
    expect(guardReport(off)).toBeNull();
    expect(presenceReport(device({ capabilities: [cap("presence.estimate", { state: "surely_the_owner", confidence: 99, at: "2026-12-23T10:00:00Z" })] }))).toBeNull();
  });
  it("keeps the signs and says what is wrong with the guard", () => {
    const on = device({ capabilities: [
      cap("presence.estimate", { state: "unusual_movement", confidence: 20, at: "2026-12-23T10:00:00Z", running: true, reasons: [{ text: "a", points: -20 }, { text: 3 }] }),
      { ...cap("theft.guard", { phase: "guarding", since: "2026-12-23T09:00:00Z", sound: true }), status: "LIMITED", detail: "Silent sensor." },
    ] });
    expect(presenceReport(on)?.reasons).toEqual([{ text: "a", points: -20 }]);
    expect(guardReport(on)).toMatchObject({ phase: "guarding", last: null, problem: "Silent sensor." });
  });
});
