import { expect, test } from "vitest";
import type { Capability, Device, DeviceCapability } from "./api";
import { deviceGuards, ownGuards, sources, tally, verdict, worstFirst } from "./posture";

const cap = (key: string, data: Record<string, unknown> = {}, status: Capability = "AVAILABLE"): DeviceCapability =>
  ({ key, status, evidence: "REAL_OBSERVATION", detail: `about ${key}`, data, checked_at: "2027-01-01T00:00:00Z" });
const device = (platform: Device["platform"], capabilities: DeviceCapability[]): Device => ({
  id: "d", name: "PC", platform, status: "active", presence: "online", report_interval_seconds: 60, manufacturer: null, model: null, os_version: null, agent_version: "1",
  key_fingerprint: "", key_storage: "", enrolled_at: "", last_seen_at: null, capabilities_at: null, revoked_at: null, latest: null, capabilities,
});
const by = (rows: { label: string }[], label: string) => rows.find((r) => r.label === label);

test("what is off comes with advice, and what is on does not", () => {
  const rows = deviceGuards(device("windows", [
    cap("defender.status", { realtime_enabled: false, tamper_protected: true, signature_age_days: 0 }), cap("agent.autostart", { on: false }),
    cap("files.watch", { on: true, watched: [{ label: "Documents", files: 3, problem: null, unchanging: false }] }),
  ]), []);
  expect(by(rows, "Antivirus")).toMatchObject({ state: "bad", advice: expect.stringContaining("real-time") });
  expect(by(rows, "Tamper lock")).not.toHaveProperty("advice");
  expect(by(rows, "Starts by itself")).toMatchObject({ state: "warn" });
  expect(by(rows, "Firewall")).toMatchObject({ state: "unknown", advice: expect.stringContaining("nobody knows") });
});

test("a phone's guard and lookout", () => {
  const rows = deviceGuards(device("android", [cap("theft.guard", {}, "PERMISSION_REQUIRED"), cap("around.lookout", { running: true }, "LIMITED")]), []);
  expect(by(rows, "Guard")).toMatchObject({ state: "warn", text: "Off" });
  expect(by(rows, "Lookout")).toMatchObject({ state: "warn", advice: "about around.lookout" });
});

test("the worst comes first, and one gap is never hidden by many good things", () => {
  const own = ownGuards({ enabled: false, spare_codes_left: 0 }, 1, { state: "none", folder: "", max_bytes: 0, items: [], locks_at: null }, [], "ok");
  expect(tally(own)).toEqual({ bad: 0, warn: 2, unknown: 1, ok: 2 });
  expect(worstFirst(own)[0]!.state).toBe("warn");
  expect(verdict(own, []).text).toBe("2 things could be stronger");
  const pc = device("windows", [cap("defender.status", { realtime_enabled: false })]);
  expect(verdict(deviceGuards(pc, []), [pc])).toEqual({ state: "bad", text: "1 protection is off that should be on" });
});

test("a sensor is there, missing, or not known", () => {
  const phone = device("android", [cap("sensors.registry", { sensors: [{ name: "x", type: "accelerometer" }] })]);
  expect(sources(phone).slice(0, 2).map((s) => s.there)).toEqual([true, false]);
  expect(sources(device("android", []))[0]!.there).toBeNull();
});
