import { describe, expect, it } from "vitest";
import type { Device, Timeline, TimelineEntry, TimelineKind } from "./api";
import { gates, KINDS, lanes, lastBefore, marks, matching, PLACES, toneOf, wake } from "./wake";

const HOUR = 3_600_000, end = Date.parse("2026-12-26T12:00:00Z"), start = end - 7 * 24 * HOUR;
const entry = (id: string, hoursAgo: number, over: Partial<TimelineEntry> = {}): TimelineEntry => ({
  id, kind: "changed", at: new Date(end - hoursAgo * HOUR).toISOString(), title: id, detail: "", device_id: "a", since: null, until: null, level: null, evidence: null, event_id: null, state: null, ...over,
} as TimelineEntry);
const device = (id: string, status = "active") => ({ id, name: id, status }) as unknown as Device;

describe("lanes", () => {
  it("has one for each device in use, and one for SENTINEL X only when it has something", () => {
    const all = [device("a"), device("b"), device("gone", "revoked"), device("old", "revoked")];
    expect(lanes([entry("x", 1, { device_id: "gone" })], all).map((l) => l.id)).toEqual(["a", "b", "gone"]);
    expect(lanes([entry("x", 1, { device_id: null })], all).map((l) => l.id)).toEqual(["a", "b", null]);
    expect(lanes([], [])).toHaveLength(1);
  });
});

describe("marks", () => {
  const all = [{ id: "a", name: "a" }, { id: "b", name: "b" }];
  it("joins what lies in one place, but never a finding with a change or two devices", () => {
    const got = marks([entry("1", 1), entry("2", 1.1), entry("3", 1.1, { kind: "found", level: "unusual" }), entry("4", 1.1, { device_id: "b" }), entry("5", 60)], all, start, end);
    expect(got.map((m) => m.entries.map((e) => e.id))).toEqual([["1", "2"], ["3"], ["4"], ["5"]]);
    expect(got[0]!.t).toBe(end - HOUR);
  });
  it("loses nothing inside the period and shows nothing outside it", () => {
    const many = Array.from({ length: 3000 }, (_, n) => entry(String(n), n / 10));
    const got = marks(many, all, start, end), inside = many.filter((e) => Date.parse(e.at) >= start).length;
    expect(got.flatMap((m) => m.entries)).toHaveLength(inside);
    expect(got.length).toBeLessThanOrEqual(PLACES + 1);
  });
});

it("gives a gate to every midnight, to Mondays in a long period and to full hours in a day", () => {
  const week = gates(start, end);
  expect(week).toHaveLength(7);
  expect(week.every((g) => new Date(g.t).getHours() === 0)).toBe(true);
  const long = gates(end - 90 * 24 * HOUR, end);
  expect(long.length).toBeGreaterThan(11);
  expect(long.every((g) => new Date(g.t).getDay() === 1)).toBe(true);
  expect(gates(end - 24 * HOUR, end).length).toBeLessThanOrEqual(9);
});

it("keeps the lanes and the fog when a filter hides entries", () => {
  const data: Timeline = {
    start: new Date(start).toISOString(), end: new Date(end).toISOString(), truncated: false, silences_from: new Date(start).toISOString(),
    entries: [entry("1", 1), entry("2", 2, { device_id: null, kind: "system" })],
    silences: [{ device_id: "a", start: new Date(end - 5 * HOUR).toISOString(), end: new Date(end - 3 * HOUR).toISOString() }, { device_id: "unknown", start: new Date(start).toISOString(), end: new Date(end).toISOString() }],
  };
  const w = wake(data, [], [device("a")]);
  expect(w.lanes).toHaveLength(2);
  expect(w.marks).toEqual([]);
  expect(w.fog).toEqual([{ lane: 0, from: end - 5 * HOUR, to: end - 3 * HOUR }]);
});

it("filters by kind, device and every word", () => {
  const all = new Set<TimelineKind>(KINDS.map(([k]) => k)), list = [entry("Service added: Spooler", 1, { detail: "C:\\Temp" }), entry("Program added", 2, { device_id: "b" })];
  expect(matching(list, all, null, "temp SERVICE")).toHaveLength(1);
  expect(matching(list, all, "b", "")).toHaveLength(1);
  expect(matching(list, new Set(["found"]), null, "")).toHaveLength(0);
});

it("finds what had last happened at a moment", () => {
  const list = [entry("new", 1), entry("old", 5)];
  expect(lastBefore(list, null)).toBeUndefined();
  expect(lastBefore(list, end - 2 * HOUR)?.id).toBe("old");
  expect(lastBefore(list, end - 9 * HOUR)?.id).toBe("old");
});

it("tells an unusual finding from a serious one", () => {
  expect([toneOf({ kind: "found", level: "unusual" }), toneOf({ kind: "found", level: "malicious" }), toneOf({ kind: "decided", level: null })]).toEqual(["warn", "bad", "decided"]);
});
