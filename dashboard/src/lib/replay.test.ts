import { expect, it } from "vitest";
import type { Action, Actions, Change, ConnectionHistory, SecurityEvent } from "./api";
import { fresh, waitingKeys } from "./calm";
import type { Situation } from "./facts";
import { steps } from "./replay";

const start = Date.parse("2026-12-23T10:00:00Z"), iso = (min: number) => new Date(start + min * 60_000).toISOString();
const event = (over: Partial<SecurityEvent> = {}) => ({
  id: 1, device_id: "pc", title: "powershell.exe is connected to the internet", reason: "why", facts: [], seen: ["Connected to 8.8.8.8:443"],
  first_at: iso(10), last_at: iso(10), noticed_at: iso(10), incident_id: null, ...over,
}) as SecurityEvent;
const history: ConnectionHistory = {
  read: [[iso(0), iso(60)]], truncated: false,
  spans: [{ program: "powershell.exe", address: "8.8.8.8", first_at: iso(10.1), last_at: iso(20) }, { program: "a.exe", address: "8.8.8.80", first_at: iso(9), last_at: iso(20) }],
};
const change = (min: number, name: string) => ({ id: min, at: iso(min), kind: "software", change: "added", name, before: null, after: { key: name, name } }) as unknown as Change;
const block = (over: Partial<Action>) => ({ id: "a", device_id: "pc", title: "Block 8.8.8.8", target: { address: "8.8.8.8" }, origin: "owner", state: "done", requested_at: iso(30), finished_at: iso(31), result: null, ...over }) as Action;

it("puts recorded moments in order, and only those that belong to the event", () => {
  const found = steps(event(), [], history, [], [block({}), block({ target: { address: "8.8.8.80" } }), block({ device_id: "other" })]);
  expect(found.map((s) => [s.kind, (s.at - start) / 60_000])).toEqual([["link", 10], ["seen", 10], ["decision", 30], ["decision", 31]]);
  expect(found[0]!.title).toBe("powershell.exe was connected to 8.8.8.8");
});

it("shows changes shortly before as a coincidence, never later or much older ones", () => {
  const found = steps(event(), [], undefined, [change(5, "Tool"), change(15, "Later"), change(-60, "Old")], []);
  expect(found.map((s) => s.kind)).toEqual(["nearby", "seen"]);
  expect(found[0]!.detail).toContain("does not prove a link");
});

it("adds events of the same incident, and has one step when nothing else is recorded", () => {
  expect(steps(event(), [event()], undefined, [], [])).toHaveLength(1);
  const found = steps(event({ incident_id: 4 }), [event({ id: 2, incident_id: 4, title: "Other", first_at: iso(12) }), event({ id: 3, incident_id: 5 })], undefined, [], []);
  expect(found.map((s) => s.title)).toEqual(["powershell.exe is connected to the internet", "Other"]);
});

it("wakes calm mode for something new, not for what was already waiting", () => {
  const state = { issues: [{ id: "pc:firewall" }] } as unknown as Situation, waiting = { waiting: [{ id: "x", state: "waiting" }, { id: "y", state: "approved" }] } as unknown as Actions;
  const before = waitingKeys(state, [event()], waiting);
  expect(before).toEqual(["event:1", "issue:pc:firewall", "action:x"]);
  expect(fresh(new Set(before), before)).toBeUndefined();
  expect(fresh(new Set(before), waitingKeys(state, [event({ id: 2 }), event()], waiting))).toBe("event:2");
  expect(fresh(new Set(before), [])).toBeUndefined();
});
