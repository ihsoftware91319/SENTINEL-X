import { expect, test } from "vitest";
import type { Incident, TimelineEntry } from "./api";
import { around, keep, story } from "./investigate";

const events = (...at: string[]) => ({ events: at.map((first_at) => ({ first_at })) }) as unknown as Incident;
const entry = (over: Partial<TimelineEntry>): TimelineEntry => ({
  id: "change-1", kind: "changed", at: "2027-01-01T10:00:00Z", since: null, until: null, title: "Service added: x", detail: "", device_id: "d",
  level: null, evidence: "REAL_OBSERVATION", event_id: null, state: null, ...over,
});

test("the window lies around the events and ends now at the latest", () => {
  const now = Date.parse("2027-01-01T12:30:00Z");
  expect(around(events("2027-01-01T10:00:00Z", "2027-01-01T12:00:00Z"), 1, now)).toEqual({ start: "2027-01-01T09:00:00.000Z", end: "2027-01-01T12:30:00.000Z" });
  const long = around(events("2026-01-01T00:00:00Z", "2027-01-01T00:00:00Z"), 1, now);
  expect(Date.parse(long.end) - Date.parse(long.start)).toBe(90 * 86_400_000);
});

test("the story starts with the oldest and leaves out its own notes", () => {
  const rows = [entry({ id: "b", title: "Added a note to an incident: x" }), entry({ id: "c" }), entry({ id: "a" })];
  expect(story(rows).map((e) => e.id)).toEqual(["a", "c"]);
});

test("a kept entry says where it is from", () => {
  expect(keep(entry({ detail: "C:\\x.exe" }))).toMatch(/Service added: x\. C:\\x\.exe \(Real observation\)$/);
  expect(keep(entry({ evidence: null }))).toContain("(From the audit log)");
  expect(keep(entry({ detail: "x".repeat(5000) }))).toHaveLength(2000);
});
