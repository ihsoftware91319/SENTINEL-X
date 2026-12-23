import { expect, it } from "vitest";
import type { ConnectionHistory, SecurityEvent } from "./api";
import { density, nextMoment, programsAt, settle } from "./rewind";

const start = Date.parse("2026-12-23T10:00:00Z"), at = (min: number) => start + min * 60_000, iso = (min: number) => new Date(at(min)).toISOString();
const h: ConnectionHistory = {
  read: [[iso(0), iso(10)], [iso(60), iso(70)]], truncated: false,
  spans: [
    { program: "a.exe", address: "8.8.8.8", first_at: iso(0), last_at: iso(10) },
    { program: "b.exe", address: "1.1.1.1", first_at: iso(5), last_at: iso(6) },
    { program: null, address: "192.168.1.9", first_at: iso(60), last_at: iso(60) },
  ],
};
const names = (min: number) => programsAt(h, at(min), [])?.map((p) => p.name).sort();

it("shows who was connected at a moment, and nothing for a time without reports", () => {
  expect(names(4)).toEqual(["a.exe"]);
  expect(names(5)).toEqual(["a.exe", "b.exe"]);
  expect(names(8)).toEqual(["a.exe"]);
  expect(names(11)).toEqual(["a.exe"]); // The last list still speaks until the next one is due.
  expect(names(30)).toBeUndefined();
  expect(names(60)).toEqual([null]);
  expect(names(65)).toEqual([]); // Lists arrived, but nothing was connected.
  expect(names(-1)).toBeUndefined();
});

it("marks an address that an event names", () => {
  const event = { id: 1, title: "x", facts: [], seen: ["Connected to 8.8.8.8:443"], level: "suspicious" } as unknown as SecurityEvent;
  expect(programsAt(h, at(4), [event])![0]!.peers[0]!.event).toMatchObject({ id: 1 });
});

it("settles on a list that arrived just after a moment, but not on a late one", () => {
  expect(settle(h, at(59))).toBe(at(60));
  expect(settle(h, at(40))).toBe(at(40));
  expect(settle(h, at(3))).toBe(at(3));
});

it("counts addresses per part, and leaves a gap where nothing is known", () => {
  expect(density([h], at(0), at(80), 8)).toEqual([2, 1, null, null, null, null, 1, 0]);
  expect(density([], at(0), at(80), 2)).toEqual([null, null]);
});

it("plays on, jumps over gaps and stops at the end", () => {
  expect(nextMoment([h], at(4), 60_000, at(80))).toBe(at(5));
  expect(nextMoment([h], at(12), 60_000, at(80))).toBe(at(60));
  expect(nextMoment([h], at(72), 60_000, at(80))).toBeNull();
});
