import type { Device, TimelineEntry, TimelineKind, Timeline } from "./api";
import { deviceName } from "./scope";

/** The timeline as water behind a ship: now is at the city, and every hour further back lies further out. Drawn by voyage.ts. */

export type Tone = "bad" | "warn" | "changed" | "decided" | "system";
export interface Lane { id: string | null; name: string }
/** Things of one kind that happened close together on one lane. */
export interface Mark { key: string; lane: number; t: number; tone: Tone; entries: TimelineEntry[] }
export interface Gate { t: number; name: string }
export interface Wake { start: number; end: number; lanes: Lane[]; marks: Mark[]; gates: Gate[]; fog: { lane: number; from: number; to: number }[]; knownFrom: number }

export const DAYS = [[1, "24 hours"], [7, "7 days"], [30, "30 days"], [90, "90 days"]] as const;
export const KINDS: [TimelineKind, string][] = [["found", "Found"], ["changed", "Changed"], ["decided", "Decided"], ["system", "Access"]];
/** So many places a thing can lie in one behind the other. Two that share one are drawn as one, with their number. */
export const PLACES = 90;
const HOUR = 3_600_000, DAY = 24 * HOUR;
const time = (iso: string) => Date.parse(iso);

export const toneOf = (e: Pick<TimelineEntry, "kind" | "level">): Tone => (e.kind === "found" ? (e.level === "unusual" ? "warn" : "bad") : e.kind);

/** One lane for each device, and one for SENTINEL X itself when it has something. */
export function lanes(entries: TimelineEntry[], devices: Device[]): Lane[] {
  const used = new Set(entries.map((e) => e.device_id));
  const own = devices.filter((d) => d.status === "active" || used.has(d.id)).map((d): Lane => ({ id: d.id, name: deviceName(d) }));
  return used.has(null) || own.length === 0 ? [...own, { id: null, name: "SENTINEL X" }] : own;
}

export function marks(entries: TimelineEntry[], all: Lane[], start: number, end: number): Mark[] {
  const out = new Map<string, Mark>(), step = (end - start) / PLACES;
  for (const e of entries) {
    const lane = all.findIndex((l) => l.id === e.device_id), t = time(e.at), tone = toneOf(e);
    if (lane < 0 || t < start || t > end) continue;
    const key = `${lane}:${tone}:${Math.floor((end - t) / step)}`, found = out.get(key);
    if (found) found.entries.push(e);
    // Entries come newest first, so the newest one gives the place.
    else out.set(key, { key, lane, t, tone, entries: [e] });
  }
  return [...out.values()];
}

/** Midnights, or full hours on a single day, or Mondays in a long period. In local time, whatever the clock changes do. */
export function gates(start: number, end: number): Gate[] {
  const days = (end - start) / DAY, out: Gate[] = [], d = new Date(start);
  if (days <= 1.1) {
    for (d.setMinutes(0, 0, 0); d.getTime() < end; d.setTime(d.getTime() + HOUR)) {
      if (d.getTime() >= start && d.getHours() % 3 === 0) out.push({ t: d.getTime(), name: d.toLocaleTimeString(undefined, { hour: "2-digit", minute: "2-digit" }) });
    }
    return out;
  }
  d.setHours(24, 0, 0, 0);
  for (; d.getTime() < end; d.setDate(d.getDate() + 1)) {
    if (days > 32 && d.getDay() !== 1) continue;
    out.push({ t: d.getTime(), name: d.toLocaleDateString(undefined, { weekday: "short", day: "numeric", month: "short" }) });
  }
  return out;
}

export function wake(data: Timeline, shown: TimelineEntry[], devices: Device[]): Wake {
  const start = time(data.start), end = time(data.end), all = lanes(data.entries, devices);
  return {
    start, end, lanes: all, marks: marks(shown, all, start, end), gates: gates(start, end), knownFrom: time(data.silences_from),
    fog: data.silences.flatMap((s) => { const lane = all.findIndex((l) => l.id === s.device_id); return lane < 0 ? [] : [{ lane, from: time(s.start), to: time(s.end) }]; }),
  };
}

export function matching(entries: TimelineEntry[], kinds: ReadonlySet<TimelineKind>, device: string | null, search: string): TimelineEntry[] {
  const words = search.toLowerCase().split(/\s+/).filter(Boolean);
  return entries.filter((e) => kinds.has(e.kind) && (device === null || e.device_id === device) && words.every((w) => `${e.title} ${e.detail}`.toLowerCase().includes(w)));
}

/** The newest entry that had happened at a moment. Entries come newest first. */
export const lastBefore = (entries: TimelineEntry[], t: number | null): TimelineEntry | undefined =>
  t === null ? undefined : entries.find((e) => time(e.at) <= t) ?? entries.at(-1);
