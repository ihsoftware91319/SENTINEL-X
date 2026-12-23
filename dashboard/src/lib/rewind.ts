import type { ConnectionHistory, Item, SecurityEvent } from "./api";
import { radar, type Program } from "./radar";

/** Lists arrive about once a minute, so one still speaks for the time until the next. */
const HOLDS = 90_000;
const BETWEEN = 60_000;
const time = (iso: string) => Date.parse(iso);

/** Whether a list had arrived shortly before this moment. If not, nothing is known about it. */
export const known = (h: ConnectionHistory, t: number) => h.read.some(([from, to]) => time(from) <= t && t <= time(to) + HOLDS);

/** The moment itself, or the first list that arrived shortly after it. */
export const settle = (h: ConnectionHistory | undefined, t: number) =>
  !h || known(h, t) ? t : (h.read.map(([from]) => time(from)).find((from) => from > t && from <= t + HOLDS) ?? t);

/** Who was connected to whom at one moment. Null when no list tells. */
export function programsAt(h: ConnectionHistory, t: number, events: SecurityEvent[]): Program[] | null {
  const run = h.read.findLast(([from, to]) => time(from) <= t && t <= time(to) + HOLDS);
  if (!run) return null;
  // After the last list of a run, that list is what is known.
  const last = time(run[1]), moment = Math.min(t, last);
  const items = h.spans.filter((s) => time(s.first_at) <= moment && (time(s.last_at) >= moment || (moment < last && time(s.last_at) + BETWEEN > moment)))
    .map((s): Item => ({ key: "", process: s.program, pid: s.program === null ? null : 0, remote_address: s.address, remote_port: null, protocol: "tcp", state: "established" }));
  return radar(items, events).programs;
}

/** How many addresses were connected in each part of a period, at its fullest. Null where nothing is known. */
export function density(histories: ConnectionHistory[], from: number, to: number, count: number): (number | null)[] {
  const step = (to - from) / count;
  return Array.from({ length: count }, (_, n) => {
    const a = from + n * step, b = a + step;
    const inside = (start: string, end: string) => time(start) < b && time(end) >= a;
    const told = histories.filter((h) => h.read.some(([x, y]) => inside(x, y)));
    return told.length ? told.reduce((sum, h) => sum + new Set(h.spans.filter((s) => inside(s.first_at, s.last_at)).map((s) => s.address)).size, 0) : null;
  });
}

/** The next moment that playback shows. It passes over times of which nothing is known. */
export function nextMoment(histories: ConnectionHistory[], t: number, step: number, end: number): number | null {
  const next = t + step;
  if (next >= end) return null;
  if (histories.some((h) => known(h, next))) return next;
  const starts = histories.flatMap((h) => h.read.map(([from]) => time(from))).filter((x) => x > next && x < end);
  return starts.length ? Math.min(...starts) : null;
}
