import type { Incident, TimelineEntry } from "./api";
import { dateTime, EVIDENCE_TEXT } from "./facts";

const HOUR = 3_600_000, LONGEST = 90 * 24 * HOUR;

/** From some hours before the first event to some hours after the latest one, but never into the future. */
export function around(i: Pick<Incident, "events">, hours: number, now: number): { start: string; end: string } {
  const times = i.events.map((e) => Date.parse(e.first_at));
  const end = Math.min(now, Math.max(...times) + hours * HOUR);
  const start = Math.max(Math.min(...times) - hours * HOUR, end - LONGEST);
  return { start: new Date(start).toISOString(), end: new Date(end).toISOString() };
}

/** Oldest first, so that it reads as a story. The incident's own notes are shown elsewhere. */
export const story = (entries: TimelineEntry[]): TimelineEntry[] =>
  [...entries].filter((e) => !/^(Added a note to|Started) an incident/.test(e.title)).reverse();

/** The words of a kept entry. A copy, because the record itself is deleted after some months. */
export function keep(e: TimelineEntry): string {
  const source = e.evidence ? EVIDENCE_TEXT[e.evidence] : "From the audit log";
  return `Kept from ${dateTime(e.at)}: ${e.title}.${e.detail ? ` ${e.detail}` : ""} (${source})`.slice(0, 2000);
}
