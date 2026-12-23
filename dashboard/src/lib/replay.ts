import type { Action, Change, ConnectionHistory, SecurityEvent } from "./api";
import { ACTION_TEXT, describeChange } from "./facts";
import { names } from "./radar";

/** One recorded moment. Nothing between two of them is made up. */
export interface Step { at: number; title: string; detail: string; kind: "seen" | "link" | "nearby" | "decision" }

/** Changes this shortly before an event are shown next to it, as a coincidence and not as a cause. */
const BEFORE = 30 * 60_000;
const NEARBY = 5;
const MINUTE = 60_000;
const time = (iso: string) => Date.parse(iso);

/** What the records say about an event, in the order it happened. */
export function steps(e: SecurityEvent, others: SecurityEvent[], history: ConnectionHistory | undefined, changes: Change[], actions: Action[]): Step[] {
  const first = time(e.first_at), out: Step[] = [];
  for (const s of history?.spans ?? []) {
    if (!names(e, s.address, null)) continue;
    // Both come from lists that arrive once a minute, so a connection noted just after its event was there before it.
    const t = time(s.first_at), at = t > first && t - first < MINUTE ? first : t;
    const who = s.program ?? "A program that is not known";
    out.push({ at, kind: "link", title: `${who} was connected to ${s.address}`, detail: "From the connection history. The connection may be up to a minute older." });
  }
  const nearby = changes.filter((c) => { const t = time(c.at); return t <= first && t >= first - BEFORE; }).slice(0, NEARBY);
  for (const c of nearby) out.push({ at: time(c.at), kind: "nearby", title: describeChange(c).title, detail: "Happened shortly before. That does not prove a link." });
  out.push({ at: first, kind: "seen", title: e.title, detail: e.reason });
  for (const o of others) {
    if (o.id !== e.id && e.incident_id !== null && o.incident_id === e.incident_id) out.push({ at: time(o.first_at), kind: "seen", title: o.title, detail: "Part of the same incident." });
  }
  if (time(e.noticed_at) - first >= MINUTE) out.push({ at: time(e.noticed_at), kind: "seen", title: "SENTINEL X noticed it", detail: "The rules ran on the list that held it." });
  for (const a of actions) {
    if (a.device_id !== e.device_id || typeof a.target.address !== "string" || !names(e, a.target.address, null)) continue;
    out.push({ at: time(a.requested_at), kind: "decision", title: `Asked for: ${a.title}`, detail: a.origin === "policy" ? "Prepared by a policy, for you to decide." : "Asked for by you." });
    if (a.finished_at) out.push({ at: time(a.finished_at), kind: "decision", title: `${ACTION_TEXT[a.state]}: ${a.title}`, detail: a.result ?? "" });
  }
  if (time(e.last_at) - first >= MINUTE) out.push({ at: time(e.last_at), kind: "seen", title: "Seen for the last time so far", detail: "It still waits for your review." });
  return out.sort((a, b) => a.at - b.at);
}
