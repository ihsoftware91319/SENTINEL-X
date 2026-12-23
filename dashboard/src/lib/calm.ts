import type { Actions, SecurityEvent } from "./api";
import type { Situation } from "./facts";

/** A name for each thing that waits for the owner, so that a new one can be told from the old ones. */
export const waitingKeys = (s: Situation, events: SecurityEvent[], actions: Actions | undefined): string[] => [
  ...events.map((e) => `event:${e.id}`), ...s.issues.map((f) => `issue:${f.id}`),
  ...(actions?.waiting ?? []).filter((a) => a.state === "waiting").map((a) => `action:${a.id}`),
];

export const fresh = (before: ReadonlySet<string>, now: string[]): string | undefined => now.find((k) => !before.has(k));
