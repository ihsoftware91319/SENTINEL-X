import type { HomeDevice, Item, Traffic } from "./api";

const HOUR = 3_600_000;
export interface Bar { t: number; value: number | null }

/** One bar for each hour of the period. An hour without a report is unknown, which is not zero. */
export function bars(traffic: Traffic, field: "received" | "sent", now: number): Bar[] {
  const known = new Map(traffic.hours.map((h) => [Date.parse(h.at), h[field]]));
  const out: Bar[] = [];
  for (let t = Math.floor(Date.parse(traffic.since) / HOUR) * HOUR; t <= now; t += HOUR) out.push({ t, value: known.get(t) ?? null });
  return out;
}

export const total = (t: Traffic, field: "received" | "sent"): number =>
  t.hours.reduce((sum, h) => sum + h[field], t[`unplaced_${field}`]);

/**
 * Programs that are connected to an address a name stands for. Many names can share one address, so this says who
 * could have asked, not who did.
 */
export function programsOf(name: Item, connections: Item[]): string[] {
  const addresses = new Set(String(name.addresses ?? "").split(", ").filter(Boolean));
  const found = connections.filter((c) => c.process && addresses.has(String(c.remote_address))).map((c) => String(c.process));
  return [...new Set(found)].sort();
}

export function homeName(d: HomeDevice): string {
  return d.label ?? (d.router ? "Your router" : d.name ?? "Device without a name");
}

/** New ones first, then the router, then who was seen last. */
export function homeOrder(rows: HomeDevice[]): HomeDevice[] {
  const rank = (d: HomeDevice) => (d.state === "new" ? 0 : d.router ? 1 : 2);
  return [...rows].sort((a, b) => rank(a) - rank(b) || b.last_at.localeCompare(a.last_at) || a.id - b.id);
}
