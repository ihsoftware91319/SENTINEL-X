import type { Item } from "./api";

export interface Lists { processes: Item[]; connections: Item[]; startup: Item[]; privacy: Item[] }
export interface Running {
  key: string; name: string; path: string | null; copies: number; /** Null when Windows showed it for none of them. */ memory: number | null; accounts: string[];
  /** Addresses on the internet or at home that it is connected to right now. */
  addresses: string[];
  /** Ports on which it waits for others. */
  ports: number[];
  starts: string[]; uses: string[];
}

const text = (v: Item[string] | undefined) => (typeof v === "string" && v ? v : null);
/** Windows does not tell capital letters apart in paths. Linux does, where it only joins two files with almost one name. */
const same = (path: string) => path.replaceAll("/", "\\").toLowerCase();

/** The lists of one computer put together, one row for each program file. Without a path, programs are told apart by name only. */
export function runningPrograms(lists: Lists): Running[] {
  const rows = new Map<string, Running>(), byPid = new Map<unknown, Running>();
  for (const p of lists.processes) {
    const name = text(p.name) ?? "Without a name", path = text(p.path), key = path ? same(path) : `name:${name.toLowerCase()}`;
    let row = rows.get(key);
    if (!row) rows.set(key, (row = { key, name, path, copies: 0, memory: null, accounts: [], addresses: [], ports: [], starts: [], uses: [] }));
    row.copies++;
    if (typeof p.memory_bytes === "number") row.memory = (row.memory ?? 0) + p.memory_bytes;
    const user = text(p.user);
    if (user && !row.accounts.includes(user)) row.accounts.push(user);
    byPid.set(p.pid, row);
  }
  for (const c of lists.connections) {
    // A number is given out again after a program ends, so the name has to fit too.
    const row = c.pid === null ? undefined : byPid.get(c.pid);
    if (!row || (c.process && String(c.process).toLowerCase() !== row.name.toLowerCase())) continue;
    const address = text(c.remote_address), port = c.local_port;
    if (address) { if (!row.addresses.includes(address)) row.addresses.push(address); }
    else if (typeof port === "number" && !row.ports.includes(port)) row.ports.push(port);
  }
  for (const row of rows.values()) {
    row.ports.sort((a, b) => a - b);
    if (!row.path) continue;
    const path = same(row.path);
    row.starts = lists.startup.filter((s) => s.enabled !== false && same(String(s.command ?? "")).includes(path)).map((s) => String(s.name));
    row.uses = [...new Set(lists.privacy.filter((u) => u.path && u.last_start !== null && same(String(u.path)) === path).map((u) => String(u.resource)))].sort();
  }
  return [...rows.values()].sort((a, b) => b.addresses.length - a.addresses.length || b.ports.length - a.ports.length || (b.memory ?? 0) - (a.memory ?? 0) || a.name.localeCompare(b.name));
}

export const FILTERS = { all: "All", connected: "Connected", waiting: "Waiting for others", starts: "Start by themselves", uses: "Used camera, microphone or location" } as const;
export type Filter = keyof typeof FILTERS;

export const fits = (r: Running, filter: Filter): boolean =>
  filter === "all" || (filter === "connected" ? r.addresses : filter === "waiting" ? r.ports : filter === "starts" ? r.starts : r.uses).length > 0;
