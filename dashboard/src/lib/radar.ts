import type { Item, SecurityEvent, ThreatLevel } from "./api";
import { endpoint, exposure } from "./facts";

export type Reach = "device" | "local" | "internet";

/** How far a connection goes, judged from the address alone. Nothing is looked up. */
export function reach(address: string): Reach {
  const host = address.split("%")[0]!.toLowerCase().replace(/^::ffff:(?=\d+\.)/, "");
  if (host.includes(":")) {
    if (host === "::1" || host === "::") return "device";
    return /^(f[cd]|fe[89ab]|ff)/.test(host) ? "local" : "internet";
  }
  const [a = 0, b = 0] = host.split(".").map(Number);
  if (a === 127 || a === 0) return "device";
  const near = a === 10 || (a === 172 && b >= 16 && b < 32) || (a === 192 && b === 168) || (a === 169 && b === 254)
    || (a === 100 && b >= 64 && b < 128) || a >= 224;
  return near ? "local" : "internet";
}

export interface Peer {
  address: string; reach: "local" | "internet"; ports: number[]; connections: number; active: boolean;
  /** The most serious open security event that names this address. */
  event: { id: number; title: string; level: ThreatLevel } | null;
}
/** Null is the group of connections that the system does not link to a program. */
export interface Program { name: string | null; peers: Peer[]; connections: number }
export interface OpenPort { port: number; protocol: string; program: string | null }
export interface Radar { programs: Program[]; inside: number; open: OpenPort[] }

const SERIOUS: ThreatLevel[] = ["unusual", "suspicious", "malicious"];

/** Whether an event names this address, never as a part of a longer one. Without a port, any port counts. */
export function names(event: SecurityEvent, address: string, port: number | null): boolean {
  const bare = endpoint(address, "");
  return [event.title, ...event.facts.map((f) => f.value), ...event.seen].some((t) => t.split(/[\s,;()]+/).some((part) => {
    const word = part.replace(/\.$/, "");
    return word === address || (port === null ? word.startsWith(bare) : word === endpoint(address, port));
  }));
}

/** Arranges one snapshot of connections by program and by who is on the other side. */
export function radar(items: Item[], events: SecurityEvent[]): Radar {
  const programs = new Map<string | null, Map<string, Peer>>();
  const open = new Map<string, OpenPort>();
  let inside = 0;
  for (const i of items) {
    const name = i.process === null || i.process === undefined || i.pid === null ? null : String(i.process);
    if (typeof i.remote_address !== "string") {
      if (exposure(i).startsWith("Open to the network")) {
        open.set(`${i.protocol}:${i.local_port}`, { port: Number(i.local_port), protocol: String(i.protocol), program: name });
      }
      continue;
    }
    const where = reach(i.remote_address);
    if (where === "device") { inside++; continue; }
    const peers = programs.get(name) ?? new Map<string, Peer>();
    programs.set(name, peers);
    const peer = peers.get(i.remote_address) ?? { address: i.remote_address, reach: where, ports: [], connections: 0, active: false, event: null };
    peers.set(i.remote_address, peer);
    peer.connections++;
    peer.active ||= i.state === "established" || i.protocol === "udp";
    if (typeof i.remote_port === "number" && !peer.ports.includes(i.remote_port)) peer.ports.push(i.remote_port);
    for (const e of events) {
      if (names(e, i.remote_address, typeof i.remote_port === "number" ? i.remote_port : null) && (!peer.event || SERIOUS.indexOf(e.level) > SERIOUS.indexOf(peer.event.level))) peer.event = { id: e.id, title: e.title, level: e.level };
    }
  }
  return {
    inside,
    open: [...open.values()].sort((a, b) => a.port - b.port),
    programs: [...programs].map(([name, peers]) => ({
      name, peers: [...peers.values()].sort((a, b) => a.address.localeCompare(b.address, "en", { numeric: true })),
      connections: [...peers.values()].reduce((n, p) => n + p.connections, 0),
    })).sort((a, b) => Number(b.peers.some((p) => p.event)) - Number(a.peers.some((p) => p.event)) || b.peers.length - a.peers.length || String(a.name).localeCompare(String(b.name))),
  };
}

export interface Dot { peer: Peer; x: number; y: number }
export interface Sector { program: Program; hub: { x: number; y: number }; label: { x: number; y: number; right: boolean }; dots: Dot[]; hidden: number }

export const RING = { hub: 86, local: 146, internet: 236, label: 268 };
export const MAX_SECTORS = 12;
const NAMES = 0.7; // Kept free at the bottom for the names of the rings.
const OTHER = 0.5; // And this much for each other device.
const LEAST = 0.28;
export const MAX_OTHERS = 4;
const ROWS = [0, 14, -14];

export const at = (angle: number, r: number) => ({ x: r * Math.sin(angle), y: -r * Math.cos(angle) });

const gap = (others: number) => NAMES + OTHER * Math.min(others, MAX_OTHERS);
/** Where the names of the rings stand, and the other devices. */
export const namesAngle = (others: number) => Math.PI + gap(others) / 2 - NAMES / 2;
export const otherAngle = (n: number, others: number) => Math.PI - gap(others) / 2 + OTHER * (n + 0.5);

/** Gives each program a slice of the circle. The distance from the centre is how far a connection goes. */
export function layout(programs: Program[], others = 0): Sector[] {
  const free = gap(others);
  // In order of name, so a program keeps its place while its connections come and go.
  const shown = programs.slice(0, MAX_SECTORS).sort((a, b) => Number(a.name === null) - Number(b.name === null) || String(a.name).localeCompare(String(b.name)));
  const total = shown.reduce((n, p) => n + p.peers.length, 0);
  const spare = 2 * Math.PI - free - LEAST * shown.length;
  let start = Math.PI + free / 2;
  const sectors = shown.map((program): Sector => {
    const width = LEAST + (spare * program.peers.length) / total;
    const middle = start + width / 2;
    start += width;
    const dots: Dot[] = [];
    let hidden = 0;
    for (const ring of ["local", "internet"] as const) {
      const peers = program.peers.filter((p) => p.reach === ring);
      const perRow = Math.max(1, Math.floor((width * 0.86 * RING[ring]) / 15));
      const room = perRow * ROWS.length;
      // A named address is never among the ones left out.
      const drawn = peers.length > room ? [...peers].sort((a, b) => Number(!!b.event) - Number(!!a.event)).slice(0, room) : peers;
      hidden += peers.length - drawn.length;
      drawn.forEach((peer, n) => {
        const row = Math.floor(n / perRow);
        const inRow = Math.min(perRow, drawn.length - row * perRow);
        const step = Math.min(24, (width * 0.86 * RING[ring]) / inRow) / RING[ring];
        dots.push({ peer, ...at(middle + ((n % perRow) - (inRow - 1) / 2) * step, RING[ring] + ROWS[row]!) });
      });
    }
    const label = at(middle, RING.label);
    return { program, hub: at(middle, RING.hub), label: { ...label, right: Math.sin(middle) >= 0 }, dots, hidden };
  });
  for (const right of [true, false]) {
    const side = sectors.filter((s) => s.label.right === right).sort((a, b) => a.label.y - b.label.y);
    side.forEach((s, n) => { if (n) s.label.y = Math.max(s.label.y, side[n - 1]!.label.y + 19); });
  }
  return sectors;
}
