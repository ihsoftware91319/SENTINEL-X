import type { Coverage, Device, Item, SecurityEvent } from "./api";
import { nodeChecks, type Check } from "./facts";
import { SPOTS } from "./places";
import type { Program } from "./radar";

/** What the main screen shows: devices, walls around a device, programs inside. Drawn by world.ts, or by scene.ts where 3D is missing. */

export interface Wall { name: string; state: Check["state"]; checks: Check[]; r: number }
export interface Ship { id: string; name: string; program: Program; angle: number; size: number; tone: "plain" | "warn" | "bad"; ends: End[] }
export interface End { address: string; angle: number; r: number; tone: Ship["tone"]; active: boolean }
export interface Signal { id: number; title: string; angle: number; tone: "warn" | "bad" }
export interface Body {
  id: string; name: string; phone: boolean; live: boolean; state: Check["state"]; x: number; y: number; r: number;
  walls: Wall[]; ships: Ship[]; hidden: number; signals: Signal[];
}
/** Past is set while the picture shows an earlier moment. Then nothing moves along the lines. */
export interface Space { bodies: Body[]; hub: boolean; edge: number; past: boolean }

/** Where the camera is. Kept in the address of the page, so Back flies out again. */
export interface Place { device?: string; program?: string; event?: number; wall?: number; spot?: string }

export const WALL_R = [1, 0.86, 0.72] as const;
export const SHIP_R = 0.47;
export const SIGNAL_R = 0.64;
export const REACH_R = { local: 1.13, internet: 1.28 } as const;
export const MAX_SHIPS = 12;
const MAX_ENDS = 12;
const MAX_SIGNALS = 8;
export const UNKNOWN_PROGRAM = "?";
const TAU = Math.PI * 2;
const GAP = 1.1; // Kept free at the bottom of a device for the names of its walls.

const WORST: Check["state"][] = ["ok", "unknown", "warn", "bad"];
export const worst = (states: Check["state"][]): Check["state"] =>
  states.reduce((a, b) => (WORST.indexOf(b) > WORST.indexOf(a) ? b : a), "ok");
export const toneOf = (level: SecurityEvent["level"]): "warn" | "bad" => (level === "unusual" ? "warn" : "bad");
export const programId = (p: Program) => p.name ?? UNKNOWN_PROGRAM;

/** The device's own checks, as three walls from the outside in. Which checks belong together is fixed. */
export function walls(device: Device, rows: Coverage[], now: number): Wall[] {
  const checks = nodeChecks(device, rows, now);
  const wall = (name: string, labels: string[], n: number): Wall => {
    const own = checks.filter((c) => labels.includes(c.label));
    return { name, checks: own, state: worst(own.map((c) => c.state)), r: WALL_R[n]! };
  };
  return device.platform === "android"
    ? [wall("Own checks", ["Own checks", "USB debugging"], 0), wall("Lock and storage", ["Screen lock", "Storage"], 1), wall("Android updates", ["Security patch"], 2)]
    : [wall("Firewall", ["Firewall"], 0), wall("Antivirus", ["Antivirus", "Tamper lock", "Virus list"], 1), wall("Threat rules", ["Threat rules"], 2)];
}

const spread = (n: number, count: number) => Math.PI / 2 + GAP / 2 + ((n + 0.5) * (TAU - GAP)) / count;

function ships(programs: Program[]): Ship[] {
  // The most serious come first in the list. In order of name, a program keeps its place while others come and go.
  const shown = programs.slice(0, MAX_SHIPS).sort((a, b) => Number(a.name === null) - Number(b.name === null) || String(a.name).localeCompare(String(b.name)));
  const slot = (TAU - GAP) / Math.max(1, shown.length);
  return shown.map((program, n) => {
    const angle = spread(n, shown.length);
    const peers = [...program.peers].sort((a, b) => Number(!!b.event) - Number(!!a.event)).slice(0, MAX_ENDS)
      .sort((a, b) => a.address.localeCompare(b.address, "en", { numeric: true }));
    const step = Math.min(0.07, (slot * 0.86) / peers.length);
    const levels = program.peers.flatMap((p) => (p.event ? [toneOf(p.event.level)] : []));
    return {
      id: programId(program), name: program.name ?? "Program not known", program, angle, size: Math.min(0.105, slot * SHIP_R * 0.4),
      tone: levels.includes("bad") ? "bad" : levels.length ? "warn" : "plain",
      ends: peers.map((p, i) => ({
        address: p.address, active: p.active, r: REACH_R[p.reach], tone: p.event ? toneOf(p.event.level) : "plain",
        angle: angle + (i - (peers.length - 1) / 2) * step,
      })),
    };
  });
}

/** Events that belong to no drawn program get their own mark inside the device. */
function signals(events: SecurityEvent[], drawn: Ship[]): Signal[] {
  const tied = new Set(drawn.flatMap((s) => s.program.peers.flatMap((p) => (p.event ? [p.event.id] : []))));
  const loose = events.filter((e) => !tied.has(e.id)).sort((a, b) => Number(toneOf(a.level) === "warn") - Number(toneOf(b.level) === "warn") || b.id - a.id).slice(0, MAX_SIGNALS);
  // Between two programs, so a mark never covers one.
  const slots = Math.max(1, drawn.length);
  return loose.map((e, n) => ({
    id: e.id, title: e.title, tone: toneOf(e.level),
    angle: drawn.length ? spread((((n * Math.ceil(slots / loose.length)) % slots) + 0.5 + Math.floor(n / slots) * 0.2) % slots, slots) : spread(n, loose.length),
  }));
}

export interface Input { device: Device; name: string; programs: Program[]; events: SecurityEvent[] }

/** The state of the walls is not kept, so for an earlier moment they are drawn as unknown. */
const forgotten = (own: Wall[]): Wall[] => own.map((w) => ({ ...w, state: "unknown", checks: [] }));

/** Tall is for a narrow screen, where two devices stand above each other. Told names the devices of which an earlier moment is known. */
export function space(inputs: Input[], rows: Coverage[], now: number, tall = false, told: Set<string> | null = null): Space {
  const n = inputs.length;
  const far = n < 2 ? 0 : Math.max(200, 165 / Math.sin(Math.PI / n));
  const start = tall || n > 2 ? -Math.PI / 2 : Math.PI;
  return {
    past: told !== null, hub: n > 1, edge: far + 160,
    bodies: inputs.map(({ device, name, programs, events }, i): Body => {
      const own = told ? forgotten(walls(device, rows, now)) : walls(device, rows, now), phone = device.platform === "android", drawn = ships(programs);
      const marks = signals(events, drawn);
      const alarm = events.some((e) => toneOf(e.level) === "bad") ? "bad" : events.length ? "warn" : "ok";
      return {
        id: device.id, name, phone, live: told ? told.has(device.id) : device.presence === "online", state: worst([alarm, ...own.map((w) => w.state)]),
        x: far * Math.cos(start + (i * TAU) / n), y: far * Math.sin(start + (i * TAU) / n), r: phone ? 74 : 100,
        walls: own, ships: drawn, hidden: programs.length - drawn.length, signals: marks,
      };
    }),
  };
}

/** The program an event is drawn on, if any. */
export const shipOf = (body: Body, event: number): Ship | undefined => body.ships.find((s) => s.program.peers.some((p) => p.event?.id === event));

export function parsePlace(query: URLSearchParams): Place {
  const device = query.get("device") ?? undefined;
  if (!device) { const spot = SPOTS.find((s) => s.id === query.get("spot")); return spot ? { spot: spot.id } : {}; }
  const number = (key: string) => { const v = query.get(key); return v !== null && /^\d{1,9}$/.test(v) ? Number(v) : undefined; };
  return { device, program: query.get("program") ?? undefined, event: number("event"), wall: number("wall") };
}

export function placeHref(p: Place): string {
  if (!p.device) return p.spot ? `/?spot=${p.spot}` : "/";
  const query = new URLSearchParams({ device: p.device });
  if (p.event !== undefined) query.set("event", String(p.event));
  else if (p.program !== undefined) query.set("program", p.program);
  else if (p.wall !== undefined) query.set("wall", String(p.wall));
  return `/?${query}`;
}

/** One step out. */
export const outside = (p: Place): Place => (p.program !== undefined || p.event !== undefined || p.wall !== undefined ? { device: p.device } : {});

/** Memory of all processes with one name, or null when none of them could be read. */
export function memoryOf(processes: Item[], name: string): { bytes: number; count: number; exe: string | null } | null {
  const own = processes.filter((p) => p.name === name);
  const read = own.filter((p) => typeof p.memory_bytes === "number");
  if (read.length === 0) return null;
  const exe = own.find((p) => typeof p.exe === "string")?.exe;
  return { bytes: read.reduce((sum, p) => sum + Number(p.memory_bytes), 0), count: own.length, exe: typeof exe === "string" ? exe : null };
}
