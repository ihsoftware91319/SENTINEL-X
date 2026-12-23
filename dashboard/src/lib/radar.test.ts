import { expect, it } from "vitest";
import type { Item, SecurityEvent } from "./api";
import { layout, MAX_SECTORS, radar, reach } from "./radar";

const connection = (over: Partial<Item>): Item => ({
  key: "k", protocol: "tcp", local_address: "192.168.1.5", local_port: 50000, remote_address: "93.184.216.34", remote_port: 443,
  state: "established", pid: 7, process: "browser.exe", ...over,
} as Item);
const event = (over: Partial<SecurityEvent>) => ({ title: "", facts: [], seen: [], level: "unusual", ...over }) as SecurityEvent;

it("tells this device, the local network and the internet apart", () => {
  for (const a of ["127.0.0.1", "::1", "::ffff:127.0.0.1"]) expect(reach(a)).toBe("device");
  for (const a of ["192.168.10.2", "10.0.0.1", "172.31.0.1", "169.254.1.1", "100.64.0.1", "fe80::1%eth0", "fd00::1", "239.255.255.250", "::ffff:192.168.1.1"]) expect(reach(a)).toBe("local");
  for (const a of ["8.8.8.8", "172.32.0.1", "100.128.0.1", "2606:4700::1111", "::ffff:8.8.8.8"]) expect(reach(a)).toBe("internet");
});

it("groups by program and address, and keeps unknown programs apart", () => {
  const r = radar([
    connection({}), connection({ remote_port: 80, state: "time_wait" }), connection({ remote_address: "192.168.1.1", remote_port: 53, protocol: "udp", state: null }),
    connection({ pid: null, process: null, state: "time_wait" }), connection({ remote_address: "127.0.0.1" }),
    connection({ remote_address: null, remote_port: null, state: "listen", local_address: "0.0.0.0", local_port: 445 }),
    connection({ remote_address: null, remote_port: null, state: "listen", local_address: "127.0.0.1", local_port: 8000 }),
  ], []);
  expect(r.programs.map((p) => [p.name, p.connections])).toEqual([["browser.exe", 3], [null, 1]]);
  expect(r.programs[0]!.peers.find((p) => p.reach === "internet")).toMatchObject({ ports: [443, 80], connections: 2, active: true });
  expect(r.programs[1]!.peers[0]!.active).toBe(false);
  expect(r.inside).toBe(1);
  expect(r.open.map((o) => o.port)).toEqual([445]);
});

it("marks an address only when an open event names exactly that address", () => {
  const items = [connection({}), connection({ remote_address: "3.184.216.34" })];
  const r = radar(items, [
    event({ level: "unusual", title: "a", seen: ["Connected to 93.184.216.34:443"] }),
    event({ level: "malicious", title: "browser.exe is connected to a listed address: 93.184.216.34" }),
  ]);
  const marked = r.programs[0]!.peers.filter((p) => p.event);
  expect(marked.map((p) => [p.address, p.event!.level])).toEqual([["93.184.216.34", "malicious"]]);
});

it("places every address or counts it as left out, without overlaps", () => {
  const items = Array.from({ length: 20 }, (_, p) => Array.from({ length: p * 6 + 1 }, (_, n) =>
    connection({ process: `p${p}`, remote_address: `${n % 9 ? "8.8" : "10.0"}.${p}.${n}` }))).flat();
  const { programs } = radar(items, []);
  for (const others of [0, 1, 4]) {
    const sectors = layout(programs, others);
    expect(sectors).toHaveLength(MAX_SECTORS);
    for (const s of sectors) expect(s.dots.length + s.hidden).toBe(s.program.peers.length);
    const dots = sectors.flatMap((s) => s.dots);
    for (const [n, a] of dots.entries()) for (const b of dots.slice(n + 1)) expect(Math.hypot(a.x - b.x, a.y - b.y)).toBeGreaterThan(11);
  }
});
