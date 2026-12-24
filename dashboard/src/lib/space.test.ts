import { expect, it } from "vitest";
import type { Coverage, Device, Item, SecurityEvent } from "./api";
import { find, reply, type Known } from "./ask";
import { situation } from "./facts";
import { moduleHref, spotOf, SPOTS } from "./places";
import { radar } from "./radar";
import { MAX_SHIPS, memoryOf, outside, parsePlace, placeHref, shipOf, space, walls, type Place } from "./space";

const now = Date.parse("2026-12-23T12:00:00Z");
const cap = (key: string, data: Record<string, unknown>) => ({ key, data, status: "AVAILABLE" });
const pc = (over: Partial<Device> = {}) => ({
  id: "pc", name: "Work PC", platform: "windows", status: "active", presence: "online", model: null, last_seen_at: null,
  capabilities: [cap("defender.status", { realtime_enabled: true, tamper_protected: true, signature_age_days: 0 }), cap("firewall.read", { profiles: { Public: false } })], ...over,
}) as unknown as Device;
const phone = { ...pc(), id: "ph", name: "Pocket", platform: "android", capabilities: [cap("security.config", { screen_lock: true, storage_encrypted: true })] } as Device;
const link = (process: string, remote_address: string): Item => ({ key: `${process}${remote_address}`, protocol: "tcp", local_address: "192.168.1.5", local_port: 5, remote_address, remote_port: 443, state: "established", pid: 7, process });
const event = (id: number, over: Partial<SecurityEvent> = {}) => ({ id, device_id: "pc", title: `Event ${id}`, facts: [], seen: [], level: "suspicious", ...over }) as SecurityEvent;
const rows = [{ device_id: "pc", kind: "processes", status: "AVAILABLE", detail: null, collected_at: "x" }] as Coverage[];
const scene = (items: Item[], events: SecurityEvent[] = []) =>
  space([{ device: pc(), name: "Work PC", programs: radar(items, events).programs, events }, { device: phone, name: "Pocket", programs: [], events: [] }], rows, now);

it("builds walls only from what the device reported", () => {
  expect(walls(pc(), rows, now).map((w) => [w.name, w.state])).toEqual([["Firewall", "bad"], ["Antivirus", "ok"], ["Threat rules", "ok"]]);
  expect(walls(pc({ capabilities: [] }), [], now).every((w) => w.state === "unknown")).toBe(true);
  expect(walls(phone, [], now).map((w) => w.state)).toEqual(["unknown", "ok", "unknown"]);
});

it("ties an event to the program it names, and gives any other its own mark", () => {
  const tied = event(1, { seen: ["Connected to 8.8.8.8:443"] }), loose = event(2);
  const [body] = scene([link("a.exe", "8.8.8.8"), link("b.exe", "8.8.4.4")], [tied, loose]).bodies;
  expect(shipOf(body!, 1)).toMatchObject({ id: "a.exe", tone: "bad" });
  expect(body!.ships.find((s) => s.id === "b.exe")!.tone).toBe("plain");
  expect(body!.signals.map((s) => s.id)).toEqual([2]);
});

it("keeps devices, programs and marks apart, and counts what is not drawn", () => {
  const items = Array.from({ length: 20 }, (_, p) => Array.from({ length: p + 1 }, (_, n) => link(`p${p}`, `8.8.${p}.${n}`))).flat();
  const { bodies } = scene(items, Array.from({ length: 6 }, (_, n) => event(n + 1)));
  const [a, b] = bodies as [typeof bodies[0], typeof bodies[0]];
  expect(a!.ships).toHaveLength(MAX_SHIPS);
  expect(a!.hidden).toBe(20 - MAX_SHIPS);
  expect(Math.hypot(a!.x - b!.x, a!.y - b!.y)).toBeGreaterThan(1.28 * a!.r + b!.r);
  for (const group of [a!.ships, a!.signals]) {
    const angles = group.map((s) => s.angle).sort((x, y) => x - y);
    for (const [n, x] of angles.entries()) if (n) expect(x - angles[n - 1]!).toBeGreaterThan(0.09);
  }
});

it("keeps the place in the address, and steps out one level at a time", () => {
  const places: Place[] = [{}, { device: "pc" }, { device: "pc", program: "a & b.exe" }, { device: "pc", event: 7 }, { device: "pc", wall: 2 }, { spot: "threats" }];
  for (const p of places) expect(parsePlace(new URLSearchParams(placeHref(p).slice(2)))).toEqual({ program: undefined, event: undefined, wall: undefined, device: undefined, ...p });
  expect(outside({ device: "pc", event: 7 })).toEqual({ device: "pc" });
  expect(outside({ device: "pc" })).toEqual({});
  expect(parsePlace(new URLSearchParams("spot=nowhere"))).toEqual({});
  expect(parsePlace(new URLSearchParams("device=pc&event=x1"))).toMatchObject({ event: undefined });
});

it("adds up memory by name, and says nothing when none could be read", () => {
  const rows = [{ key: "1", name: "a", memory_bytes: 5, exe: null }, { key: "2", name: "a", memory_bytes: 7, exe: "C:\\a" }, { key: "3", name: "b", memory_bytes: null }] as Item[];
  expect(memoryOf(rows, "a")).toEqual({ bytes: 12, count: 2, exe: "C:\\a" });
  expect(memoryOf(rows, "b")).toBeNull();
});

const known = (over: Partial<Known> = {}): Known => {
  const events = [event(3, { title: "Port 445 is open" })];
  return {
    now, devices: [pc(), phone], names: new Map([["pc", "Work PC"], ["ph", "Pocket"]]), rows, events, situation: situation([pc()], undefined, undefined),
    programs: [{ device: pc(), list: radar([link("browser.exe", "8.8.8.8"), link("mail.exe", "192.168.1.9")], []).programs }],
    processes: [{ device: pc(), list: [{ key: "1", name: "browser.exe", memory_bytes: 2048 }] }], changes: [{ device: pc(), list: [] }], actions: undefined,
    pages: [{ title: "Firewall", href: "/m/firewall" }, { title: "Secure Vault", href: "/m/vault" }], ...over,
  };
};

it("finds devices, programs, events and pages by name", () => {
  const titles = (q: string) => find(q, known()).map((h) => [h.kind, h.title]);
  expect(titles("pock")).toEqual([["Device", "Pocket"]]);
  expect(titles("BROWSER.exe")).toEqual([["Program", "browser.exe"]]);
  expect(titles("445")).toEqual([["Security event", "Port 445 is open"]]);
  expect(titles("fire")).toEqual([["Page", "Firewall"]]);
  expect(titles("")).toEqual([]);
});

it("answers from the records, and leads to the place", () => {
  const ask = (q: string, over: Partial<Known> = {}) => reply(q, known(over));
  expect(ask("Is everything okay?")).toMatchObject({ text: "1 thing needs you.", href: "/?device=pc&event=3" });
  expect(ask("how is my phone")).toMatchObject({ href: "/?device=ph" });
  expect(ask("What is browser doing?")).toMatchObject({ text: "browser.exe on Work PC is connected to 1 internet address. No rule found anything about it.", href: "/?device=pc&program=browser.exe" });
  expect(ask("what is talking to the internet?")!.lines).toEqual(["browser.exe: 1 address"]);
  expect(ask("What uses the most memory?")!.text).toBe("browser.exe uses the most memory: 2.0 KB.");
  expect(ask("which devices are online")!.text).toBe("2 of 2 devices are reporting right now.");
  expect(ask("What changed today?")!.text).toContain("No service, startup item or program");
});

it("never answers from a list that has not arrived, and never calls silence safe", () => {
  const gone = known({ changes: [{ device: pc(), list: null }], processes: [], programs: [{ device: pc(), list: null }] });
  expect(reply("what changed", gone)!.text).toContain("No computer has sent");
  expect(reply("memory", gone)!.text).toContain("No computer has sent");
  expect(reply("is anything talking to the internet", gone)!.text).toContain("No computer has sent");
  const calm = known({ events: [], situation: { ...situation([], undefined, undefined), posture: "ok", attention: 0 } });
  expect(reply("am I safe?", calm)!.text).toContain("does not prove");
  expect(reply("why is the sky blue", known())).toBeNull();
  expect(reply("a(b", known())).toBeNull();
});

it("gives every page of the menu one landmark", () => {
  const all = SPOTS.flatMap((s) => s.rooms.map((r) => moduleHref(r.id)));
  expect(new Set(all).size).toBe(all.length);
  for (const s of SPOTS) for (const r of s.rooms) expect(spotOf(`${moduleHref(r.id)}/`)).toBe(s);
  expect(spotOf("/devices/view")?.id).toBe("devices");
  expect(spotOf("/")).toBeUndefined();
});
