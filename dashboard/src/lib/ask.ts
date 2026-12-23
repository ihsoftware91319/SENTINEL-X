import type { Actions, Change, Coverage, Device, Item, SecurityEvent } from "./api";
import { bytes, describeChange, PRESENCE_TEXT, type Situation } from "./facts";
import type { Program } from "./radar";
import { placeHref, programId, walls } from "./space";

/** The Ask bar without AI: fixed questions, answered from records that are already here. */

export interface Known {
  now: number; devices: Device[]; names: Map<string, string>; rows: Coverage[]; events: SecurityEvent[]; situation: Situation;
  /** Null until the device has sent the list. */
  programs: { device: Device; list: Program[] | null }[];
  processes: { device: Device; list: Item[] | null }[];
  changes: { device: Device; list: Change[] | null }[];
  actions: Actions | undefined;
  pages: { title: string; href: string }[];
}
export interface Hit { id: string; kind: "Device" | "Program" | "Security event" | "Page"; title: string; detail: string; href: string }
export interface Reply { text: string; lines: string[]; href: string | null; go: string }

const DAY = 86_400_000;
/** How many changes of a device are loaded at once. */
export const CHANGES = 200;
const plain = (s: string) => s.toLowerCase().replace(/\.exe\b/g, "").replace(/[^\p{L}\p{N}.:_-]+/gu, " ").trim();
const count = (n: number, one: string, many = `${one}s`) => `${n} ${n === 1 ? one : many}`;
const list = (names: string[], max = 3) => (names.length > max ? `${names.slice(0, max).join(", ")} and ${names.length - max} more` : names.length > 1 ? `${names.slice(0, -1).join(", ")} and ${names.at(-1)}` : names[0] ?? "");

/** Devices, programs, events and pages whose name holds every word that was typed. */
export function find(query: string, k: Known): Hit[] {
  const wanted = plain(query);
  if (!wanted) return [];
  const words = wanted.split(" ");
  const name = (d: Device) => k.names.get(d.id) ?? d.name;
  const all: Hit[] = [
    ...k.devices.map((d): Hit => ({ id: `d${d.id}`, kind: "Device", title: name(d), detail: PRESENCE_TEXT[d.presence], href: placeHref({ device: d.id }) })),
    ...k.programs.flatMap(({ device, list: programs }) => (programs ?? []).filter((p) => p.name !== null).map((p): Hit => ({
      id: `p${device.id}${p.name}`, kind: "Program", title: p.name!, detail: `${count(p.peers.length, "address", "addresses")}, on ${name(device)}`, href: placeHref({ device: device.id, program: programId(p) }),
    }))),
    ...k.events.map((e): Hit => ({ id: `e${e.id}`, kind: "Security event", title: e.title, detail: "Waits for your review", href: placeHref({ device: e.device_id, event: e.id }) })),
    ...k.pages.map((p): Hit => ({ id: `l${p.href}`, kind: "Page", title: p.title, detail: "Page", href: p.href })),
  ];
  const place = (h: Hit) => (plain(h.title).startsWith(wanted) ? 0 : 1);
  return all.filter((h) => { const text = plain(`${h.title} ${h.kind}`); return words.every((w) => text.includes(w)); })
    .sort((a, b) => place(a) - place(b)).slice(0, 8);
}

/** The one device the words point to. "Phone" counts only while there is a single phone. */
function meant(text: string, k: Known): Device | undefined {
  const named = k.devices.find((d) => text.includes(plain(d.name)) || text.includes(plain(k.names.get(d.id) ?? d.name)));
  if (named) return named;
  const phones = k.devices.filter((d) => d.platform === "android"), computers = k.devices.filter((d) => d.platform !== "android");
  if (/\b(phone|mobile|android)\b/.test(text) && phones.length === 1) return phones[0];
  if (/\b(laptop|computer|pc|windows)\b/.test(text) && computers.length === 1) return computers[0];
  return undefined;
}

/** Answers a question that fixed rules can answer, or null. Never guesses: a list that is missing is named. */
export function reply(query: string, k: Known): Reply | null {
  const text = plain(query);
  const has = (...words: string[]) => words.some((w) => new RegExp(`(^|\\s)${w}(\\s|$)`).test(text));
  const name = (d: Device) => k.names.get(d.id) ?? d.name;
  if (text.length < 2) return null;
  const device = meant(text, k), one = <T extends { device: Device }>(rows: T[]) => rows.filter((r) => !device || r.device.id === device.id);
  const missing = (rows: { device: Device; list: unknown[] | null }[], what: string) =>
    rows.filter((r) => r.list === null).map((r) => `${name(r.device)} has not sent its ${what}.`);
  const none = (what: string): Reply => ({ text: `No computer has sent its ${what} yet.`, lines: [], href: "/devices", go: "Open devices" });

  if (has("approve", "approval", "approvals", "decide", "decision", "decisions")) {
    const n = k.situation.decisions;
    return { text: n ? `${count(n, "change waits", "changes wait")} for your decision. Nothing happens until you approve.` : "No change waits for your decision.", lines: k.actions?.waiting.filter((a) => a.state === "waiting").map((a) => a.title) ?? [], href: "/m/automation", go: "Open approvals" };
  }
  if (has("blocked", "blocks") && k.actions) {
    const held = k.actions.blocks.filter((a) => a.state === "done" && a.present !== false && (!device || a.device_id === device.id));
    return { text: held.length ? `SENTINEL X has ${count(held.length, "block")} in place.` : "SENTINEL X has no block in place.", lines: held.map((a) => a.title), href: "/m/firewall", go: "Open the firewall" };
  }
  if (has("change", "changed", "changes", "installed", "new", "different")) {
    const rows = one(k.changes);
    if (!rows.some((r) => r.list)) return none("changes");
    const recent = rows.flatMap((r) => (r.list ?? []).filter((c) => k.now - Date.parse(c.at) < DAY).map((c) => ({ c, d: r.device }))).sort((a, b) => Date.parse(b.c.at) - Date.parse(a.c.at));
    const where = rows.length === 1 ? ` on ${name(rows[0]!.device)}` : " on your computers";
    return {
      text: recent.length ? `${rows.some((r) => r.list?.length === CHANGES && recent.length >= CHANGES) ? "At least " : ""}${count(recent.length, "change")}${where} in the last 24 hours.` : `No service, startup item or program was added, removed or changed${where} in the last 24 hours.`,
      lines: [...recent.slice(0, 5).map(({ c, d }) => (rows.length > 1 ? `${name(d)}: ${describeChange(c).title}` : describeChange(c).title)), ...missing(rows, "changes")],
      href: "/m/windows", go: "Open the list of changes",
    };
  }
  if (has("memory", "ram", "slow")) {
    const rows = one(k.processes), sums = new Map<string, number>();
    if (!rows.some((r) => r.list)) return none("running programs");
    for (const r of rows) for (const p of r.list ?? []) if (typeof p.memory_bytes === "number") { const key = `${p.name}\0${r.device.id}`; sums.set(key, (sums.get(key) ?? 0) + p.memory_bytes); }
    const top = [...sums].sort((a, b) => b[1] - a[1]).slice(0, 5);
    const only = rows.length === 1 ? rows[0]!.device : undefined;
    return {
      text: top[0] ? `${top[0][0].split("\0")[0]} uses the most memory: ${bytes(top[0][1])}.` : "No program's memory could be read.",
      lines: [...top.slice(1).map(([key, n]) => { const [program, id] = key.split("\0"); return `${program}: ${bytes(n)}${only ? "" : ` on ${k.names.get(id!) ?? ""}`}`; }), ...missing(rows, "running programs")],
      href: only ? placeHref({ device: only.id }) : "/m/windows", go: only ? "Fly there" : "Open the programs",
    };
  }
  const program = k.programs.flatMap((r) => (r.list ?? []).map((p) => ({ p, d: r.device }))).find(({ p }) => p.name !== null && has(plain(p.name).replace(/[.*+?^${}()|[\]\\]/g, "\\$&")));
  if (program && (!device || device.id === program.d.id) && text !== plain(program.p.name!)) {
    const { p, d } = program, net = p.peers.filter((x) => x.reach === "internet").length, near = p.peers.length - net;
    const odd = p.peers.flatMap((x) => (x.event ? [x.event.title] : []));
    return {
      text: `${p.name} on ${name(d)} is connected to ${list([net ? count(net, "internet address", "internet addresses") : "", near ? `${count(near, "address", "addresses")} on your network` : ""].filter(Boolean))}. ${odd.length ? "A rule found something to review:" : "No rule found anything about it."}`,
      lines: [...new Set(odd)], href: placeHref({ device: d.id, program: programId(p) }), go: "Fly there",
    };
  }
  if (has("internet", "talking", "talks", "connection", "connections", "connecting", "address", "addresses", "traffic")) {
    const rows = one(k.programs);
    if (!rows.some((r) => r.list)) return none("connections");
    const out = rows.flatMap((r) => (r.list ?? []).map((p) => ({ p, d: r.device, n: p.peers.filter((x) => x.reach === "internet").length }))).filter((x) => x.n && x.p.name !== null).sort((a, b) => b.n - a.n);
    return {
      text: out.length ? `${count(out.length, "program was", "programs were")} connected to the internet in the last snapshot.` : "No program was connected to the internet in the last snapshot.",
      lines: [...out.slice(0, 5).map((x) => `${x.p.name}: ${count(x.n, "address", "addresses")}${rows.length > 1 ? ` on ${name(x.d)}` : ""}`), ...missing(rows, "connections")],
      href: rows.length === 1 ? placeHref({ device: rows[0]!.device.id }) : "/", go: "Fly there",
    };
  }
  if (!device && has("online", "offline", "reporting", "devices")) {
    const on = k.devices.filter((d) => d.presence === "online");
    return {
      text: `${on.length} of ${count(k.devices.length, "device")} ${on.length === 1 ? "is" : "are"} reporting right now.`,
      lines: k.devices.map((d) => `${name(d)}: ${PRESENCE_TEXT[d.presence].toLowerCase()}`), href: "/", go: "Show all devices",
    };
  }
  if (device && text !== plain(name(device)) && text !== plain(device.name)) {
    const own = walls(device, k.rows, k.now).flatMap((w) => w.checks), wrong = own.filter((c) => c.state === "bad" || c.state === "warn"), blind = own.filter((c) => c.state === "unknown");
    const mine = k.events.filter((e) => e.device_id === device.id);
    const parts = [device.presence === "online" ? `${name(device)} is reporting.` : `${name(device)}: ${PRESENCE_TEXT[device.presence].toLowerCase()}. What follows is from its last report.`];
    parts.push(mine.length ? `${count(mine.length, "security event waits", "security events wait")} for you.` : "No security event waits for you.");
    if (!wrong.length && !blind.length) parts.push("All its checks are fine.");
    return { text: parts.join(" "), lines: [...wrong.map((c) => `${c.label}: ${c.text}`), ...(blind.length ? [`Not checked: ${blind.map((c) => c.label).join(", ")}`] : [])], href: placeHref({ device: device.id }), go: "Fly there" };
  }
  if (has("ok", "okay", "safe", "secure", "fine", "wrong", "problem", "problems", "attention", "danger", "hacked", "status", "alert", "alerts", "threat", "threats", "virus")) {
    const s = k.situation, first = k.events.find((e) => e.level !== "unusual") ?? k.events[0];
    return {
      text: s.attention ? `${s.headline}.` : s.posture === "ok" ? "The checks that ran found nothing. That does not prove a device is clean." : `Nothing found so far. ${s.headline}.`,
      lines: [...k.events.slice(0, 3).map((e) => e.title), ...s.issues.slice(0, 3).map((f) => `${name(f.device)}: ${f.title}`), ...(s.decisions ? [`${count(s.decisions, "change waits", "changes wait")} for your decision`] : [])],
      href: first ? placeHref({ device: first.device_id, event: first.id }) : s.issues[0] ? placeHref({ device: s.issues[0].device.id }) : "/", go: first ? "Fly to the first one" : "Fly there",
    };
  }
  return null;
}
