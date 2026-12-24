"use client";

import { ChevronRight, History } from "lucide-react";
import Link from "next/link";
import { useEffect, useRef, type ReactNode } from "react";
import type { Coverage, Device, Item, SecurityEvent, User } from "@/lib/api";
import { ago, bytes, PLATFORM_TEXT, PRESENCE_TEXT, type Finding, type Situation } from "@/lib/facts";
import { deviceName, type Links } from "@/lib/scope";
import { moduleHref, SPOTS, type Spot } from "@/lib/places";
import { memoryOf, programId, UNKNOWN_PROGRAM, walls, type Place } from "@/lib/space";
import type { Program } from "@/lib/radar";
import { MeterRow } from "./charts";
import { POSTURE, STATE } from "./command";
import { plural, programTitle } from "./radar-map";
import { ReplayView, type ReplayState } from "./replay";
import { EventRow, LEVEL } from "./threats";
import { Button, cx, ErrorNote, PresenceLabel } from "./ui";

export type Go = (place: Place) => void;

const ROW = "flex min-h-10 w-full items-center gap-3 border-t border-line py-2 text-left transition-colors hover:text-accent-bright";
const LINK = "text-accent underline underline-offset-4";

function Row({ icon, title, detail, onClick }: { icon?: ReactNode; title: string; detail?: string; onClick: () => void }) {
  return (
    <li>
      <button type="button" onClick={onClick} className={ROW}>
        {icon}
        <span className="min-w-0 flex-1"><span className="block break-words">{title}</span>{detail && <span className="block text-sm text-faint">{detail}</span>}</span>
        <ChevronRight size={16} className="shrink-0 text-faint" aria-hidden />
      </button>
    </li>
  );
}
const Heading = ({ children }: { children: ReactNode }) => <h2 tabIndex={-1} className="text-2xl leading-tight font-semibold break-words outline-none lg:text-3xl">{children}</h2>;
const Part = ({ children }: { children: ReactNode }) => <h3 className="mt-5 mb-1 text-sm text-faint">{children}</h3>;

export const eventIcon = (e: SecurityEvent) => { const [, tone, Icon] = LEVEL[e.level]; return <Icon size={17} className={cx("shrink-0", tone)} aria-hidden />; };
const checkIcon = (state: Finding["level"] | "ok" | "unknown") => { const [tone, Icon] = STATE[state]; return <Icon size={17} className={cx("shrink-0", tone)} aria-hidden />; };

/** The wall that a finding is about, by the last part of its id. */
const WALL: Record<string, number> = { firewall: 0, adb: 0, defender: 1, signatures: 1, lock: 1, encryption: 1, patch: 2 };

export interface PanelProps {
  place: Place; go: Go; devices: Device[]; rows: Coverage[]; events: SecurityEvent[]; links: Links[]; processes: Item[] | null;
  situation: Situation; user: User | undefined; now: number; problem: unknown;
  /** The earlier moment that is shown, or null for now. */
  past: number | null;
  /** The records of the event that is open, once there are enough of them to walk through. */
  replay: ReplayState | null; offer: (() => void) | null;
}

const moment = (t: number) => new Date(t).toLocaleString(undefined, { weekday: "short", hour: "2-digit", minute: "2-digit" });

/** An earlier moment: only what was kept, and a word on what was not. */
function Past({ place, go, devices, events, links, past: t }: PanelProps & { past: number }) {
  const device = devices.find((d) => d.id === place.device), programs = links.find((l) => l.device.id === place.device)?.programs;
  const program = programs?.find((p) => programId(p) === place.program);
  const earlier = events.filter((e) => Date.parse(e.first_at) <= t && (!device || e.device_id === device.id));
  return (
    <>
      <p className="text-sm text-accent-bright">{moment(t)}</p>
      <Heading>{program ? programTitle(program) : device ? deviceName(device) : "Your devices back then"}</Heading>
      {!device && (
        <ul aria-label="Your devices" className="mt-3">
          {links.map((l) => <Row key={l.device.id} title={deviceName(l.device)} detail={l.device.platform === "android" ? "No connections are collected on the phone" : l.programs ? `${plural(l.programs.length, "program")} connected` : "Nothing was reported then"} onClick={() => go({ device: l.device.id })} />)}
        </ul>
      )}
      {device && !program && place.program !== undefined && <p className="text-soft">{place.program === UNKNOWN_PROGRAM ? "These connections were" : `${place.program} was`} not there at this moment.</p>}
      {device && !program && (device.platform === "android" ? <p className="mt-2 text-soft">The phone app does not collect connections, so there is nothing to rewind.</p>
        : !programs ? <p className="mt-2 text-soft">Nothing was reported at this moment. The computer or SENTINEL X was off, or the history was.</p>
        : programs.length === 0 ? <p className="mt-2 text-soft">No program was connected to another device.</p>
        : <><Part>Programs that were connected</Part><ul aria-label="Connected programs">{programs.map((p) => <Row key={programId(p)} title={programTitle(p)} detail={plural(p.peers.length, "address", "addresses")} onClick={() => go({ device: device.id, program: programId(p) })} />)}</ul></>)}
      {program && <><Part>Was connected to</Part><ul aria-label="Connected to">{program.peers.map((x) => <li key={x.address} className={cx("border-t border-line py-2 font-mono text-sm break-all", x.event && (x.event.level === "unusual" ? "text-warn" : "text-bad"))}>{x.address}</li>)}</ul></>}
      {earlier.length > 0 && !program && <><Part>Already found by then, and still open</Part><ul>{earlier.map((e) => <li key={e.id} className="flex gap-3 border-t border-line py-2">{eventIcon(e)}<span className="min-w-0 break-words">{e.title}</span></li>)}</ul></>}
      <p className="mt-4 text-sm text-faint">Only connections are kept. The state of the walls is not, so they are drawn as dots.</p>
    </>
  );
}

function Home({ go, devices, events, situation: s, now, problem }: PanelProps) {
  const [tone, Icon] = STATE[s.posture];
  const reporting = devices.filter((d) => d.presence === "online").length;
  return (
    <>
      <p className={cx("flex items-center gap-2 text-sm", tone)}><Icon size={16} aria-hidden /> {POSTURE[s.posture]}</p>
      <h2 tabIndex={-1} className="mt-2 text-3xl leading-[1.08] font-semibold outline-none lg:text-[2.75rem]">{s.headline}</h2>
      <p className="mt-3 text-lg">{reporting} of {devices.length} {devices.length === 1 ? "device" : "devices"} reporting</p>
      <div className="mt-2"><ErrorNote error={problem} /></div>
      {(events.length > 0 || s.issues.length > 0 || s.decisions > 0) && (
        <>
          <Part>Needs you</Part>
          <ul aria-label="Needs you">
            {events.slice(0, 5).map((e) => <Row key={e.id} icon={eventIcon(e)} title={e.title} detail={`${LEVEL[e.level][0]}, ${ago(e.last_at, now).toLowerCase()}`} onClick={() => go({ device: e.device_id, event: e.id })} />)}
            {s.issues.map((f) => <Row key={f.id} icon={checkIcon(f.level)} title={f.title} detail={deviceName(f.device)} onClick={() => go({ device: f.device.id, wall: WALL[f.id.slice(f.device.id.length + 1)] })} />)}
          </ul>
          {events.length > 5 && <p className="border-t border-line pt-2 text-sm"><Link href="/m/threats" className={LINK}>All {s.events} security events</Link></p>}
          {s.decisions > 0 && <p className="border-t border-line pt-2"><Link href="/m/automation" className={LINK}>{plural(s.decisions, "change waits", "changes wait")} for your decision</Link></p>}
        </>
      )}
      {s.attention === 0 && <p className="mt-3 text-sm text-soft">This covers only the checks that ran. SENTINEL X is not an antivirus, so it does not prove that a device is clean.</p>}
      {[...s.pending].map((id) => devices.find((d) => d.id === id)).filter((d) => d !== undefined).map((d) => <p key={d.id} className="mt-3 text-sm text-soft">{deviceName(d)}: some checks have not reported yet. The first ones take a few minutes.</p>)}
      {s.skipped.map(({ device, missing }) => <p key={device.id} className="mt-3 text-sm text-soft">{deviceName(device)}: {missing} not checked</p>)}
      <Part>Your devices</Part>
      <ul aria-label="Your devices">{devices.map((d) => <Row key={d.id} title={deviceName(d)} detail={`${PRESENCE_TEXT[d.presence]}${d.presence === "online" ? "" : `, ${ago(d.last_seen_at, now).toLowerCase()}`}`} onClick={() => go({ device: d.id })} />)}</ul>
      <p className="mt-4 text-sm text-faint">The city in the middle is SENTINEL X, and its shield shows the worst state of your devices. Each device is an island. <span className="max-lg:hidden">Drag to look around, scroll to come closer, Esc to go back.</span><span className="lg:hidden">Drag to look around, pinch to come closer.</span></p>
    </>
  );
}

function Inside({ device: d, wall: shown, go, rows, events, links, now }: PanelProps & { device: Device; wall?: number }) {
  const own = walls(d, rows, now), link = links.find((l) => l.device.id === d.id), programs = link?.programs, wall = shown === undefined ? undefined : own[shown];
  const phone = d.platform === "android";
  if (wall) {
    return (
      <>
        <Heading>{wall.name}</Heading>
        <p className="text-soft">{{ ok: "This wall is whole.", warn: "This wall has cracks. Something here is worth a look.", bad: "This wall has holes. A protection is off.", unknown: "This wall was not fully checked, so it is drawn as dots." }[wall.state]}</p>
        <ul className="mt-3">
          {wall.checks.map((c) => <li key={c.label} className="flex items-center gap-3 border-t border-line py-2">{checkIcon(c.state)}<span className="flex-1 text-soft">{c.label}</span><span className="text-right">{c.text}</span></li>)}
        </ul>
        <p className="mt-3 text-sm text-soft">
          {phone ? <Link href="/m/android" className={LINK}>Open Android Security</Link> : shown === 0 ? <Link href="/m/firewall" className={LINK}>Open the firewall</Link> : shown === 1 ? <Link href="/m/windows" className={LINK}>Open Windows Security</Link> : <Link href="/m/threats" className={LINK}>See what the rules checked</Link>}
        </p>
        {phone ? null : shown === 2 && <p className="mt-3 text-sm text-faint">The rules read lists of programs, connections, services, startup items, sign-ins and Defender detections. This wall is whole when every list could be read in full.</p>}
      </>
    );
  }
  return (
    <>
      <Heading>{deviceName(d)}</Heading>
      <p className="flex flex-wrap items-center gap-x-3 text-soft"><PresenceLabel value={d.presence} /> <span className="text-sm">{ago(d.last_seen_at, now)}</span></p>
      <p className="text-sm text-faint">{d.os_version ?? PLATFORM_TEXT[d.platform]}</p>
      {events.length > 0 && (
        <>
          <Part>To review here</Part>
          <ul aria-label="To review here">{events.map((e) => <Row key={e.id} icon={eventIcon(e)} title={e.title} detail={LEVEL[e.level][0]} onClick={() => go({ device: d.id, event: e.id })} />)}</ul>
        </>
      )}
      <Part>Walls, from the outside in</Part>
      <ul aria-label="Walls">{own.map((w, n) => <Row key={w.name} icon={checkIcon(w.state)} title={w.name} detail={w.checks.map((c) => `${c.label}: ${c.text}`).join(", ")} onClick={() => go({ device: d.id, wall: n })} />)}</ul>
      <Part>Connected programs</Part>
      {phone ? <p className="text-sm text-soft">The phone app does not collect connections, so none are drawn.</p>
        : link?.error ? <ErrorNote error={link.error} />
        : link?.loading ? <p role="status" className="text-sm text-soft">Loading the connections…</p>
        : !programs ? <p className="text-sm text-soft">This computer has not sent its connections yet.</p>
        : programs.length === 0 ? <p className="text-sm text-soft">No program was connected to another device in this snapshot.</p>
        : (
          <>
            <ul aria-label="Connected programs">{programs.map((p) => <Row key={programId(p)} title={programTitle(p)} detail={plural(p.peers.length, "address", "addresses")} onClick={() => go({ device: d.id, program: programId(p) })} />)}</ul>
            <p className="mt-2 text-sm text-faint">Snapshot from {ago(link!.at, now).toLowerCase()}.{programs.length > 12 && " The picture shows 12 of them."}</p>
          </>
        )}
      {d.latest && (
        <div className="mt-5 space-y-1 border-t border-line pt-3">
          <MeterRow label="CPU" value={d.latest.cpu_percent} />
          <MeterRow label="Memory" value={d.latest.memory_percent} />
          <MeterRow label="Disk" value={d.latest.disk_percent} />
        </div>
      )}
      {!d.latest && <p className="mt-5 text-sm text-soft">Enrolled, but no readings yet. {d.platform === "android" ? "Open the app on the phone." : <>Run <code className="font-mono">sentinel-agent run</code> on it.</>}</p>}
      <p className="mt-4 text-sm"><Link href={`/devices/view?id=${d.id}`} className={LINK}>All details of {deviceName(d)}</Link></p>
    </>
  );
}

function ProgramView({ device: d, program: p, events, processes, links, now, go }: PanelProps & { device: Device; program: Program }) {
  const memory = p.name === null || !processes ? null : memoryOf(processes, p.name);
  const at = links.find((l) => l.device.id === d.id)?.at ?? null;
  const tied = new Set(p.peers.flatMap((x) => (x.event ? [x.event.id] : [])));
  return (
    <>
      <Heading>{programTitle(p)}</Heading>
      <p className="text-soft">{p.name === null ? "Windows does not say which program holds these connections." : `On ${deviceName(d)}. ${plural(p.connections, "connection")} to ${plural(p.peers.length, "address", "addresses")}.`}</p>
      {tied.size > 0 && <ul className="mt-3">{events.filter((e) => tied.has(e.id)).map((e) => <Row key={e.id} icon={eventIcon(e)} title={e.title} detail={LEVEL[e.level][0]} onClick={() => go({ device: d.id, event: e.id })} />)}</ul>}
      {memory && <p className="mt-3 text-sm text-soft">Uses {bytes(memory.bytes)} of memory{memory.count > 1 && `, in ${memory.count} processes`}.{memory.exe && <span className="mt-1 block font-mono text-xs break-all text-faint">{memory.exe}</span>}</p>}
      <Part>Connected to</Part>
      <ul aria-label="Connected to">
        {p.peers.map((x) => (
          <li key={x.address} className="border-t border-line py-2">
            <p className={cx("font-mono text-sm break-all", x.event && (x.event.level === "unusual" ? "text-warn" : "text-bad"))}>{x.address}</p>
            <p className="text-sm text-faint">{x.reach === "internet" ? "Internet" : "Your network"}{x.ports.length > 0 && `, port ${x.ports.slice(0, 4).join(", ")}${x.ports.length > 4 ? " and more" : ""}`}{!x.active && ", closing"}</p>
          </li>
        ))}
      </ul>
      <p className="mt-2 text-sm text-faint">Snapshot from {ago(at, now).toLowerCase()}. {p.peers.length > 12 && "The picture shows 12 of the addresses. "}{!tied.size && "No rule found anything about them."}</p>
      <p className="mt-3 text-sm"><Link href="/m/network" className={LINK}>Open Network Radar</Link></p>
    </>
  );
}

/** What is known right now at each landmark. Nothing is said where nothing is measured. */
function known(id: string, { devices, links, rows, situation: s, now }: PanelProps): { text: string; href: string }[] {
  switch (id) {
    case "network": return links.filter((l) => l.programs?.length).map((l) => ({ text: `${plural(l.programs!.length, "program")} on ${deviceName(l.device)} connected to ${plural(new Set(l.programs!.flatMap((p) => p.peers.map((x) => x.address))).size, "address", "addresses")}`, href: "/m/network" }));
    case "firewall": return devices.filter((d) => d.platform !== "android").map((d) => ({ text: `${deviceName(d)}: ${walls(d, rows, now)[0]!.checks.map((c) => c.text).join(", ")}`, href: "/m/firewall" }));
    case "threats": return [{ text: s.events ? `${plural(s.events, "event")} to review` : "No event waits for you", href: "/m/threats" }, ...(s.incidents ? [{ text: plural(s.incidents, "open incident"), href: "/m/threats" }] : [])];
    case "analyst": return [{ text: s.decisions ? `${plural(s.decisions, "change waits", "changes wait")} for your decision` : "No change waits for your decision", href: "/m/automation" }];
    case "devices": return devices.map((d) => ({ text: `${deviceName(d)}: ${PRESENCE_TEXT[d.presence]}`, href: `/devices/view?id=${d.id}` }));
    default: return [];
  }
}

/** A landmark: what it is for, what is known there, and the pages in it. */
function SpotView({ spot, ...props }: PanelProps & { spot: Spot }) {
  const facts = known(spot.id, props);
  return (
    <>
      <Heading>{spot.name}</Heading>
      <p className="mt-3 text-lg">{spot.about}</p>
      {facts.length > 0 && <ul aria-label="Right now" className="mt-4">{facts.map((f) => <li key={f.text} className="border-t border-line"><Link href={f.href} className="block py-2.5 break-words transition-colors hover:text-accent-bright">{f.text}</Link></li>)}</ul>}
      <ul aria-label="Rooms" className="mt-6 space-y-2">
        {spot.rooms.map((r) => (
          <li key={r.id}>
            <Link href={moduleHref(r.id)} className="flex items-center gap-3 rounded-lg bg-ink/10 px-5 py-3.5 transition-colors hover:bg-accent hover:text-accent-ink">
              <span className="min-w-0 flex-1"><span className="block text-lg font-medium">{r.title}</span><span className="block text-sm opacity-85">{r.about}</span></span>
              <ChevronRight size={18} className="shrink-0" aria-hidden />
            </Link>
          </li>
        ))}
      </ul>
    </>
  );
}

/** What the camera looks at, in words. */
export function FlyPanel({ children, ...props }: PanelProps & { children?: ReactNode }) {
  const { place, devices, events, links, user, now } = props;
  const box = useRef<HTMLDivElement>(null), last = useRef(place);
  useEffect(() => {
    if (last.current === place) return;
    last.current = place;
    const el = box.current!;
    el.scrollTop = 0;
    // The button that was pressed is gone, so the keyboard goes on from the new heading.
    if (document.activeElement === document.body) el.querySelector<HTMLElement>("h2")?.focus({ preventScroll: true });
    // On a narrow screen the picture is above the panel. Show where it flies.
    if (window.innerWidth < 1024) window.scrollTo({ top: 0, behavior: window.matchMedia("(prefers-reduced-motion: reduce)").matches ? "instant" : "smooth" });
  }, [place]);
  const device = devices.find((d) => d.id === place.device), mine = events.filter((e) => e.device_id === place.device);
  const event = mine.find((e) => e.id === place.event);
  const program = links.find((l) => l.device.id === place.device)?.programs?.find((p) => programId(p) === place.program);
  const spot = device ? undefined : SPOTS.find((s) => s.id === place.spot);
  return (
    <aside aria-label="Details" className="relative lg:shade-side lg:absolute lg:inset-y-0 lg:left-0 lg:w-[31rem]">
      <div ref={box} className="flex flex-col px-5 pt-4 pb-32 lg:mt-20 lg:h-[calc(100%-5rem)] lg:overflow-y-auto lg:pt-4 lg:pr-20 lg:pb-32 lg:pl-10 [scrollbar-width:thin] [scrollbar-color:var(--color-line)_transparent]">
        <div className="lg:my-auto">
        {children}
        {props.replay && event ? <ReplayView title={event.title} replay={props.replay} /> : props.past !== null ? <Past {...props} past={props.past} /> : spot ? <SpotView {...props} spot={spot} /> : !device ? <Home {...props} /> : event ? (
          <>
            <h2 tabIndex={-1} className="sr-only">Security event</h2>
            <ul className="-mx-4 sm:-mx-5"><EventRow e={event} device={device} owner={user?.role === "owner"} now={now} /></ul>
            {props.offer && <Button className="mt-4 w-full" onClick={props.offer}><History size={16} aria-hidden /> Replay it step by step</Button>}
          </>
        ) : program ? <ProgramView {...props} device={device} program={program} /> : (
          <>
            {place.event !== undefined && <p className="mb-3 text-sm text-soft">That event no longer waits for you.</p>}
            {place.program !== undefined && <p className="mb-3 text-sm text-soft">{place.program === UNKNOWN_PROGRAM ? "Those connections are" : `${place.program} is`} not in the newest snapshot.</p>}
            <Inside {...props} device={device} wall={place.wall} events={mine} />
          </>
        )}
        </div>
      </div>
    </aside>
  );
}

export function Trail({ place, devices, events, go }: { place: Place; devices: Device[]; events: SecurityEvent[]; go: Go }) {
  const device = devices.find((d) => d.id === place.device);
  const deep = !device ? null : place.event !== undefined ? (events.find((e) => e.id === place.event) ? "Event" : null) : place.program !== undefined ? (place.program === UNKNOWN_PROGRAM ? "Program not known" : place.program) : place.wall !== undefined ? "Wall" : null;
  const step = "min-h-9 rounded-md px-2 text-accent transition-colors hover:text-accent-bright";
  if (!device) return null;
  return (
    <nav aria-label="Where you are" className="mb-3 -ml-2 flex w-fit flex-wrap items-center">
      <button type="button" className={step} onClick={() => go({})}>Whole island</button>
      <><ChevronRight size={14} className="text-faint" aria-hidden />{deep ? <button type="button" className={step} onClick={() => go({ device: device.id })}>{deviceName(device)}</button> : <span aria-current="location" className="px-2 leading-9">{deviceName(device)}</span>}</>
      {deep && <><ChevronRight size={14} className="text-faint" aria-hidden /><span aria-current="location" className="max-w-60 truncate px-2 leading-9">{deep}</span></>}
    </nav>
  );
}
