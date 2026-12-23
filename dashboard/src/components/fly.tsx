"use client";

import { ChevronRight, History } from "lucide-react";
import Link from "next/link";
import { useEffect, useRef, type ReactNode } from "react";
import type { Coverage, Device, Item, SecurityEvent, User } from "@/lib/api";
import { ago, bytes, PLATFORM_TEXT, PRESENCE_TEXT, type Finding, type Situation } from "@/lib/facts";
import { Scene } from "@/lib/scene";
import { deviceName, type Links } from "@/lib/scope";
import { memoryOf, programId, UNKNOWN_PROGRAM, walls, type Place, type Space } from "@/lib/space";
import type { Program } from "@/lib/radar";
import { MeterRow } from "./charts";
import { POSTURE, STATE } from "./command";
import { plural, programTitle } from "./radar-map";
import { ReplayView, type ReplayState } from "./replay";
import { EventRow, LEVEL } from "./threats";
import { Button, cx, ErrorNote, PresenceLabel } from "./ui";

export type Go = (place: Place) => void;

/** The picture. Everything in it is also in the panel, as text and buttons. */
export function FlyCanvas({ space, place, go, bare }: { space: Space; place: Place; go: Go; bare: boolean }) {
  const canvas = useRef<HTMLCanvasElement>(null), box = useRef<HTMLDivElement>(null), scene = useRef<Scene | null>(null);
  const latest = useRef(go), refit = useRef(() => {});
  useEffect(() => { latest.current = go; }, [go]);
  useEffect(() => {
    const around = box.current!;
    const s = new Scene(canvas.current!, (p) => latest.current(p));
    scene.current = s;
    const fit = () => {
      const { width, height } = around.getBoundingClientRect();
      // From this width on, the panel lies over the right side of the picture.
      if (width && height) s.resize(width, height, around.dataset.bare ? { right: 0, top: 20, bottom: window.innerWidth >= 700 ? 20 : 170 } : window.innerWidth >= 1024 ? { right: 400, top: 40, bottom: 160 } : { right: 0, top: 72, bottom: 44 });
    };
    refit.current = fit;
    const watch = new ResizeObserver(fit);
    watch.observe(around);
    return () => { watch.disconnect(); s.destroy(); };
  }, []);
  useEffect(() => { refit.current(); }, [bare]);
  useEffect(() => { scene.current?.set(space, place); }, [space, place]);
  return <div ref={box} data-bare={bare || undefined} className="absolute inset-0"><canvas ref={canvas} aria-hidden className="block h-full w-full touch-none" /></div>;
}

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
const Heading = ({ children }: { children: ReactNode }) => <h2 tabIndex={-1} className="text-xl leading-snug font-semibold break-words outline-none">{children}</h2>;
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
      <h2 tabIndex={-1} className="mt-1 text-3xl leading-tight font-semibold outline-none">{s.headline}</h2>
      <p className="mt-1 text-soft">{reporting} of {devices.length} {devices.length === 1 ? "device" : "devices"} reporting</p>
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

/** What the camera looks at, in words. */
export function FlyPanel(props: PanelProps) {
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
  return (
    <aside aria-label="Details" className="frame border-line bg-panel max-lg:border-t lg:absolute lg:top-5 lg:right-5 lg:w-88 lg:border">
      <div ref={box} className="p-4 sm:p-5 lg:max-h-[calc(100dvh-6rem)] lg:overflow-y-auto">
        {props.replay && event ? <ReplayView title={event.title} replay={props.replay} /> : props.past !== null ? <Past {...props} past={props.past} /> : !device ? <Home {...props} /> : event ? (
          <>
            <h2 tabIndex={-1} className="sr-only">Security event</h2>
            <ul className="-mx-4 -my-4 sm:-mx-5"><EventRow e={event} device={device} owner={user?.role === "owner"} now={now} /></ul>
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
    </aside>
  );
}

export function Trail({ place, devices, events, go }: { place: Place; devices: Device[]; events: SecurityEvent[]; go: Go }) {
  const device = devices.find((d) => d.id === place.device);
  const deep = !device ? null : place.event !== undefined ? (events.find((e) => e.id === place.event) ? "Event" : null) : place.program !== undefined ? (place.program === UNKNOWN_PROGRAM ? "Program not known" : place.program) : place.wall !== undefined ? "Wall" : null;
  const step = "min-h-9 rounded-md px-2 text-soft transition-colors hover:text-ink";
  return (
    <nav aria-label="Where you are" className="flex w-fit flex-wrap items-center rounded-md bg-base/80 text-sm">
      {device ? <button type="button" className={step} onClick={() => go({})}>All devices</button> : <span className="px-2 leading-9">All devices</span>}
      {device && <><ChevronRight size={14} className="text-faint" aria-hidden />{deep ? <button type="button" className={step} onClick={() => go({ device: device.id })}>{deviceName(device)}</button> : <span aria-current="location" className="px-2 leading-9">{deviceName(device)}</span>}</>}
      {deep && <><ChevronRight size={14} className="text-faint" aria-hidden /><span aria-current="location" className="max-w-60 truncate px-2 leading-9">{deep}</span></>}
    </nav>
  );
}
