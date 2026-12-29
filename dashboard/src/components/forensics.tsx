"use client";

import { keepPreviousData, useMutation, useQuery } from "@tanstack/react-query";
import { Circle, Diamond, Flag, FolderDown, Pause, Play, Search, TriangleAlert, type LucideIcon } from "lucide-react";
import Link from "next/link";
import { useSearchParams } from "next/navigation";
import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { api, type Device, type SavedFile, type Timeline, type TimelineEntry, type TimelineKind } from "@/lib/api";
import { dateTime, EVIDENCE_TEXT } from "@/lib/facts";
import { save } from "@/lib/files";
import { useDevices, useMe } from "@/lib/hooks";
import { spotOf } from "@/lib/places";
import { deviceName } from "@/lib/scope";
import { DAYS, KINDS, lastBefore, matching, toneOf, wake, type Tone, type Wake } from "@/lib/wake";
import type { Inset } from "@/lib/world";
import { FileCheck } from "./file-check";
import { SpotRooms } from "./shell";
import { LEVEL, STATE } from "./threats";
import { Button, cx, ErrorNote, Loading } from "./ui";
import { Voyage } from "./voyage";

const NO_DEVICES: Device[] = [], ALL: ReadonlySet<TimelineKind> = new Set(KINDS.map(([k]) => k)), PAGE = 80;
const LOOK: Record<Tone, [LucideIcon, string, string]> = {
  bad: [TriangleAlert, "text-bad", "var(--color-bad)"], warn: [TriangleAlert, "text-warn", "var(--color-warn)"], changed: [Diamond, "text-[#6fc3ff]", "#6fc3ff"],
  decided: [Flag, "text-ink", "var(--color-ink)"], system: [Circle, "text-faint", "var(--color-faint)"],
};
const KIND_TONE: Record<TimelineKind, Tone> = { found: "bad", changed: "changed", decided: "decided", system: "system" };
const time = (iso: string) => Date.parse(iso);
const clock = (iso: string) => new Date(iso).toLocaleTimeString(undefined, { hour: "2-digit", minute: "2-digit" });
const dayOf = (iso: string) => new Date(iso).toLocaleDateString(undefined, { weekday: "long", day: "numeric", month: "long" });
const LINK = "text-accent underline underline-offset-4";

function useWide() {
  const [wide, setWide] = useState(false);
  useEffect(() => {
    const query = window.matchMedia("(min-width: 1024px)"), read = () => setWide(query.matches);
    read();
    query.addEventListener("change", read);
    return () => query.removeEventListener("change", read);
  }, []);
  return wide;
}

/** The whole period at once: a row for each device, a line for each record, pale where the device was silent. */
function Strip({ w, at, setAt }: { w: Wake; at: number | null; setAt: (t: number | null) => void }) {
  const span = w.end - w.start, x = (t: number) => Math.max(0, Math.min(100, ((t - w.start) / span) * 100)), row = 100 / w.lanes.length;
  const step = Math.round(span / 1000), shown = at ?? w.end;
  return (
    <div className="grid grid-cols-[minmax(0,auto)_1fr] gap-x-3">
      <div aria-hidden className="max-w-32 text-xs text-soft max-sm:hidden">{w.lanes.map((l) => <p key={l.id} className="flex h-5 items-center truncate">{l.name}</p>)}</div>
      <div className="relative col-start-2 max-sm:col-span-2 max-sm:col-start-1" style={{ height: `${w.lanes.length * 1.25}rem` }}>
        <svg viewBox="0 0 100 100" preserveAspectRatio="none" className="absolute inset-0 h-full w-full" aria-hidden>
          {w.lanes.map((l, n) => <line key={l.id} x1={0} x2={100} y1={(n + 0.5) * row} y2={(n + 0.5) * row} stroke="var(--color-line)" vectorEffect="non-scaling-stroke" />)}
          {w.fog.map((f) => <rect key={`${f.lane}${f.from}`} x={x(f.from)} width={Math.max(0.2, x(f.to) - x(f.from))} y={(f.lane + 0.2) * row} height={row * 0.6} fill="var(--color-ink)" opacity={0.22} />)}
          {w.marks.map((m) => { const high = m.tone === "bad" || m.tone === "warn" ? 0.9 : 0.5; return <line key={m.key} x1={x(m.t)} x2={x(m.t)} y1={(m.lane + 0.5 - high / 2) * row} y2={(m.lane + 0.5 + high / 2) * row} stroke={LOOK[m.tone][2]} strokeWidth={high > 0.5 ? 3 : 2} vectorEffect="non-scaling-stroke" />; })}
        </svg>
        <input type="range" min={w.start} max={w.end} step={step} value={shown} aria-label="Moment" aria-valuetext={at === null ? "Now" : dateTime(new Date(at).toISOString())}
          onChange={(e) => { const t = Number(e.target.value); setAt(t >= w.end - step ? null : t); }} className="rewind absolute inset-0 h-full w-full" />
      </div>
    </div>
  );
}

export function Entry({ e, open, choose, devices }: { e: TimelineEntry; open: boolean; choose: () => void; devices: Device[] }) {
  const [Icon, tone] = LOOK[toneOf(e)], device = devices.find((d) => d.id === e.device_id);
  return (
    <li data-entry={e.id}>
      <button type="button" aria-expanded={open} onClick={choose} className={cx("flex w-full gap-3 border-t border-line py-2.5 text-left transition-colors", open ? "text-ink" : "text-soft hover:text-ink")}>
        <Icon size={16} className={cx("mt-1 shrink-0", tone)} aria-hidden />
        <span className="min-w-0 flex-1 break-words">{e.title}<span className="block text-sm text-faint">{device ? deviceName(device) : "SENTINEL X"}</span></span>
        <time dateTime={e.at} className="shrink-0 text-sm leading-6 text-faint tabular-nums">{clock(e.at)}</time>
      </button>
      {open && (
        <div className="space-y-2 pb-4 pl-7 text-sm">
          {e.detail && <p className="break-words">{e.detail}</p>}
          <p className="text-soft">
            {e.kind === "changed" ? `Happened after ${dateTime(e.since!)}, and was noticed at ${dateTime(e.at)}.` : e.until ? `First seen ${dateTime(e.at)}, last seen ${dateTime(e.until)}.` : `${dateTime(e.at)}.`}
            {e.level && ` ${LEVEL[e.level][0]}. ${STATE[e.state!]}.`}
          </p>
          <p className="text-faint">{e.evidence ? `${EVIDENCE_TEXT[e.evidence]}.` : "From the audit log of SENTINEL X."}</p>
          {e.event_id !== null && <p>{e.state === "open" && device?.status === "active" ? <Link href={`/?device=${e.device_id}&event=${e.event_id}`} className={LINK}>Look at it on the island</Link> : <Link href="/m/threats" className={LINK}>Open the Threat Center</Link>}</p>}
          {e.kind === "changed" && device && <p><Link href="/m/windows" className={LINK}>See all changes on {deviceName(device)}</Link></p>}
        </div>
      )}
    </li>
  );
}

export function Forensics() {
  const wanted = useSearchParams().get("entry"), devices = useDevices(), me = useMe(), wide = useWide(), owner = me.data?.role === "owner";
  const [days, setDays] = useState<number>(7), [kinds, setKinds] = useState(ALL), [device, setDevice] = useState<string | null>(null), [search, setSearch] = useState("");
  const [at, setAt] = useState<number | null>(null), [picked, setPicked] = useState<string | null>(wanted), [closed, setClosed] = useState(false), [playing, setPlaying] = useState(false), [pages, setPages] = useState(1);
  const list = useRef<HTMLDivElement>(null);
  const known = devices.data ?? NO_DEVICES;
  const data = useQuery({
    queryKey: ["timeline", days], refetchInterval: 60_000, placeholderData: keepPreviousData,
    queryFn: () => { const now = Date.now(); return api<Timeline>(`/timeline?start=${encodeURIComponent(new Date(now - days * 86_400_000).toISOString())}&end=${encodeURIComponent(new Date(now).toISOString())}`); },
  });
  const shown = useMemo(() => matching(data.data?.entries ?? [], kinds, device, search), [data.data, kinds, device, search]);
  const w = useMemo(() => data.data && wake(data.data, shown, known), [data.data, shown, known]);
  const chosen = shown.find((e) => e.id === picked), current = chosen ?? lastBefore(shown, at), index = current ? shown.indexOf(current) : -1;
  const limit = Math.max(pages * PAGE, index + PAGE / 2);

  const choose = useCallback((e: TimelineEntry, scroll: boolean) => {
    setPicked(e.id); setClosed(false); setAt(time(e.at)); setPlaying(false);
    if (scroll) requestAnimationFrame(() => list.current?.querySelector(`[data-entry="${e.id}"]`)?.scrollIntoView({ block: "center" }));
  }, []);
  const sail = useCallback((t: number | null) => { setPicked(null); setClosed(false); setPlaying(false); setAt(t !== null && w && t >= w.end - (w.end - w.start) / 1000 ? null : t); }, [w]);
  // Someone who came from a finding starts there.
  const started = useRef(false);
  useEffect(() => {
    if (started.current || !wanted || !data.data || data.isPlaceholderData) return;
    const e = data.data.entries.find((x) => x.id === wanted);
    if (!e && days < 90) return setDays(90);
    started.current = true;
    if (e) choose(e, true);
  }, [data.data, data.isPlaceholderData, days, wanted, choose]);
  // The list follows the picture and the strip, but only inside its own column.
  const follow = chosen ? null : current?.id;
  useEffect(() => {
    if (!follow || !wide) return;
    list.current?.querySelector(`[data-entry="${follow}"]`)?.scrollIntoView({ block: "center" });
  }, [follow, wide]);
  // Forward in time, from one record to the next.
  useEffect(() => {
    if (!playing) return;
    const id = setTimeout(() => {
      const next = at === null ? shown.at(-1) : shown.findLast((e) => time(e.at) > at);
      if (!next) { setPlaying(false); setAt(null); setPicked(null); return; }
      setPicked(next.id); setClosed(false); setAt(time(next.at));
      requestAnimationFrame(() => list.current?.querySelector(`[data-entry="${next.id}"]`)?.scrollIntoView({ block: "center" }));
    }, at === null ? 0 : 1800);
    return () => clearTimeout(id);
  }, [playing, at, shown]);

  const saving = useMutation({
    mutationFn: () => api<SavedFile>("/evidence", "POST", { start: data.data!.start, end: data.data!.end, device_id: device }),
    onSuccess: (f) => save(f.name, f.content, "application/json"),
  });
  const rows = w?.lanes.length ?? 1;
  const inset = useMemo((): Inset => (wide ? { left: 500, right: 20, top: 80, bottom: 190 + rows * 20 } : { left: 0, right: 0, top: 70, bottom: 0 }), [wide, rows]);
  const spot = spotOf("/m/forensics")!, count = (k: TimelineKind) => data.data?.entries.filter((e) => e.kind === k).length ?? 0;
  const chip = (on: boolean) => cx("px-4", on ? "bg-ink! text-(--color-base)!" : "opacity-80");
  const visible = shown.slice(0, limit);
  return (
    <div className="relative overflow-x-clip lg:h-dvh lg:overflow-clip">
      <div className="relative h-[52dvh] min-h-72 overflow-hidden lg:absolute lg:inset-0 lg:h-auto">
        {w && <Voyage wake={w} at={at} chosen={current && !closed ? current.id : null} inset={inset} sail={sail} pick={(m) => choose(m.entries[0]!, true)} />}
        <div aria-hidden className="pointer-events-none absolute inset-x-0 bottom-0 h-20 bg-linear-to-t from-base to-transparent lg:hidden" />
      </div>

      {w && (
        <section aria-label="Time" className="px-4 pt-2 lg:absolute lg:right-5 lg:bottom-24 lg:left-[32rem] lg:rounded-lg lg:bg-base/85 lg:p-4">
          <div className="mb-3 flex flex-wrap items-center gap-x-3 gap-y-2">
            <Button className="px-3" disabled={shown.length === 0} aria-label={playing ? "Pause" : "Play forward"} onClick={() => setPlaying(!playing)}>{playing ? <Pause size={16} aria-hidden /> : <Play size={16} aria-hidden />}</Button>
            <p className={cx("font-mono text-lg tabular-nums", at !== null && "text-accent-bright")}>{at === null ? "Now" : dateTime(new Date(at).toISOString())}</p>
            {at !== null && <Button kind="primary" onClick={() => sail(null)}>Back to now</Button>}
            <span className="ml-auto flex flex-wrap" role="group" aria-label="Period">
              {DAYS.map(([d, label]) => <Button key={d} kind="quiet" aria-pressed={days === d} className={cx("px-3", days === d && "text-ink underline decoration-accent decoration-2 underline-offset-8")} onClick={() => { setDays(d); sail(null); setPages(1); }}>{label}</Button>)}
            </span>
          </div>
          <Strip w={w} at={at} setAt={sail} />
        </section>
      )}

      <aside aria-label="Records" className="relative lg:shade-side lg:absolute lg:inset-y-0 lg:left-0 lg:w-[31rem]">
        <div ref={list} className="px-5 pt-6 pb-36 lg:mt-20 lg:h-[calc(100%-5rem)] lg:overflow-y-auto lg:pt-2 lg:pr-16 lg:pl-10 [scrollbar-width:thin] [scrollbar-color:var(--color-line)_transparent]">
          <nav aria-label={spot.name} className="mb-4 flex flex-wrap gap-1"><SpotRooms spot={spot} path="/m/forensics" /></nav>
          <h1 className="text-3xl leading-tight font-semibold lg:text-4xl">Digital Forensics</h1>
          <p className="mt-3 text-lg">The city is now. Sail out to sea to go back in time.</p>
          {data.data && w && (
            <>
              <div role="group" aria-label="What to show" className="mt-4 flex flex-wrap gap-2">
                {KINDS.map(([k, name]) => {
                  const on = kinds.has(k), [Icon, tone] = LOOK[KIND_TONE[k]];
                  return <Button key={k} aria-pressed={on} className={chip(on)} onClick={() => setKinds(new Set(KINDS.map(([x]) => x).filter((x) => (x === k ? !on : kinds.has(x)))))}><Icon size={15} className={on ? "" : tone} aria-hidden /> {name} {count(k)}</Button>;
                })}
              </div>
              <div className="mt-3 flex flex-wrap gap-2">
                <label className="flex min-h-10 min-w-0 flex-1 basis-40 items-center gap-2 rounded-full bg-raised px-4"><Search size={16} className="shrink-0 text-faint" aria-hidden /><span className="sr-only">Search the records</span>
                  <input value={search} onChange={(e) => setSearch(e.target.value)} placeholder="A name or an address" autoComplete="off" className="w-full min-w-0 bg-transparent text-ink outline-none placeholder:text-faint" /></label>
                {known.length > 1 && (
                  <select aria-label="Device" value={device ?? ""} onChange={(e) => setDevice(e.target.value || null)} className="min-h-10 max-w-48 rounded-full border-r-12 border-transparent bg-raised pl-4 text-ink">
                    <option value="">All devices</option>{known.map((d) => <option key={d.id} value={d.id}>{deviceName(d)}</option>)}
                  </select>
                )}
              </div>
              {wanted && started.current && !data.data.entries.some((e) => e.id === wanted) && <p className="mt-3 text-sm text-soft">That finding is older than this period, or no longer kept.</p>}
              {shown.length === 0 ? <p className="mt-6 text-soft">{data.data.entries.length ? "Nothing matches what you chose." : "Nothing was recorded in this period. That is no proof that nothing happened."}</p> : (
                <ol aria-label="Timeline" className="mt-4">
                  {visible.map((e, n) => (
                    <FragmentWithDay key={e.id} day={n === 0 || dayOf(e.at) !== dayOf(visible[n - 1]!.at) ? dayOf(e.at) : null}>
                      <Entry e={e} devices={known} open={e === current && !closed} choose={() => { if (e === current && !closed) setClosed(true); else choose(e, false); }} />
                    </FragmentWithDay>
                  ))}
                </ol>
              )}
              {shown.length > limit && <Button className="mt-3" onClick={() => setPages(Math.ceil(limit / PAGE) + 1)}>Show older</Button>}
              {data.data.truncated && <p className="mt-3 text-sm text-warn">More was recorded than fits here. Choose a shorter period to see all of it.</p>}
              <div className="mt-8 space-y-4 border-t border-line pt-5">
                {owner && (
                  <>
                    <h2 className="text-lg font-medium">Keep the evidence</h2>
                    <p className="text-sm text-soft">Saves every record of this period{device && " on this device"} as it is stored, also what is filtered out above. The audit log remembers its fingerprint, so you can check later that nobody changed it. It holds private details.</p>
                    <Button busy={saving.isPending} onClick={() => saving.mutate()}><FolderDown size={16} aria-hidden /> Save an evidence file</Button>
                    <ErrorNote error={saving.error} />
                    <FileCheck />
                  </>
                )}
                <p className="text-sm text-faint">Fog, and pale parts of the strip, are times without a report. The device may have been off. Dashes mean that this is no longer known, because reports are kept for a few days only. Changes stand at the time they were noticed, and findings at the time they were first seen.</p>
              </div>
            </>
          )}
          {data.isPending && <Loading label="Reading the records" />}
          <div className="mt-3"><ErrorNote error={data.error ?? devices.error} /></div>
        </div>
      </aside>
    </div>
  );
}

function FragmentWithDay({ day, children }: { day: string | null; children: React.ReactNode }) {
  return <>{day && <li className="pt-5 pb-2 text-sm text-accent">{day}</li>}{children}</>;
}
