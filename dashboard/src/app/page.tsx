"use client";

import { History, Moon, Plus } from "lucide-react";
import { useSearchParams } from "next/navigation";
import { Suspense, useCallback, useEffect, useMemo, useRef, useState } from "react";
import { EnrollDialog } from "@/components/enroll-dialog";
import { Calm } from "@/components/calm";
import { eventIcon, FlyPanel, Trail } from "@/components/fly";
import { Island } from "@/components/island";
import { SoundToggle } from "@/components/sound";
import { Timeline } from "@/components/timeline";
import { Button, ErrorNote, Loading } from "@/components/ui";
import { useQuery } from "@tanstack/react-query";
import { api, type Coverage, type Device, type HistoryState, type SecurityEvent } from "@/lib/api";
import { fresh, waitingKeys } from "@/lib/calm";
import { situation } from "@/lib/facts";
import { useActions, useDetection, useDevices, useMe, useNow, useOpenEvents } from "@/lib/hooks";
import { steps } from "@/lib/replay";
import { programsAt, settle } from "@/lib/rewind";
import type { Inset, Marks } from "@/lib/world";
import { deviceName, useHistories, useLinks, useProcesses, useRecentChanges } from "@/lib/scope";
import { outside, parsePlace, placeHref, space, type Place } from "@/lib/space";

const NO_DEVICES: Device[] = [], NO_EVENTS: SecurityEvent[] = [], NO_ROWS: Coverage[] = [];
/** The camera flies to a serious event by itself only when nobody has touched the page for this long. */
const IDLE = 20_000;

const go = (place: Place) => {
  const href = placeHref(place);
  // Next.js follows the browser's own history, and nothing has to be loaded for another place.
  if (href !== `${location.pathname}${location.search}`) window.history.pushState(null, "", href);
};

/** Serious events that arrive while the page is open. Older ones wait in the list. */
function useAlarm(events: SecurityEvent[] | undefined) {
  const seen = useRef<Set<number> | null>(null), touched = useRef(0);
  const [alarm, setAlarm] = useState<SecurityEvent | null>(null);
  useEffect(() => {
    const touch = () => { touched.current = Date.now(); };
    touch();
    const names = ["pointermove", "pointerdown", "keydown", "wheel"] as const;
    names.forEach((n) => window.addEventListener(n, touch, { passive: true }));
    return () => names.forEach((n) => window.removeEventListener(n, touch));
  }, []);
  useEffect(() => {
    if (!events) return;
    const fresh = seen.current && events.find((e) => !seen.current!.has(e.id) && e.level !== "unusual");
    seen.current = new Set([...(seen.current ?? []), ...events.map((e) => e.id)]);
    if (!fresh) return;
    if (Date.now() - touched.current > IDLE && !document.querySelector("dialog[open]")) go({ device: fresh.device_id, event: fresh.id });
    else setAlarm(fresh);
  }, [events]);
  return [alarm && events?.some((e) => e.id === alarm.id) ? alarm : null, () => setAlarm(null)] as const;
}

function useMedia(rule: string) {
  const [on, setOn] = useState(false);
  useEffect(() => {
    const query = window.matchMedia(rule), read = () => setOn(query.matches);
    read();
    query.addEventListener("change", read);
    return () => query.removeEventListener("change", read);
  }, [rule]);
  return on;
}

function CommandCenter() {
  const devices = useDevices(), detection = useDetection(), actions = useActions(), newest = useOpenEvents(), me = useMe();
  const now = useNow(), tall = useMedia("(max-width: 700px)"), wide = useMedia("(min-width: 1024px)"), query = useSearchParams();
  const [enrolling, setEnrolling] = useState(false);
  const place = useMemo(() => parsePlace(new URLSearchParams(query)), [query]);
  const active = useMemo(() => devices.data?.filter((d) => d.status === "active") ?? NO_DEVICES, [devices.data]);
  const events = newest.data?.items ?? NO_EVENTS, rows = detection.data?.coverage ?? NO_ROWS;
  const links = useLinks(active, events);
  const chosen = active.find((d) => d.id === place.device);
  const [processes] = useProcesses(chosen ? [chosen] : NO_DEVICES);
  const [alarm, dismiss] = useAlarm(newest.data?.items);

  const [moment, setPast] = useState<number | null>(null), [days, setDays] = useState(1), [playing, setPlaying] = useState(false), [strip, setStrip] = useState(false);
  const [replay, setReplay] = useState<{ event: number; step: number; playing: boolean } | null>(null);
  const event = events.find((e) => e.id === place.event), replaying = replay !== null && replay.event === event?.id;
  const results = useHistories(active, event ? 3 * 1440 : days * 1440), stored = results.map((r) => r.dataUpdatedAt).join();
  const history = useQuery({ queryKey: ["connection-history", "state"], queryFn: () => api<HistoryState>("/connection-history") });
  // The results are a new array on every render, so the time of their data decides.
  // eslint-disable-next-line react-hooks/exhaustive-deps
  const histories = useMemo(() => results.flatMap((r) => r.data ?? []), [stored]);
  const [changes] = useRecentChanges(chosen ? [chosen] : NO_DEVICES, event !== undefined);
  const own = event && results[active.findIndex((d) => d.id === event.device_id)]?.data;
  const records = event ? steps(event, events, own, changes?.data?.items ?? [], [...(actions.data?.waiting ?? []), ...(actions.data?.history ?? [])]) : [];
  // An event is looked at as it is now, because that is when something can be done about it. Only its replay goes back.
  const step = Math.min(replay?.step ?? 0, records.length - 1), past = event ? (replaying ? settle(own, records[step]!.at) : null) : moment;
  const change = useCallback((next: { step?: number; playing?: boolean } | null) => setReplay((old) => (next && old ? { ...old, ...next } : null)), []);
  /** The slider leads away from an event, because it shows a moment and not a finding. */
  const rewind = useCallback((t: number | null) => {
    const here = parsePlace(new URLSearchParams(location.search));
    if (t !== null && here.event !== undefined) go({ device: here.device });
    setReplay(null);
    setPast(t);
  }, []);
  const shown = useMemo(() => (past === null ? links : links.map((l, n) => {
    const h = results[n]?.data;
    return { ...l, programs: h ? programsAt(h, past, events.filter((e) => e.device_id === l.device.id && Date.parse(e.first_at) <= past)) : null };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  })), [links, events, past, stored]);
  const picture = useMemo(() => space(
    shown.map((l) => ({ device: l.device, name: deviceName(l.device), programs: l.programs ?? [], events: events.filter((e) => e.device_id === l.device.id && (past === null || Date.parse(e.first_at) <= past)) })),
    rows, now, tall, past === null ? null : new Set(shown.filter((l) => l.programs).map((l) => l.device.id)),
  ), [shown, events, rows, now, tall, past]);

  const state = useMemo(() => situation(active, detection.data, actions.data), [active, detection.data, actions.data]);
  const [calm, setCalm] = useState<ReadonlySet<string> | null>(null);
  const marks = useMemo((): Marks => {
    if (past !== null) return {};
    const gate = state.issues.find((f) => f.id.endsWith("firewall")), serious = events.some((e) => e.level !== "unusual");
    return {
      threats: state.events ? { text: String(state.events), tone: serious ? "bad" : "warn" } : undefined,
      analyst: state.decisions ? { text: `${state.decisions} to decide`, tone: "warn" } : undefined,
      firewall: gate && { text: "look here", tone: gate.level === "bad" ? "bad" : "warn" },
    };
  }, [state, events, past]);
  // What the words and buttons cover, so that the picture stays clear of them.
  const rewound = strip || past !== null, quiet = calm !== null;
  const inset = useMemo((): Inset => quiet ? { left: 0, right: 0, top: 20, bottom: tall ? 170 : 40 }
    : wide ? { left: 480, right: 60, top: 70, bottom: rewound ? 250 : 100 } : { left: 0, right: 0, top: 70, bottom: 60 }, [quiet, tall, wide, rewound]);
  const ready = !!(detection.data && actions.data && newest.data), problem = devices.error ?? newest.error ?? detection.error ?? actions.error;
  const leave = useCallback(() => setCalm(null), []);
  const news = calm && fresh(calm, waitingKeys(state, events, actions.data));
  useEffect(() => {
    if (!calm || (!news && !problem)) return;
    // Something is new, or the backend stopped answering. Silence must never look like safety.
    setCalm(null);
    const found = events.find((e) => news === `event:${e.id}`), issue = state.issues.find((f) => news === `issue:${f.id}`);
    if (found) go({ device: found.device_id, event: found.id });
    else if (issue) go({ device: issue.device.id });
  }, [calm, news, problem, events, state]);

  useEffect(() => {
    // From the address, because a second press can come before the page has drawn the first step.
    const key = (e: KeyboardEvent) => { if (e.key === "Escape" && !document.querySelector("dialog[open]")) go(outside(parsePlace(new URLSearchParams(location.search)))); };
    window.addEventListener("keydown", key);
    return () => window.removeEventListener("keydown", key);
  }, []);

  if (devices.isPending) return <div className="pt-20"><Loading /></div>;
  if (!devices.data) return <div className="p-4 pt-24 sm:p-6 sm:pt-24"><ErrorNote error={devices.error} /></div>;
  const none = active.length === 0;
  const round = "size-12 bg-base/75! p-0!";
  // The dialog stays outside, because the first device replaces the page behind it while it is open.
  return (
    <>
      <div className={calm ? "fixed inset-0 z-30 bg-base" : "relative overflow-x-clip lg:h-dvh lg:overflow-hidden"}>
        <div className={calm ? "absolute inset-0 opacity-85" : "relative h-[58dvh] min-h-80 overflow-hidden lg:absolute lg:inset-0 lg:h-auto"}>
          <Island space={picture} place={place} marks={marks} inset={inset} go={go} />
          {!calm && (
            <>
              <h1 className="sr-only">Command Center</h1>
              <div aria-hidden className="pointer-events-none absolute inset-x-0 bottom-0 h-24 bg-linear-to-t from-base to-transparent lg:hidden" />
              <div className="pointer-events-none absolute right-3 bottom-3 z-10 flex gap-2 *:pointer-events-auto sm:right-5 lg:top-24 lg:bottom-auto lg:flex-col">
                {!none && <>
                  <SoundToggle compact />
                  <Button className={round} aria-label="Calm mode" title="Calm mode: a quiet full screen that wakes when something needs you" disabled={!ready || !!problem}
                    onClick={() => { rewind(null); setPlaying(false); setStrip(false); go({}); setCalm(new Set(waitingKeys(state, events, actions.data))); }}><Moon size={18} aria-hidden /></Button>
                  <Button className={round} aria-label="Rewind" title="Rewind: see an earlier moment" aria-pressed={rewound} onClick={() => { if (rewound) { rewind(null); setPlaying(false); } setStrip(!rewound); }}><History size={18} aria-hidden /></Button>
                </>}
                <Button className={round} aria-label="Enroll a device" title="Enroll a device" onClick={() => setEnrolling(true)}><Plus size={19} aria-hidden /></Button>
              </div>
              <div role="status" className="pointer-events-none absolute inset-x-3 bottom-18 z-10 flex justify-center *:pointer-events-auto lg:bottom-32 lg:left-[31rem]">
                {alarm && alarm.id !== place.event && (
                  <div className="flex flex-wrap items-center gap-3 rounded-lg bg-panel px-5 py-3 shadow-[0_12px_50px_rgb(0_0_0/0.4)]">
                    {eventIcon(alarm)}<span className="min-w-0 break-words">{alarm.title}</span>
                    <Button kind="primary" onClick={() => { dismiss(); setPlaying(false); setReplay(null); go({ device: alarm.device_id, event: alarm.id }); }}>Fly there</Button>
                    <Button kind="quiet" onClick={dismiss}>Not now</Button>
                  </div>
                )}
              </div>
            </>
          )}
        </div>
        {calm ? <Calm headline={state.headline} waiting={state.attention} checked={devices.dataUpdatedAt} leave={leave} /> : none ? (
          <div className="px-5 pt-4 pb-32 lg:shade-side lg:absolute lg:inset-y-0 lg:left-0 lg:flex lg:w-[36rem] lg:flex-col lg:justify-center lg:pr-28 lg:pl-10">
            <h2 className="text-3xl leading-[1.08] font-semibold lg:text-[2.75rem]">Your island is empty</h2>
            <p className="mt-4 text-lg">No devices are enrolled, so there is nothing to assess yet. Install the agent on a computer you own and enroll it with a one-time code.</p>
            <Button kind="primary" className="mt-6 min-h-12 self-start" onClick={() => setEnrolling(true)}>Add your first device</Button>
          </div>
        ) : (
          <>
            {rewound && (
              <div className="lg:absolute lg:right-5 lg:bottom-28 lg:left-[32rem] lg:rounded-lg lg:bg-base/85 lg:p-2">
                <Timeline histories={histories} events={events} now={now} at={past} setAt={rewind} days={days} setDays={setDays} playing={playing} setPlaying={setPlaying} off={history.data?.enabled === false} />
              </div>
            )}
            <FlyPanel past={past} place={place} go={go} devices={active} rows={rows} events={events} links={shown} processes={processes?.data?.items ?? null}
              situation={state} user={me.data} now={now} problem={problem}
              replay={replaying && event ? { steps: records, step, playing: replay.playing, known: !!shown.find((l) => l.device.id === event.device_id)?.programs, set: change } : null}
              offer={event && records.length > 1 ? () => setReplay({ event: event.id, step: 0, playing: true }) : null}>
              <Trail place={place} devices={active} events={events} go={go} />
            </FlyPanel>
          </>
        )}
      </div>
      {enrolling && <EnrollDialog onClose={() => setEnrolling(false)} />}
    </>
  );
}

export default function Page() {
  return <Suspense fallback={<div className="pt-20"><Loading /></div>}><CommandCenter /></Suspense>;
}
