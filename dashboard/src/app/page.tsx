"use client";

import { Moon } from "lucide-react";
import Link from "next/link";
import { useSearchParams } from "next/navigation";
import { Suspense, useCallback, useEffect, useMemo, useRef, useState } from "react";
import { EnrollDialog } from "@/components/enroll-dialog";
import { Calm } from "@/components/calm";
import { eventIcon, FlyCanvas, FlyPanel, Trail } from "@/components/fly";
import { SoundToggle } from "@/components/sound";
import { Timeline } from "@/components/timeline";
import { Button, Empty, ErrorNote, Loading } from "@/components/ui";
import { useQuery } from "@tanstack/react-query";
import { api, type Coverage, type Device, type HistoryState, type SecurityEvent } from "@/lib/api";
import { fresh, waitingKeys } from "@/lib/calm";
import { situation } from "@/lib/facts";
import { useActions, useDetection, useDevices, useMe, useNow, useOpenEvents } from "@/lib/hooks";
import { steps } from "@/lib/replay";
import { programsAt, settle } from "@/lib/rewind";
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

function useTall() {
  const [tall, setTall] = useState(false);
  useEffect(() => {
    const query = window.matchMedia("(max-width: 700px)"), read = () => setTall(query.matches);
    read();
    query.addEventListener("change", read);
    return () => query.removeEventListener("change", read);
  }, []);
  return tall;
}

function CommandCenter() {
  const devices = useDevices(), detection = useDetection(), actions = useActions(), newest = useOpenEvents(), me = useMe();
  const now = useNow(), tall = useTall(), query = useSearchParams();
  const [enrolling, setEnrolling] = useState(false);
  const place = useMemo(() => parsePlace(new URLSearchParams(query)), [query]);
  const active = useMemo(() => devices.data?.filter((d) => d.status === "active") ?? NO_DEVICES, [devices.data]);
  const events = newest.data?.items ?? NO_EVENTS, rows = detection.data?.coverage ?? NO_ROWS;
  const links = useLinks(active, events);
  const chosen = active.find((d) => d.id === place.device);
  const [processes] = useProcesses(chosen ? [chosen] : NO_DEVICES);
  const [alarm, dismiss] = useAlarm(newest.data?.items);

  const [moment, setPast] = useState<number | null>(null), [days, setDays] = useState(1), [playing, setPlaying] = useState(false);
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

  if (devices.isPending) return <Loading />;
  if (!devices.data) return <div className="p-4 sm:p-6"><ErrorNote error={devices.error} /></div>;
  // The dialog stays outside, because the first device replaces the page behind it while it is open.
  return (
    <>
      {active.length === 0 ? (
        <div className="mx-auto max-w-3xl p-4 sm:p-6">
          <div className="mb-4 flex min-h-9 items-center justify-between gap-4">
            <h1 className="text-base font-medium text-soft">Command Center</h1>
            <Button onClick={() => setEnrolling(true)}>Enroll a device</Button>
          </div>
          <section className="frame border border-line bg-panel">
            <Empty title="No devices are enrolled, so there is nothing to assess yet" action={<Button kind="primary" onClick={() => setEnrolling(true)}>Add your first device</Button>}>
              Install the agent on a computer you own and enroll it with a one-time code.
            </Empty>
          </section>
        </div>
      ) : (
        <div className={calm ? "fixed inset-0 z-30 bg-base" : "relative overflow-x-clip lg:h-[calc(100dvh-3.5rem)] lg:overflow-hidden"}>
          <div className={calm ? "absolute inset-0 opacity-60" : "relative h-[56dvh] min-h-80 overflow-hidden lg:absolute lg:inset-0 lg:h-auto"}>
            <FlyCanvas space={picture} place={place} go={go} bare={calm !== null} />
            {!calm && (
              <>
                <div className="pointer-events-none absolute inset-x-0 top-0 flex flex-wrap items-start justify-between gap-2 p-3 *:pointer-events-auto sm:px-5 lg:right-96">
                  <div>
                    <h1 className="w-fit rounded-md bg-base/80 px-2 text-base font-medium text-soft">Command Center</h1>
                    <Trail place={place} devices={active} events={events} go={go} />
                  </div>
                  <div className="flex gap-2">
                    <SoundToggle compact />
                    <Button className="bg-base/80 px-3" aria-label="Calm mode" title="Calm mode: a quiet full screen that wakes when something needs you" disabled={!ready || !!problem}
                      onClick={() => { rewind(null); setPlaying(false); go({}); setCalm(new Set(waitingKeys(state, events, actions.data))); }}><Moon size={17} aria-hidden /></Button>
                    <Button className="bg-base/80 max-sm:hidden" onClick={() => setEnrolling(true)}>Enroll a device</Button>
                  </div>
                </div>
                <div className="pointer-events-none absolute inset-x-0 bottom-0 flex flex-col items-start gap-2 p-3 *:pointer-events-auto sm:px-5 lg:right-96 lg:bottom-36">
                  <div role="status">
                    {alarm && alarm.id !== place.event && (
                      <div className="flex flex-wrap items-center gap-3 border border-bad bg-panel px-4 py-3">
                        {eventIcon(alarm)}<span className="min-w-0 break-words">{alarm.title}</span>
                        <Button kind="primary" onClick={() => { dismiss(); setPlaying(false); setReplay(null); go({ device: alarm.device_id, event: alarm.id }); }}>Fly there</Button>
                        <Button kind="quiet" onClick={dismiss}>Not now</Button>
                      </div>
                    )}
                  </div>
                  <p className="rounded-md bg-base/80 px-2 text-sm text-faint">
                    <span className="max-lg:hidden">Click to fly in, scroll to zoom, Esc to fly out.</span><span className="lg:hidden">Tap to fly in, pinch to zoom.</span>{" "}
                    <Link href="/map" className="text-accent underline underline-offset-4">Live Map</Link>
                  </p>
                </div>
              </>
            )}
          </div>
          {calm ? <Calm headline={state.headline} waiting={state.attention} checked={devices.dataUpdatedAt} leave={leave} /> : (
            <>
              <div className="lg:absolute lg:bottom-0 lg:left-0 lg:right-[24.25rem]">
                <Timeline histories={histories} events={events} now={now} at={past} setAt={rewind} days={days} setDays={setDays} playing={playing} setPlaying={setPlaying} off={history.data?.enabled === false} />
              </div>
              <FlyPanel past={past} place={place} go={go} devices={active} rows={rows} events={events} links={shown} processes={processes?.data?.items ?? null}
                situation={state} user={me.data} now={now} problem={problem}
                replay={replaying && event ? { steps: records, step, playing: replay.playing, known: !!shown.find((l) => l.device.id === event.device_id)?.programs, set: change } : null}
                offer={event && records.length > 1 ? () => setReplay({ event: event.id, step: 0, playing: true }) : null} />
            </>
          )}
        </div>
      )}
      {enrolling && <EnrollDialog onClose={() => setEnrolling(false)} />}
    </>
  );
}

export default function Page() {
  return <Suspense fallback={<Loading />}><CommandCenter /></Suspense>;
}
