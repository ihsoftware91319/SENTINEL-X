"use client";

import Link from "next/link";
import { useSearchParams } from "next/navigation";
import { Suspense, useCallback, useEffect, useMemo, useRef, useState } from "react";
import { EnrollDialog } from "@/components/enroll-dialog";
import { eventIcon, FlyCanvas, FlyPanel, Trail } from "@/components/fly";
import { Button, Empty, ErrorNote, Loading } from "@/components/ui";
import type { Coverage, Device, SecurityEvent } from "@/lib/api";
import { situation } from "@/lib/facts";
import { useActions, useDetection, useDevices, useMe, useNow, useOpenEvents } from "@/lib/hooks";
import { deviceName, useLinks, useProcesses } from "@/lib/scope";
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
  const picture = useMemo(() => space(
    links.map((l) => ({ device: l.device, name: deviceName(l.device), programs: l.programs ?? [], events: events.filter((e) => e.device_id === l.device.id) })), rows, now, tall,
  ), [links, events, rows, now, tall]);

  useEffect(() => {
    // From the address, because a second press can come before the page has drawn the first step.
    const key = (e: KeyboardEvent) => { if (e.key === "Escape" && !document.querySelector("dialog[open]")) go(outside(parsePlace(new URLSearchParams(location.search)))); };
    window.addEventListener("keydown", key);
    return () => window.removeEventListener("keydown", key);
  }, []);

  if (devices.isPending) return <Loading />;
  if (!devices.data) return <div className="p-4 sm:p-6"><ErrorNote error={devices.error} /></div>;
  const enroll = enrolling && <EnrollDialog onClose={() => setEnrolling(false)} />;
  if (active.length === 0) {
    return (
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
        {enroll}
      </div>
    );
  }
  return (
    <div className="relative overflow-x-clip lg:h-[calc(100dvh-3.5rem)] lg:overflow-hidden">
      <div className="relative h-[56dvh] min-h-80 overflow-hidden lg:absolute lg:inset-0 lg:h-auto">
        <FlyCanvas space={picture} place={place} go={go} />
        <div className="pointer-events-none absolute inset-x-0 top-0 flex flex-wrap items-start justify-between gap-2 p-3 *:pointer-events-auto sm:px-5 lg:right-96">
          <div>
            <h1 className="w-fit rounded-md bg-base/80 px-2 text-base font-medium text-soft">Command Center</h1>
            <Trail place={place} devices={active} events={events} go={go} />
          </div>
          <Button className="bg-base/80 max-sm:hidden" onClick={() => setEnrolling(true)}>Enroll a device</Button>
        </div>
        <div className="pointer-events-none absolute inset-x-0 bottom-0 flex flex-col items-start gap-2 p-3 *:pointer-events-auto sm:px-5 sm:pb-4 lg:right-96">
          <div role="status">
            {alarm && (
              <div className="flex flex-wrap items-center gap-3 border border-bad bg-panel px-4 py-3">
                {eventIcon(alarm)}<span className="min-w-0 break-words">{alarm.title}</span>
                <Button kind="primary" onClick={() => { dismiss(); go({ device: alarm.device_id, event: alarm.id }); }}>Fly there</Button>
                <Button kind="quiet" onClick={dismiss}>Not now</Button>
              </div>
            )}
          </div>
          <p className="rounded-md bg-base/80 px-2 text-sm text-faint">
            <span className="max-lg:hidden">Click to fly in, scroll to zoom, Esc to fly out.</span><span className="lg:hidden">Tap to fly in, pinch to zoom.</span>{" "}
            <Link href="/map" className="text-accent underline underline-offset-4">Live Map</Link>
          </p>
        </div>
      </div>
      <FlyPanel place={place} go={go} devices={active} rows={rows} events={events} links={links} processes={processes?.data?.items ?? null}
        situation={situation(active, detection.data, actions.data)} user={me.data} now={now} problem={devices.error ?? newest.error ?? detection.error ?? actions.error} />
      {enroll}
    </div>
  );
}

export default function Page() {
  return <Suspense fallback={<Loading />}><CommandCenter /></Suspense>;
}
