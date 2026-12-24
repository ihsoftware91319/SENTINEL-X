"use client";

import { useQuery } from "@tanstack/react-query";
import { Camera, MapPin, Mic, TriangleAlert } from "lucide-react";
import Link from "next/link";
import { useState } from "react";
import { api, type Device, type Inventory } from "@/lib/api";
import { ago, CAPABILITY_TEXT, dateTime, duration, resourceUse, RESOURCES, type Resource, type ResourceUse, type Use } from "@/lib/facts";
import { useNow, useOpenEvents } from "@/lib/hooks";
import { Button, cx, Empty, ErrorNote, Loading, Panel } from "./ui";

const ABOUT: Record<Resource, [title: string, Icon: typeof Mic, settings: string]> = {
  camera: ["Camera", Camera, "Settings, Privacy, Camera"], microphone: ["Microphone", Mic, "Settings, Privacy, Microphone"],
  location: ["Location", MapPin, "Settings, Privacy, Location"],
};
const ROWS = 6;

function length(u: Use): string {
  if (!u.start || !u.stop) return u.now ? "" : "End not recorded";
  const seconds = Math.round((Date.parse(u.stop) - Date.parse(u.start)) / 1000);
  return seconds < 60 ? `For ${Math.max(1, seconds)} s` : `For ${duration(seconds)}`;
}

function Row({ u, now, fresh }: { u: Use; now: number; fresh: boolean }) {
  return (
    <li className="border-t border-line py-2.5">
      <div className="flex items-baseline justify-between gap-4">
        <span className="min-w-0 break-words">{u.name}</span>
        <span className={cx("shrink-0 text-sm tabular-nums", u.now && fresh ? "font-medium text-warn" : "text-soft")} title={u.start ? dateTime(u.start) : undefined}>
          {u.now && fresh ? "In use now" : u.start ? ago(u.start, now) : "Never"}
        </span>
      </div>
      <p className="flex justify-between gap-4 text-sm text-faint">
        <span className="min-w-0 font-mono text-xs leading-5 break-all">{u.path ?? "Store app"}</span>
        <span className="shrink-0">{u.access === "denied" ? <span className="text-ok">Access is off</span> : length(u)}</span>
      </p>
    </li>
  );
}

function ResourcePanel({ resource, use, now, fresh, device }: { resource: Resource; use: ResourceUse; now: number; fresh: boolean; device: string }) {
  const [all, setAll] = useState(false);
  const [title, Icon, settings] = ABOUT[resource];
  const live = fresh ? use.used.filter((u) => u.now) : [], last = use.used[0];
  const listed = use.switches.length > 0 || use.used.length > 0 || use.unused.length > 0;
  return (
    <Panel title={title}>
      <div className="flex items-start gap-4">
        <span className={cx("grid size-12 shrink-0 place-items-center rounded-full border", live.length ? "border-warn text-warn" : "border-edge text-faint")}><Icon size={22} aria-hidden /></span>
        <div className="min-w-0">
          <p className="font-display text-xl font-semibold">{live.length ? "In use now" : last ? `Last used ${ago(last.start, now).toLowerCase()}` : listed ? "No use recorded" : "Nothing recorded by Windows"}</p>
          <p className="break-words text-soft">{live.length ? live.map((u) => u.name).join(", ") : last ? `By ${last.name}` : "This does not prove that it was never used."}</p>
        </div>
      </div>
      {use.switches.length > 0 && (
        <dl aria-label={`${title} switches in Windows`} className="mt-5 rounded-md bg-panel px-4 py-2">
          {use.switches.map((s) => (
            <div key={s.label} className="flex justify-between gap-4 py-1.5 text-sm">
              <dt className="text-soft">{s.label}</dt>
              <dd className={s.access === "denied" ? "font-medium text-ok" : s.access ? "" : "text-faint"}>{s.access === "denied" ? "Off" : s.access === "allowed" ? "Allowed" : s.access === "ask" ? "Asks first" : "Not stated"}</dd>
            </div>
          ))}
        </dl>
      )}
      <p className="mt-2 text-sm text-faint">Change this in Windows under {settings}.</p>
      {use.used.length > 0 && <ul aria-label={`${title} use on ${device}`} className="mt-4">{use.used.slice(0, all ? undefined : ROWS).map((u) => <Row key={u.key} u={u} now={now} fresh={fresh} />)}</ul>}
      {use.used.length > ROWS && !all && <Button className="mt-3" onClick={() => setAll(true)}>Show all {use.used.length}</Button>}
      {use.unused.length > 0 && (
        <details className="mt-4 border-t border-line pt-3 text-sm">
          <summary className="cursor-pointer text-soft">{use.unused.length} {use.unused.length === 1 ? "program" : "programs"} without a recorded use</summary>
          <ul className="mt-2 space-y-1.5">
            {use.unused.map((u) => <li key={u.key} className="flex justify-between gap-4"><span className="min-w-0 break-words">{u.name}</span><span className="shrink-0 text-faint">{u.access === "denied" ? "Access is off" : u.access === "allowed" ? "Allowed" : u.access === "ask" ? "Asks first" : "Not stated"}</span></li>)}
          </ul>
        </details>
      )}
    </Panel>
  );
}

function Computer({ d, now }: { d: Device; now: number }) {
  const query = useQuery({ queryKey: ["inventory", d.id, "privacy"], queryFn: () => api<Inventory | null>(`/devices/${d.id}/inventory/privacy`) });
  const title = `Camera, microphone and location on ${d.name}`;
  if (query.isPending) return <Loading />;
  const inv = query.data;
  if (query.error && !inv) return <ErrorNote error={query.error} />;
  if (!inv) return <Panel title={title} flush><Empty title="No report yet">The agent sends this while it runs, from version 0.11.0 on.</Empty></Panel>;
  if (!inv.collected_at) return <Panel title={title} flush><Empty title={CAPABILITY_TEXT[inv.status]}>{inv.detail}</Empty></Panel>;
  const failed = inv.status !== "AVAILABLE" && inv.status !== "LIMITED";
  // "Now" is only said while reports arrive, which is once a minute.
  const fresh = !failed && d.presence === "online" && now - Date.parse(inv.collected_at) < 180_000;
  return (
    <section aria-label={title} className="space-y-4">
      <div className="grid items-start gap-5 xl:grid-cols-3">
        {RESOURCES.map((r) => <ResourcePanel key={r} resource={r} use={resourceUse(inv.items, r)} now={now} fresh={fresh} device={d.name} />)}
      </div>
      <p className={cx("max-w-[75ch] px-4 text-sm sm:px-5", fresh ? "text-faint" : "text-warn")}>
        Read on {d.name} {ago(inv.collected_at, now).toLowerCase()}. {!fresh && "It is not reporting right now, so newer uses are missing. "}{inv.detail}
      </p>
    </section>
  );
}

export function PrivacyGuard({ devices }: { devices: Device[] }) {
  const now = useNow();
  const open = useOpenEvents();
  const [chosen, setChosen] = useState<string | null>(null);
  const computers = devices.filter((d) => d.platform !== "android");
  const device = computers.find((d) => d.id === chosen) ?? computers.find((d) => d.platform === "windows") ?? computers[0];
  const found = (open.data?.items ?? []).filter((e) => e.rule.startsWith("privacy."));
  if (!device) return <Panel title="Your computers" flush><Empty title="No computer is enrolled">Enroll one in the Device Manager. Android does not tell apps which other app uses the camera or microphone.</Empty></Panel>;
  return (
    <div className="space-y-5">
      {found.length > 0 && (
        <Panel title={`To review (${found.length})`} flush action={<Link href="/m/threats" className="text-sm text-accent underline underline-offset-4">Review in the Threat Center</Link>}>
          <ul>
            {found.map((e) => (
              <li key={e.id} className="border-t border-line px-4 py-3 first:border-t-0 sm:px-5">
                <p className="flex items-start gap-2 font-medium"><TriangleAlert size={16} className={cx("mt-1 shrink-0", e.level === "unusual" ? "text-warn" : "text-bad")} aria-hidden />{e.title}</p>
                <p className="mt-1 max-w-[75ch] text-sm text-soft">{computers.find((d) => d.id === e.device_id)?.name ?? "Another computer"}, {dateTime(e.last_at)}. {e.action}</p>
              </li>
            ))}
          </ul>
        </Panel>
      )}
      {computers.length > 1 && (
        <div role="group" aria-label="Computer" className="flex flex-wrap gap-2 px-4 sm:px-5">
          {computers.map((d) => <Button key={d.id} aria-pressed={d === device} className={d === device ? "bg-accent! text-accent-ink!" : ""} onClick={() => setChosen(d.id)}>{d.name}</Button>)}
        </div>
      )}
      <Computer key={device.id} d={device} now={now} />
      <p className="max-w-[75ch] px-4 text-sm text-faint sm:px-5">
        SENTINEL X reads Windows&apos; own record. It never uses the camera, microphone or location itself, and it does not change these switches. A cover over the camera is the one protection no program can get around.
      </p>
    </div>
  );
}
