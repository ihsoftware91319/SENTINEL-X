"use client";

import { useQueries, useQuery } from "@tanstack/react-query";
import { CheckCircle2, CircleHelp, ShieldAlert, TriangleAlert } from "lucide-react";
import Link from "next/link";
import { useMemo, useState } from "react";
import { api, type Coverage, type Device, type Inventory, type Reading, type SecurityEvent } from "@/lib/api";
import { ago, bytes, dateTime, nodeChecks, PLATFORM_TEXT, rates, slots, type Check } from "@/lib/facts";
import { MAX_OTHERS, MAX_SECTORS, radar } from "@/lib/radar";
import { deviceName } from "@/lib/scope";
import { MeterRow } from "./charts";
import { MapLegend, NodeMark, plural, programTitle, RadarMap } from "./radar-map";
import { LEVEL } from "./threats";
import { cx, Empty, ErrorNote, Panel, PresenceLabel } from "./ui";

export const STATE: Record<Check["state"], [string, typeof CheckCircle2]> = {
  ok: ["text-ok", CheckCircle2], warn: ["text-warn", TriangleAlert], bad: ["text-bad", ShieldAlert], unknown: ["text-faint", CircleHelp],
};
export const POSTURE: Record<Check["state"], string> = { ok: "No open problems", warn: "Worth a look", bad: "Needs action", unknown: "Not fully checked" };

export interface Count { label: string; value: number | undefined; of?: number; href: string; tone?: "warn" | "bad" }

/** The state in words, and the numbers behind it. There is no score, because nothing here measures one. */
export function Posture({ state, headline, detail, counts }: { state: Check["state"]; headline: string; detail: string; counts: Count[] }) {
  const [tone, Icon] = STATE[state];
  return (
    <section aria-label="Security posture" className="mb-5 flex flex-wrap items-end justify-between gap-x-10 gap-y-5">
      <div className="min-w-0">
        <p className={cx("flex items-center gap-2 text-sm", tone)}><Icon size={16} aria-hidden /> {POSTURE[state]}</p>
        <p className="font-display text-3xl leading-tight font-semibold sm:text-4xl">{headline}</p>
        <p className="mt-1 text-soft">{detail}</p>
      </div>
      <ul className="grid w-full grid-cols-2 gap-x-6 gap-y-3 sm:w-auto sm:grid-cols-4">
        {counts.map((c) => (
          <li key={c.label}>
            <Link href={c.href} className="flex h-full flex-col-reverse justify-end border-l-2 border-line pl-3 transition-colors hover:border-accent">
              <span className="text-sm text-soft">{c.label}</span>
              <span className={cx("font-mono text-2xl leading-8", c.tone && !!c.value && (c.tone === "bad" ? "text-bad" : "text-warn"))}>
                {c.value ?? <span className="text-sm text-faint">Loading</span>}
                {c.of !== undefined && <span className="text-base text-faint">/{c.of}</span>}
              </span>
            </Link>
          </li>
        ))}
      </ul>
    </section>
  );
}

/** All devices in one picture, around the computer whose connections are drawn. */
export function LiveMap({ devices, rows, events, now }: { devices: Device[]; rows: Coverage[]; events: SecurityEvent[]; now: number }) {
  const computers = devices.filter((d) => d.platform !== "android");
  const [picked, setPicked] = useState<string | null>(null);
  const [chosen, setChosen] = useState<string | null>(null);
  const center = computers.find((d) => d.id === picked) ?? computers[0] ?? devices[0]!;
  const computer = center.platform !== "android";
  const query = useQuery({
    queryKey: ["inventory", center.id, "connections"], enabled: computer,
    queryFn: () => api<Inventory | null>(`/devices/${center.id}/inventory/connections`),
  });
  const inv = query.data;
  const { programs } = useMemo(() => radar(inv?.items ?? [], events.filter((e) => e.device_id === center.id)), [inv, events, center.id]);
  const node = (d: Device) => ({ device: d, checks: nodeChecks(d, rows, now) });
  const others = devices.filter((d) => d.id !== center.id);
  const at = inv?.collected_at;
  const live = center.presence === "online";
  const program = programs.find((p) => programTitle(p) === chosen);
  const note = !computer ? "The phone app does not collect connections, so none are drawn."
    : query.isPending ? "Loading the connections…"
    : !at ? "This computer has not sent its connections yet."
    : programs.length === 0 ? "No program was connected to another device in this snapshot."
    : program ? `${programTitle(program)}: ${plural(program.peers.length, "address", "addresses")}, ${plural(program.connections, "connection")}.`
    : null;
  return (
    <section aria-label="Live map" className="frame min-w-0 border border-line bg-base">
      <header className="flex flex-wrap items-center justify-between gap-x-4 gap-y-1 px-4 pt-3 text-sm">
        {computers.length > 1 ? (
          <div role="group" aria-label="Computer on the map" className="flex flex-wrap gap-2">
            {computers.map((d) => (
              <button key={d.id} type="button" aria-pressed={d.id === center.id} onClick={() => { setPicked(d.id); setChosen(null); }}
                className={cx("min-h-9 rounded-md border px-3 transition-colors", d.id === center.id ? "border-accent text-ink" : "border-line text-soft hover:border-edge")}>{deviceName(d)}</button>
            ))}
          </div>
        ) : <span className="text-soft">Devices and connections</span>}
        {at && <span className={live ? "text-faint" : "text-warn"}>{live ? "Snapshot" : "Not live. Snapshot"} from {ago(at, now).toLowerCase()}</span>}
      </header>
      {query.error && !inv && <div className="px-4 pt-3"><ErrorNote error={query.error} /></div>}
      <RadarMap center={node(center)} others={others.map(node)} programs={programs} snapshot={at ?? null} chosen={chosen} onChoose={(name) => setChosen((old) => (old === name ? null : name))} />
      <p className="min-h-6 px-4 text-center text-sm text-soft" aria-live="polite">
        {note}{" "}
        {programs.length > 0 && <Link href="/m/network" className="text-accent hover:underline">All addresses</Link>}
        {programs.length > MAX_SECTORS && ` ${MAX_SECTORS} of ${programs.length} programs are drawn.`}
        {others.length > MAX_OTHERS && ` ${MAX_OTHERS} of ${others.length} other devices are drawn.`}
      </p>
      <MapLegend />
    </section>
  );
}

export function NodeCard({ device: d, rows, now }: { device: Device; rows: Coverage[]; now: number }) {
  const checks = nodeChecks(d, rows, now);
  return (
    <li className="frame min-w-0 border border-line bg-panel p-4 sm:p-5">
      <div className="flex items-center gap-4">
        <NodeMark node={{ device: d, checks }} />
        <div className="min-w-0 flex-1">
          <Link href={`/devices/view?id=${d.id}`} className="font-display text-lg font-semibold break-words hover:text-accent-bright">{d.name}</Link>
          <p className="truncate text-sm text-soft" title={d.os_version ?? undefined}>{d.os_version ?? PLATFORM_TEXT[d.platform]}</p>
        </div>
        <div className="shrink-0 text-right text-sm">
          <PresenceLabel value={d.presence} />
          <p className="text-faint">{ago(d.last_seen_at, now)}</p>
        </div>
      </div>
      <dl className="mt-4 grid grid-cols-2 gap-x-4 gap-y-3 sm:grid-cols-3">
        {checks.map((c) => {
          const [tone, Mark] = STATE[c.state];
          return (
            <div key={c.label} className="min-w-0">
              <dt className="text-sm text-faint">{c.label}</dt>
              <dd className="flex items-center gap-2"><Mark size={15} className={cx("shrink-0", tone)} aria-hidden /> {c.text}</dd>
            </div>
          );
        })}
      </dl>
      <div className="mt-4 border-t border-line pt-3">
        {d.latest ? (
          <div className="space-y-1">
            <MeterRow label="CPU" value={d.latest.cpu_percent} />
            <MeterRow label="Memory" value={d.latest.memory_percent} />
            <MeterRow label="Disk" value={d.latest.disk_percent} />
          </div>
        ) : <p className="text-sm text-soft">Enrolled, but no readings yet. {d.platform === "android" ? "Open the app on the phone." : <>Run <code className="font-mono">sentinel-agent run</code> on it.</>}</p>}
      </div>
    </li>
  );
}

const DAY = 86_400_000;
const SLOTS = 96; // A quarter of an hour each.
const RANK = { malicious: 3, suspicious: 2, unusual: 1 } as Record<SecurityEvent["level"], number>;
const clock = (t: number) => new Date(t).toLocaleTimeString(undefined, { hour: "2-digit", minute: "2-digit" });

/** One lane per device: traffic from the counters in its signed reports, and the events that still wait. */
export function DayStrip({ devices, events, now }: { devices: Device[]; events: SecurityEvent[]; now: number }) {
  const histories = useQueries({
    queries: devices.map((d) => ({
      // Not under "history": a whole day is too much to fetch again after every report.
      queryKey: ["day", d.id], queryFn: () => api<Reading[]>(`/devices/${d.id}/heartbeats?minutes=1440`),
      refetchInterval: (q: { state: { data?: Reading[] } }) => ((q.state.data?.length ?? 0) < 60 ? 15_000 : 120_000),
    })),
  });
  const from = now - DAY;
  return (
    <Panel title="Last 24 hours" flush action={<span className="text-sm text-faint">Network traffic, in and out together</span>}>
      <div className="px-4 py-4 sm:px-5">
        <ul className="space-y-4">
          {devices.map((d, n) => {
            const query = histories[n]!;
            const points = rates(query.data ?? []);
            const latest = points.findLast((p) => p.value !== null)?.value;
            const bars = slots(points, from, now, SLOTS);
            const top = Math.max(1, ...bars.map((b) => b ?? 0));
            const known = latest !== undefined && latest !== null;
            const marks = new Map<number, SecurityEvent[]>();
            for (const e of events) {
              const slot = Math.floor(((Date.parse(e.last_at) - from) / DAY) * SLOTS);
              if (e.device_id === d.id && slot >= 0 && slot < SLOTS) marks.set(slot, [...(marks.get(slot) ?? []), e]);
            }
            return (
              <li key={d.id} className="grid gap-x-6 gap-y-1 lg:grid-cols-[11rem_minmax(0,1fr)]">
                <div className="flex items-baseline justify-between gap-4 lg:block">
                  <p className="truncate">{deviceName(d)}</p>
                  <p className="shrink-0 font-mono text-sm text-soft">{known ? `${bytes(latest)}/s` : query.isPending ? "Loading" : "Not measured"}</p>
                </div>
                {query.error && !query.data ? <ErrorNote error={query.error} /> : (
                  <div className="flex h-16 gap-px border-b border-edge" role="img"
                    aria-label={`Traffic on ${d.name}, ${known ? `latest reading ${bytes(latest)}/s, highest quarter of an hour ${bytes(top)}/s` : "no readings"}. ${plural([...marks.values()].flat().length, "event")} to review in this period.`}>
                    {bars.map((b, slot) => {
                      const found = marks.get(slot);
                      const worst = found?.reduce((a, e) => ((RANK[e.level] ?? 0) > (RANK[a.level] ?? 0) ? e : a));
                      const t = from + (slot * DAY) / SLOTS;
                      return (
                        <div key={slot} title={`${clock(t)}: ${b === null ? "no report" : `${bytes(b)}/s`}${found ? `. ${found.map((e) => e.title).join(", ")}` : ""}`} className="group/bar relative flex flex-1 items-end pt-3">
                          {worst && (
                            <svg viewBox="0 0 10 8" className={cx("absolute top-0 left-1/2 w-2.5 -translate-x-1/2", LEVEL[worst.level][1])} aria-hidden><path d="M0 0H10L5 8Z" fill="currentColor" /></svg>
                          )}
                          <div className={cx("w-full", b === null ? "bg-line" : "bg-accent/70 group-hover/bar:bg-accent-bright")} style={{ height: b === null ? 1 : `${Math.max(4, (b / top) * 100)}%` }} />
                        </div>
                      );
                    })}
                  </div>
                )}
              </li>
            );
          })}
        </ul>
        <div className="mt-1 flex justify-between font-mono text-xs text-faint lg:ml-50">
          {[0, 1, 2, 3].map((n) => <span key={n}>{clock(from + (n * DAY) / 4)}</span>)}<span>Now</span>
        </div>
        <p className="mt-3 text-sm text-faint">Each device has its own scale. Empty stretches are times without a report. A triangle is a security event that waits for review.</p>
      </div>
    </Panel>
  );
}

export function RecentEvents({ events, devices, now }: { events: SecurityEvent[]; devices: Device[]; now: number }) {
  return (
    <Panel title="Latest security events" flush action={<Link href="/m/threats" className="text-sm text-accent hover:underline">Threat Center</Link>}>
      {events.length === 0 ? <Empty title="No event waits for you">This covers only what the detection rules could read.</Empty> : (
        <ul>
          {events.slice(0, 5).map((e) => {
            const [level, tone, Icon] = LEVEL[e.level];
            return (
              <li key={e.id} className="flex gap-3 border-t border-line px-4 py-3 first:border-t-0 sm:px-5">
                <Icon size={18} className={cx("mt-1 shrink-0", tone)} aria-hidden />
                <div className="min-w-0 flex-1">
                  <p className="break-words">{e.title}</p>
                  <p className="text-sm text-faint">{level} on {devices.find((d) => d.id === e.device_id)?.name ?? "a removed device"}</p>
                </div>
                <time dateTime={e.last_at} title={dateTime(e.last_at)} className="shrink-0 text-sm text-faint tabular-nums">{ago(e.last_at, now)}</time>
              </li>
            );
          })}
        </ul>
      )}
    </Panel>
  );
}
