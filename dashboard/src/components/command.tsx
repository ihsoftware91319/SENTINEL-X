"use client";

import { useQueries } from "@tanstack/react-query";
import { CheckCircle2, CircleHelp, Laptop, ShieldAlert, ShieldCheck, ShieldQuestion, Smartphone, TriangleAlert } from "lucide-react";
import Link from "next/link";
import { api, type Coverage, type Device, type Reading, type SecurityEvent } from "@/lib/api";
import { ago, bytes, dateTime, nodeChecks, PLATFORM_TEXT, rates, timeWindow, withGaps, type Check } from "@/lib/facts";
import { Meter, TimePlot } from "./charts";
import { LEVEL } from "./threats";
import { cx, Empty, ErrorNote, Panel, PresenceLabel } from "./ui";

const STATE: Record<Check["state"], [string, typeof CheckCircle2]> = {
  ok: ["text-ok", CheckCircle2], warn: ["text-warn", TriangleAlert], bad: ["text-bad", ShieldAlert], unknown: ["text-faint", CircleHelp],
};
const POSTURE: Record<Check["state"], [string, typeof ShieldCheck]> = {
  ok: ["No open problems", ShieldCheck], warn: ["Worth a look", TriangleAlert], bad: ["Needs action", ShieldAlert], unknown: ["Not fully checked", ShieldQuestion],
};

export interface Count { label: string; value: number | undefined; of?: number; href: string; tone?: "warn" | "bad" }

/** The one-line answer, in words. There is no score, because nothing here measures one. */
export function Posture({ state, counts }: { state: Check["state"]; counts: Count[] }) {
  const [text, Icon] = POSTURE[state];
  return (
    <section aria-label="Security posture" className="mb-5 grid overflow-hidden rounded-lg border border-line bg-panel lg:grid-cols-[minmax(0,1fr)_minmax(0,2fr)]">
      <div className="flex items-center gap-4 border-b border-line p-5 lg:border-r lg:border-b-0">
        <Icon size={36} strokeWidth={1.5} className={cx("shrink-0", STATE[state][0])} aria-hidden />
        <div>
          <p className="text-sm text-faint">Security posture</p>
          <p className="font-display text-2xl leading-tight font-semibold">{text}</p>
        </div>
      </div>
      <ul className="grid grid-cols-2 gap-px bg-line sm:grid-cols-4">
        {counts.map((c) => (
          <li key={c.label} className="bg-panel">
            <Link href={c.href} className="flex h-full flex-col-reverse justify-end px-5 py-4 transition-colors hover:bg-raised focus-visible:-outline-offset-2">
              <span className="text-sm text-soft">{c.label}</span>
              <span className="flex items-center gap-2 font-display text-2xl leading-8 font-semibold">
                {c.value ?? <span className="text-base text-faint">Loading</span>}
                {c.of !== undefined && <span className="text-base font-medium text-faint">of {c.of}</span>}
                {c.tone && !!c.value && <TriangleAlert size={16} className={c.tone === "bad" ? "text-bad" : "text-warn"} aria-hidden />}
              </span>
            </Link>
          </li>
        ))}
      </ul>
    </section>
  );
}

export function NodeCard({ device: d, rows, now }: { device: Device; rows: Coverage[]; now: number }) {
  const Icon = d.platform === "android" ? Smartphone : Laptop;
  return (
    <li className="flex min-w-0 flex-col bg-panel p-4 sm:p-5">
      <div className="flex items-start gap-3">
        <Icon size={20} className="mt-1 shrink-0 text-accent" aria-hidden />
        <div className="min-w-0 flex-1">
          <Link href={`/devices/view?id=${d.id}`} className="font-medium break-words underline decoration-edge underline-offset-4 hover:decoration-accent">{d.name}</Link>
          <p className="truncate text-sm text-soft" title={d.os_version ?? undefined}>{d.os_version ?? PLATFORM_TEXT[d.platform]}</p>
        </div>
      </div>
      <dl className="mt-4 divide-y divide-line border-y border-line text-sm">
        {nodeChecks(d, rows).map((c) => {
          const [tone, Mark] = STATE[c.state];
          return (
            <div key={c.label} className="flex items-center justify-between gap-4 py-2">
              <dt className="text-soft">{c.label}</dt>
              <dd className="flex items-center gap-2 text-right"><Mark size={15} className={cx("shrink-0", tone)} aria-hidden /> {c.text}</dd>
            </div>
          );
        })}
      </dl>
      <div className="mt-4 flex-1">
        {d.latest ? (
          <div className="grid gap-x-4 gap-y-3 sm:grid-cols-3">
            <Meter label="CPU" value={d.latest.cpu_percent} />
            <Meter label="Memory" value={d.latest.memory_percent} />
            <Meter label="Disk" value={d.latest.disk_percent} />
          </div>
        ) : <p className="text-sm text-soft">Enrolled, but no readings yet. {d.platform === "android" ? "Open the app on the phone." : <>Run <code className="font-mono">sentinel-agent run</code> on it.</>}</p>}
      </div>
      <p className="mt-4 flex flex-wrap items-center justify-between gap-x-4 text-sm text-faint">
        <span className="text-ink"><PresenceLabel value={d.presence} /></span>
        <span>Last synchronized {ago(d.last_seen_at, now).toLowerCase()}</span>
      </p>
    </li>
  );
}

const HOUR = 60;

/** Total traffic per device over the last hour, from the counters in its signed reports. */
export function NetworkActivity({ devices, now }: { devices: Device[]; now: number }) {
  const histories = useQueries({
    queries: devices.map((d) => ({
      queryKey: ["history", d.id, HOUR], queryFn: () => api<Reading[]>(`/devices/${d.id}/heartbeats?minutes=${HOUR}`),
    })),
  });
  return (
    <Panel title="Network activity" flush action={<Link href="/m/network" className="text-sm text-accent hover:underline">Network Radar</Link>}>
      <ul>
        {devices.map((d, n) => {
          const query = histories[n]!;
          const rows = query.data ?? [];
          const points = withGaps(rates(rows), d.report_interval_seconds);
          const latest = points.findLast((p) => p.value !== null)?.value;
          const [from, to] = timeWindow(rows.map((r) => Date.parse(r.received_at)), HOUR, now);
          return (
            <li key={d.id} className="border-t border-line px-4 py-3 first:border-t-0 sm:px-5">
              <p className="flex items-baseline justify-between gap-4">
                <span className="min-w-0 truncate text-soft">{d.name}</span>
                <span className="shrink-0 font-medium tabular-nums">
                  {latest !== undefined && latest !== null ? `${bytes(latest)}/s` : <span className="font-normal text-faint">{query.isPending ? "Loading" : "Not measured"}</span>}
                </span>
              </p>
              {query.error && !query.data && <ErrorNote error={query.error} />}
              {latest !== undefined && <TimePlot small title={`Traffic on ${d.name}`} points={points} format={(v) => `${bytes(v)}/s`} from={from} to={to} />}
            </li>
          );
        })}
      </ul>
      <p className="border-t border-line px-4 py-3 text-sm text-faint sm:px-5">In and out together, up to the last hour. Breaks are times without a report.</p>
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
