"use client";

import { useQuery } from "@tanstack/react-query";
import Link from "next/link";
import { useSearchParams } from "next/navigation";
import { Suspense, useState } from "react";
import { SensorTable } from "@/components/sensor-table";
import { TimeChart } from "@/components/charts";
import { HardwareOf } from "@/components/network-pages";
import { Button, CapabilityLabel, Empty, ErrorNote, Facts, Loading, PageHeader, Panel, PresenceLabel } from "@/components/ui";
import { api, type Device, type Reading } from "@/lib/api";
import { ago, bytes, CAPABILITY_NAME, dateTime, duration, percent, PLATFORM_TEXT, rates, sensors, timeWindow, withGaps } from "@/lib/facts";
import { useNow } from "@/lib/hooks";

const RANGES = [[60, "1 hour"], [360, "6 hours"], [1440, "24 hours"]] as const;
const KEY_STORAGE: Record<string, string> = {
  android_strongbox: "Dedicated security chip (StrongBox)", android_tee: "Phone's secure hardware",
  android_hardware: "Phone's secure hardware", android_software: "Android Keystore, in software",
  windows_dpapi: "Encrypted for the Windows account (DPAPI)", file_0600: "File readable only by its owner",
};

function View() {
  const id = useSearchParams().get("id") ?? "";
  const [minutes, setMinutes] = useState<number>(60);
  const now = useNow();
  const device = useQuery({ queryKey: ["devices", id], queryFn: () => api<Device>(`/devices/${encodeURIComponent(id)}`), refetchInterval: 20_000 });
  const history = useQuery({
    queryKey: ["history", id, minutes],
    queryFn: () => api<Reading[]>(`/devices/${encodeURIComponent(id)}/heartbeats?minutes=${minutes}`),
    placeholderData: (prev) => prev,
  });
  if (device.isPending) return <Loading />;
  if (!device.data) return <div className="space-y-3"><ErrorNote error={device.error} /><Link href="/devices" className="text-accent underline">All devices</Link></div>;

  const d = device.data, r = d.latest, rows = history.data ?? [];
  const [from, to] = timeWindow(rows.map((x) => Date.parse(x.received_at)), minutes, now);
  const series = (f: (x: Reading) => number | null) => withGaps(rows.map((x) => ({ t: Date.parse(x.received_at), value: f(x) })), d.report_interval_seconds);
  return (
    <>
      <PageHeader title={d.name}>
        <span className="flex flex-wrap items-center gap-x-4">
          <PresenceLabel value={d.presence} /> <span>Last report {ago(d.last_seen_at, now).toLowerCase()}</span>
        </span>
      </PageHeader>
      <div className="space-y-5">
        <Panel title="Details">
          <Facts rows={[
            ["Platform", PLATFORM_TEXT[d.platform]], ["System", d.os_version ?? "Not reported"],
            ["Manufacturer", d.manufacturer ?? "Not reported"], ["Model", d.model ?? "Not reported"],
            ["Running for", duration(r?.uptime_seconds)],
            ["Battery", !r ? "Not measured" : r.battery_percent === null ? "None found" : `${percent(r.battery_percent)}${r.battery_charging ? ", charging" : ""}`],
            ["Memory", r ? `${percent(r.memory_percent)} of ${bytes(r.memory_total_bytes)}` : "Not measured"],
            ["System disk", r ? `${percent(r.disk_percent)} of ${bytes(r.disk_total_bytes)}` : "Not measured"],
            ["Agent version", d.agent_version], ["Enrolled", dateTime(d.enrolled_at)],
            ["Key protection", KEY_STORAGE[d.key_storage] ?? d.key_storage],
          ]} />
          <p className="mt-3 text-sm text-faint">Key fingerprint <span className="font-mono break-all">{d.key_fingerprint}</span></p>
        </Panel>

        <div role="group" aria-label="Time range" className="flex flex-wrap gap-2 px-4 sm:px-5">
          {RANGES.map(([m, label]) => (
            <Button key={m} aria-pressed={m === minutes} className={m === minutes ? "bg-accent! text-accent-ink!" : ""} onClick={() => setMinutes(m)}>{label}</Button>
          ))}
        </div>
        <ErrorNote error={history.error} />
        <div className="grid gap-5 lg:grid-cols-2 2xl:grid-cols-3">
          <TimeChart title="CPU" points={series((x) => x.cpu_percent)} format={(n) => `${Math.round(n)}%`} max={100} from={from} to={to} />
          <TimeChart title="Memory" points={series((x) => x.memory_percent)} format={(n) => `${Math.round(n)}%`} max={100} from={from} to={to} />
          <TimeChart title="Network traffic, in and out" points={withGaps(rates(rows), d.report_interval_seconds)} format={(n) => `${bytes(n)}/s`} from={from} to={to} />
        </div>
        <p className="text-sm text-faint">Measured on the device and signed with its key. Breaks in a line are times without a report.</p>

        {d.platform !== "android" && (
          <p className="flex flex-wrap gap-x-6 gap-y-1">
            <Link href={`/m/windows?device=${d.id}`} className="text-accent underline underline-offset-4">Processes, services, startup and software</Link>
            <Link href={`/m/network?device=${d.id}`} className="text-accent underline underline-offset-4">Network connections</Link>
            <Link href="/traffic" className="text-accent underline underline-offset-4">Data sent and received</Link>
          </p>
        )}
        {d.platform !== "android" && <HardwareOf d={d} />}

        {sensors(d).length > 0 && <Panel title="Sensors" flush><SensorTable rows={sensors(d)} label={`Sensors in ${d.name}`} /></Panel>}

        <Panel title="Capabilities" flush action={<span className="text-sm text-faint">Checked {ago(d.capabilities_at, now).toLowerCase()}</span>}>
          {d.capabilities.length === 0 ? <Empty title="No report yet">The agent sends this when it starts.</Empty> : (
            <ul>
              {d.capabilities.map((c) => (
                <li key={c.key} className="grid gap-x-6 border-t border-line px-4 py-3 first:border-t-0 sm:grid-cols-[14rem_9.5rem_minmax(0,1fr)] sm:px-5">
                  <span>{CAPABILITY_NAME[c.key] ?? c.key}</span><CapabilityLabel value={c.status} /><span className="text-sm text-soft">{c.detail}</span>
                </li>
              ))}
            </ul>
          )}
        </Panel>
      </div>
    </>
  );
}

export default function Page() {
  return <Suspense fallback={<Loading />}><View /></Suspense>;
}
