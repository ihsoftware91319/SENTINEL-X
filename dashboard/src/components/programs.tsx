"use client";

import { useQuery } from "@tanstack/react-query";
import Link from "next/link";
import { useState } from "react";
import { api, type ChangePage, type Device, type Inventory, type InventoryKind } from "@/lib/api";
import { ago, bytes, dateTime, describeChange, phoneChecks } from "@/lib/facts";
import { useNow } from "@/lib/hooks";
import { fits, FILTERS, runningPrograms, type Filter, type Running } from "@/lib/programs";
import { deviceName, isComputer } from "@/lib/scope";
import { List } from "./inventory";
import { Button, Empty, ErrorNote, Loading, Panel } from "./ui";

const SHOWN = 60;
const some = (list: (string | number)[], most = 3) => (list.length > most ? `${list.slice(0, most).join(", ")} and ${list.length - most} more` : list.join(", "));

function Row({ r }: { r: Running }) {
  const facts: string[] = [
    r.addresses.length ? `Connected to ${some(r.addresses)}` : "", r.ports.length ? `Waits for others on port ${some(r.ports)}` : "",
    r.starts.length ? `Starts by itself: ${some(r.starts, 2)}` : "", r.uses.length ? `Has used your ${r.uses.join(" and ")}` : "",
  ].filter(Boolean);
  return (
    <li className="border-t border-line px-4 py-3 sm:px-5">
      <p className="flex flex-wrap items-baseline justify-between gap-x-6">
        <span className="font-medium">{r.name}{r.copies > 1 && <span className="font-normal text-faint"> {r.copies} times</span>}</span>
        <span className="text-sm text-soft tabular-nums">{r.memory === null ? "Memory not readable" : bytes(r.memory)}</span>
      </p>
      <p className="font-mono text-xs break-all text-faint">{r.path ?? "The system did not show the file, because it belongs to another account or to the system itself"}</p>
      {facts.map((f) => <p key={f} className="text-sm break-words text-soft">{f}</p>)}
    </li>
  );
}

const KINDS = ["processes", "connections", "startup", "privacy"] as const satisfies InventoryKind[];

function Now({ d }: { d: Device }) {
  const now = useNow(), [filter, setFilter] = useState<Filter>("all"), [search, setSearch] = useState("");
  const lists = useQuery({
    queryKey: ["inventory", d.id, "programs"], refetchInterval: 60_000,
    queryFn: () => Promise.all(KINDS.map((k) => api<Inventory | null>(`/devices/${d.id}/inventory/${k}`))),
  });
  if (lists.isPending) return <Loading />;
  if (!lists.data) return <div className="p-5"><ErrorNote error={lists.error} /></div>;
  const [processes, connections, startup, privacy] = lists.data;
  if (!processes?.collected_at) return <Empty title="No list of programs yet">The agent sends it while it runs.</Empty>;
  const all = runningPrograms({ processes: processes.items, connections: connections?.items ?? [], startup: startup?.items ?? [], privacy: privacy?.items ?? [] });
  const wanted = search.trim().toLowerCase();
  const rows = all.filter((r) => fits(r, filter) && (!wanted || r.name.toLowerCase().includes(wanted) || (r.path ?? "").toLowerCase().includes(wanted)));
  return (
    <>
      <div className="flex flex-wrap items-center gap-2 px-4 pb-3 sm:px-5">
        {(Object.keys(FILTERS) as Filter[]).map((f) => <Button key={f} aria-pressed={f === filter} className={f === filter ? "bg-accent! text-accent-ink!" : ""} onClick={() => setFilter(f)}>{FILTERS[f]} ({all.filter((r) => fits(r, f)).length})</Button>)}
        <input type="search" value={search} onChange={(e) => setSearch(e.target.value)} placeholder="Search" aria-label="Search running programs" className="min-h-10 w-full rounded-md border border-edge bg-base px-3 text-sm sm:w-56" />
      </div>
      <p className="px-4 pb-3 text-sm text-faint sm:px-5">Read {ago(processes.collected_at, now).toLowerCase()}. Lists are read at different times, so a program that just started may miss a detail.</p>
      <ul aria-label="Running programs">{rows.slice(0, SHOWN).map((r) => <Row key={r.key} r={r} />)}</ul>
      {rows.length === 0 && <p className="border-t border-line px-4 py-6 text-soft sm:px-5">No running program fits.</p>}
      {rows.length > SHOWN && <p className="border-t border-line px-4 py-3 text-sm text-soft sm:px-5">Showing {SHOWN} of {rows.length}. Search to narrow the list.</p>}
    </>
  );
}

function Changes({ d }: { d: Device }) {
  const changes = useQuery({ queryKey: ["changes", d.id, "software"], queryFn: () => api<ChangePage>(`/devices/${d.id}/changes?kind=software&limit=20`) });
  if (changes.isPending) return <Loading />;
  if (!changes.data) return <div className="p-5"><ErrorNote error={changes.error} /></div>;
  if (!changes.data.items.length) return <Empty title="No change recorded">Installing, updating or removing a program appears here.</Empty>;
  return (
    <ul>
      {changes.data.items.map((c) => {
        const { title, lines } = describeChange(c);
        return (
          <li key={c.id} className="border-t border-line px-4 py-3 first:border-t-0 sm:px-5">
            <p className="font-medium break-words">{title}</p>
            {lines.map((l) => <p key={l} className="text-sm break-words text-soft">{l}</p>)}
            <p className="text-sm text-faint">Between {dateTime(c.since)} and {dateTime(c.at)}</p>
          </li>
        );
      })}
    </ul>
  );
}

function Phone({ d }: { d: Device }) {
  const now = useNow(), checks = phoneChecks(d), apps = d.capabilities.find((c) => c.key === "apps.inventory");
  return (
    <Panel title={`Apps on ${deviceName(d)}`}>
      <p>{apps?.detail ?? "The app has not told what it can see."}</p>
      {checks && <p className="mt-2 text-soft">Last checked {ago(checks.at, now).toLowerCase()} on the phone itself{checks.missing.length ? `, without: ${checks.missing.join(", ")}` : ""}.</p>}
      <p className="mt-2 max-w-[70ch] text-soft">The list of apps stays on the phone, because it tells a lot about you. Only an app that a rule finds odd is reported, and it appears in the <Link href="/m/threats" className="text-accent underline">Threat Center</Link>. To see the list, open the app and choose Apps.</p>
    </Panel>
  );
}

export function ProgramIntelligence({ devices }: { devices: Device[] }) {
  if (!devices.length) return <Panel title="Programs" flush><Empty title="No device is enrolled">Add one in the Device Manager.</Empty></Panel>;
  return (
    <div className="space-y-5">
      {devices.map((d) => isComputer(d) ? (
        <section key={d.id} aria-label={deviceName(d)} className="space-y-5">
          <Panel title={`Running on ${deviceName(d)}`} flush><Now d={d} /></Panel>
          <Panel title={`Installed, updated or removed on ${deviceName(d)}`} flush><Changes d={d} /></Panel>
          <Panel title={`Installed on ${deviceName(d)}`} flush><List device={d} kind="software" /></Panel>
        </section>
      ) : <Phone key={d.id} d={d} />)}
    </div>
  );
}
