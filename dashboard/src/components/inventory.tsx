"use client";

import { useInfiniteQuery, useQuery } from "@tanstack/react-query";
import { useSearchParams } from "next/navigation";
import { useState, type ReactNode } from "react";
import { api, type Change, type ChangePage, type Device, type Inventory, type InventoryKind, type Item } from "@/lib/api";
import { ago, bytes, CAPABILITY_TEXT, dateTime, describeChange, endpoint, exposure, matches } from "@/lib/facts";
import { useNow } from "@/lib/hooks";
import { NetworkMap } from "./network-map";
import { Button, Empty, ErrorNote, Facts, Loading, Panel } from "./ui";

const MAX_ROWS = 200;
const KIND: Record<InventoryKind, string> = {
  processes: "Processes", connections: "Connections", services: "Services", startup: "Startup and tasks", software: "Software", security_log: "Sign-ins and accounts", defender: "Defender detections", firewall: "Firewall rules", privacy: "Camera, microphone and location",
  names: "Names looked up", neighbors: "Devices on the home network", hardware: "Hardware",
};

type Column = [title: string, cell: (i: Item, now: number) => ReactNode];
const text = (v: Item[string] | undefined) => (v === null || v === undefined || v === "" ? <span className="text-faint">Not readable</span> : String(v));
const path = (v: Item[string] | undefined) => (v ? <span className="font-mono text-xs break-all">{String(v)}</span> : text(v));

/** Shares of the width, for lists whose long values would otherwise squeeze the other columns. */
const WIDTHS: Partial<Record<InventoryKind, string[]>> = {
  firewall: ["w-[24%]", "w-[6%]", "w-[11%]", "w-[11%]", "w-[14%]", "w-[15%]", "w-[19%]"],
};

const LOGGED: Record<string, string> = {
  signin: "Signed in", signin_failed: "Failed sign-in", account_created: "Account created",
  account_locked: "Account locked", admin_added: "Made administrator", log_cleared: "Security log cleared",
};
const METHOD: Record<string, string> = {
  console: "At this computer", unlock: "Unlocking the screen", network: "Over the network",
  remote_desktop: "Remote Desktop", other: "Another way",
};

const OUTCOME: Record<string, string> = {
  stopped: "Stopped", failed: "Could not be removed", allowed: "Allowed to stay", found: "Not stated",
};
const SEVERITY: Record<string, string> = { low: "Low", moderate: "Moderate", high: "High or severe", unknown: "Not stated" };

const COLUMNS: Record<InventoryKind, Column[]> = {
  processes: [
    ["Program", (i) => i.name], ["ID", (i) => i.pid], ["Account", (i) => text(i.user)],
    ["Memory", (i) => (typeof i.memory_bytes === "number" ? bytes(i.memory_bytes) : text(null))],
    ["Started", (i, now) => (typeof i.started_at === "string" ? ago(i.started_at, now) : text(null))],
    ["File", (i) => path(i.path)],
  ],
  connections: [
    ["Program", (i) => (i.pid === null ? <span className="text-faint">Not known</span> : text(i.process))],
    ["Protocol", (i) => String(i.protocol).toUpperCase()],
    ["This device", (i) => <span className="tabular-nums">{endpoint(i.local_address, i.local_port)}</span>],
    ["Other side", (i) => (i.remote_address === null ? exposure(i) : <span className="tabular-nums">{endpoint(i.remote_address, i.remote_port)}</span>)],
    ["State", (i) => (i.state === null ? "" : String(i.state).replaceAll("_", " "))],
  ],
  services: [
    ["Service", (i) => i.display_name ?? i.name], ["State", (i) => text(i.state)], ["Starts", (i) => text(i.start_type)],
    ["Account", (i) => text(i.account)], ["Command", (i) => path(i.path)],
  ],
  startup: [
    ["Name", (i) => i.name], ["Type", (i) => (i.source === "task" ? "Scheduled task" : "Startup entry")],
    ["On", (i) => (i.enabled === null ? <span className="text-faint">Not stated</span> : i.enabled ? "Yes" : "No")],
    ["Account", (i) => text(i.user)], ["Location", (i) => path(i.location)], ["Command", (i) => path(i.command)],
  ],
  security_log: [
    ["Event", (i) => LOGGED[String(i.event)] ?? i.event], ["Times", (i) => i.count],
    ["Account", (i) => (i.account ? i.account : <span className="text-faint">Not sent</span>)],
    ["From", (i) => (i.source ? i.source : "This computer")], ["Method", (i) => (i.method ? METHOD[String(i.method)] : "")],
    ["Latest", (i, now) => ago(String(i.last_at), now)],
  ],
  defender: [
    ["Threat", (i) => i.name], ["Severity", (i) => SEVERITY[String(i.severity)]], ["Outcome", (i) => OUTCOME[String(i.outcome)]],
    ["It had run", (i) => (i.executed === null ? <span className="text-faint">Not stated</span> : i.executed ? "Yes" : "No")],
    ["Latest", (i, now) => ago(String(i.last_at), now)], ["File", (i) => path(i.path)],
  ],
  firewall: [
    ["Rule", (i) => <>{i.name}{i.action_id && <span className="block text-xs text-accent">Made by SENTINEL X</span>}</>],
    ["On", (i) => (i.enabled ? "Yes" : "No")],
    ["Effect", (i) => `${i.action === "block" ? "Blocks" : "Allows"} ${i.direction === "in" ? "incoming" : "outgoing"}`],
    ["Networks", (i) => i.profiles],
    ["Ports", (i) => `${i.protocol ?? "Any"}${i.local_ports ? ` ${i.local_ports}` : ""}${i.remote_ports ? ` to ${i.remote_ports}` : ""}`],
    // Windows adds this mask to a single address, where it means nothing more.
    ["Other side", (i) => (i.remote_addresses ? <span className="break-all">{String(i.remote_addresses).replaceAll("/255.255.255.255", "")}</span> : "Any")],
    ["Program", (i) => (i.program ? path(i.program) : i.service ? `Service ${i.service}` : "Any")],
  ],
  privacy: [
    ["Program", (i) => i.name], ["Used", (i) => i.resource], ["Access", (i) => text(i.access)],
    ["Latest use", (i, now) => (i.last_start === null ? "None recorded" : ago(String(i.last_start), now))], ["File", (i) => path(i.path)],
  ],
  names: [["Name", (i) => i.name], ["Found", (i) => (i.exists ? "Yes" : "No such name")], ["Addresses", (i) => text(i.addresses)]],
  neighbors: [["Device", (i) => i.name ?? i.address], ["Address", (i) => i.address], ["Hardware address", (i) => i.mac]],
  hardware: [["Part", (i) => i.name], ["Details", (i) => i.value]],
  software: [
    ["Program", (i) => i.name], ["Version", (i) => (i.version ? i.version : <span className="text-faint">Not stated</span>)],
    ["Publisher", (i) => (i.publisher ? i.publisher : <span className="text-faint">Not stated</span>)],
  ],
};

export function List({ device, kind }: { device: Device; kind: InventoryKind }) {
  const now = useNow();
  const [search, setSearch] = useState("");
  const query = useQuery({
    queryKey: ["inventory", device.id, kind],
    queryFn: () => api<Inventory | null>(`/devices/${device.id}/inventory/${kind}`),
  });
  if (query.isPending) return <Loading />;
  if (query.error && !query.data) return <div className="p-5"><ErrorNote error={query.error} /></div>;
  const inv = query.data;
  if (!inv) return <Empty title="No report yet">The agent sends this list while it runs. Update the agent if it was installed before version 0.2.</Empty>;
  const failed = inv.status !== "AVAILABLE" && inv.status !== "LIMITED";
  if (!inv.collected_at) return <Empty title={CAPABILITY_TEXT[inv.status]}>{inv.detail}</Empty>;

  const rows = inv.items.filter((i) => matches(i, search));
  const columns = COLUMNS[kind], widths = WIDTHS[kind];
  const pad = widths ? "px-3 first:pl-4 sm:first:pl-5" : "px-4 sm:px-5";
  return (
    <>
      <div className="flex flex-wrap items-center justify-between gap-3 px-4 py-3 sm:px-5">
        <p className="text-sm text-soft">
          {inv.detail} <span className="text-faint">Read {ago(inv.collected_at, now).toLowerCase()}.</span>
          {inv.truncated && <span className="text-warn"> The list was too long to send in full.</span>}
        </p>
        <input type="search" value={search} onChange={(e) => setSearch(e.target.value)} placeholder="Search" aria-label={`Search ${KIND[kind].toLowerCase()}`}
          className="min-h-10 w-full rounded-md border border-edge bg-base px-3 text-sm sm:w-64" />
      </div>
      {failed && <p role="status" className="border-t border-line px-4 py-3 text-sm text-warn sm:px-5">The latest attempt failed, so this list is out of date. {inv.detail}</p>}
      <div className="overflow-x-auto border-t border-line" tabIndex={0} role="region" aria-label={`${KIND[kind]} table`}>
        <table className={`w-full text-left text-sm ${widths ? "min-w-[54rem] table-fixed break-words" : "min-w-[46rem]"}`}>
          <thead className="text-faint"><tr>{columns.map(([h], n) => <th key={h} scope="col" className={`py-2 font-medium ${pad} ${widths?.[n] ?? ""}`}>{h}</th>)}</tr></thead>
          <tbody>
            {rows.slice(0, MAX_ROWS).map((i) => (
              <tr key={String(i.key)} className="border-t border-line align-top">
                {columns.map(([h, cell], n) => n === 0
                  ? <th key={h} scope="row" className={`py-2 font-normal break-words ${pad}`}>{cell(i, now)}</th>
                  : <td key={h} className={`py-2 text-soft ${pad}`}>{cell(i, now)}</td>)}
              </tr>
            ))}
          </tbody>
        </table>
      </div>
      {rows.length === 0 && <p className="px-4 py-6 text-soft sm:px-5">{search ? "Nothing matches your search." : "The list is empty."}</p>}
      {rows.length > MAX_ROWS && <p className="border-t border-line px-4 py-3 text-sm text-soft sm:px-5">Showing {MAX_ROWS} of {rows.length}. Search to narrow the list.</p>}
    </>
  );
}

function ChangeRow({ c, now }: { c: Change; now: number }) {
  const { title, lines } = describeChange(c);
  return (
    <li className="flex items-baseline justify-between gap-4 border-t border-line px-4 py-3 first:border-t-0 sm:px-5">
      <div className="min-w-0">
        <p className="break-words">{title}</p>
        {lines.map((l) => <p key={l} className="text-sm break-all text-soft">{l}</p>)}
      </div>
      <time dateTime={c.at} title={`Between ${dateTime(c.since)} and ${dateTime(c.at)}`} className="shrink-0 text-sm text-faint tabular-nums">{ago(c.at, now)}</time>
    </li>
  );
}

function Changes({ device }: { device: Device }) {
  const now = useNow();
  const query = useInfiniteQuery({
    queryKey: ["changes", device.id],
    queryFn: ({ pageParam }) => api<ChangePage>(`/devices/${device.id}/changes${pageParam ? `?before=${pageParam}` : ""}`),
    initialPageParam: 0,
    getNextPageParam: (last) => last.next_before,
  });
  if (query.isPending) return <Loading />;
  if (!query.data) return <div className="p-5"><ErrorNote error={query.error} /></div>;
  const rows = query.data.pages.flatMap((p) => p.items);
  if (rows.length === 0) {
    return <Empty title="No changes recorded">New, removed or altered services, startup items and programs appear here. The first report from a device is the starting point, so nothing in it counts as a change.</Empty>;
  }
  return (
    <>
      <p className="border-b border-line px-4 py-3 text-sm text-soft sm:px-5">Updates and installs cause most changes. Look for ones you do not recognise. Times show when the change was noticed.</p>
      <ul>{rows.map((c) => <ChangeRow key={c.id} c={c} now={now} />)}</ul>
      {query.hasNextPage && <div className="border-t border-line p-4"><Button busy={query.isFetchingNextPage} onClick={() => void query.fetchNextPage()}>Show older</Button></div>}
    </>
  );
}

function Defender({ device }: { device: Device }) {
  const found = device.capabilities.find((c) => c.key === "defender.status");
  const wall = device.capabilities.find((c) => c.key === "firewall.read");
  const d = found?.data ?? {};
  const known = (v: unknown, yes: string, no: string) => (v === true ? yes : v === false ? <span className="font-medium text-bad">{no}</span> : "Not measured");
  const days = (v: unknown, none: string) => (typeof v === "number" ? (v === 0 ? "Today" : `${v} ${v === 1 ? "day" : "days"} ago`) : none);
  const profiles = wall?.data.profiles && typeof wall.data.profiles === "object" ? Object.entries(wall.data.profiles) : [];
  const read = found?.status === "AVAILABLE";
  return (
    <Panel title="Defender and firewall">
      {!read && <p className="mb-3 text-soft">{found?.detail ?? "Defender has not been checked on this device."}</p>}
      <Facts rows={[
        ...(read ? [
          ["Real-time protection", known(d.realtime_enabled, "On", "Off")], ["Antivirus", known(d.antivirus_enabled, "On", "Off")],
          ["Mode", typeof d.running_mode === "string" ? d.running_mode : "Not measured"], ["Tamper protection", known(d.tamper_protected, "On", "Off")],
          ["Definitions updated", days(d.signature_age_days, "Not measured")], ["Last quick scan", days(d.quick_scan_age_days, "None recorded")],
        ] as [string, ReactNode][] : []),
        ...profiles.map(([name, on]): [string, ReactNode] => [`Firewall, ${name} networks`, known(on, "On", "Off")]),
      ]} />
      <p className="mt-3 text-sm text-faint">Read from Windows, which stays in charge of protection. Checked every hour.</p>
    </Panel>
  );
}

/** The lists for one computer at a time, with a picker when there are several. */
export function InventoryModule({ devices, module }: { devices: Device[]; module: "windows" | "network" }) {
  const kinds: InventoryKind[] = module === "windows" ? ["processes", "services", "startup", "software", "security_log", "defender"] : ["connections"];
  const linked = useSearchParams().get("device");
  const [chosen, setChosen] = useState(linked);
  const [view, setView] = useState<InventoryKind | "changes">(module === "windows" ? "changes" : "connections");
  const computers = devices.filter((d) => d.platform !== "android");
  const device = computers.find((d) => d.id === chosen) ?? computers.find((d) => d.platform === "windows") ?? computers[0];
  if (!device) return <Panel title="No computer enrolled"><p className="text-soft">Enroll a computer in Device Manager to see its data here.</p></Panel>;
  const picked = (on: boolean) => (on ? "bg-accent! text-accent-ink!" : "");
  return (
    <div className="space-y-5">
      {computers.length > 1 && (
        <div role="group" aria-label="Computer" className="flex flex-wrap gap-2 px-4 sm:px-5">
          {computers.map((d) => <Button key={d.id} aria-pressed={d === device} className={picked(d === device)} onClick={() => setChosen(d.id)}>{d.name}</Button>)}
        </div>
      )}
      {module === "windows" && device.platform === "windows" && <Defender device={device} />}
      {kinds.length > 1 && (
        <div role="group" aria-label="List" className="flex flex-wrap gap-2 px-4 sm:px-5">
          {(["changes", ...kinds] as const).map((k) => (
            <Button key={k} aria-pressed={k === view} className={picked(k === view)} onClick={() => setView(k)}>{k === "changes" ? "Changes" : KIND[k]}</Button>
          ))}
        </div>
      )}
      {module === "network" && <NetworkMap key={device.id} device={device} />}
      <Panel title={`${view === "changes" ? "Changes" : KIND[view]} on ${device.name}`} flush>
        {view === "changes" ? <Changes key={device.id} device={device} /> : <List key={`${device.id}:${view}`} device={device} kind={view} />}
      </Panel>
      {module === "network" && <p className="max-w-[75ch] text-sm text-faint">A snapshot taken every minute, so shorter connections can be missed. Only the newest snapshot is kept. Threat Center lists the ones that match a detection rule. An address is never judged by itself.</p>}
    </div>
  );
}
