"use client";

import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { CheckCircle2, TriangleAlert } from "lucide-react";
import { useState, type FormEvent, type ReactNode } from "react";
import { Bar, BarChart, CartesianGrid, ResponsiveContainer, Tooltip, XAxis, YAxis } from "recharts";
import { api, type Device, type HomeDevice, type Inventory, type InventoryKind, type Item, type ListOptions, type Traffic } from "@/lib/api";
import { ago, bytes, CAPABILITY_TEXT, dateTime, matches } from "@/lib/facts";
import { useDevices, useMe, useNow } from "@/lib/hooks";
import { bars, homeName, homeOrder, programsOf, total, type Bar as Hour } from "@/lib/network";
import { deviceName } from "@/lib/scope";
import { Button, cx, Dialog, Empty, ErrorNote, Field, Loading, Panel } from "./ui";

const picked = (on: boolean) => (on ? "bg-accent! text-accent-ink!" : "");
const hour = (t: number) => new Date(t).toLocaleString(undefined, { weekday: "short", hour: "2-digit", minute: "2-digit" });

/** Lets the owner choose a device, and shows nothing to choose when there is one. */
export function PerDevice({ computers, children }: { computers?: boolean; children: (d: Device) => ReactNode }) {
  const devices = useDevices();
  const [chosen, setChosen] = useState<string | null>(null);
  if (devices.isPending) return <Loading />;
  if (!devices.data) return <div className="px-5"><ErrorNote error={devices.error} /></div>;
  const rows = devices.data.filter((d) => d.status === "active" && (!computers || d.platform !== "android"));
  const device = rows.find((d) => d.id === chosen) ?? rows.find((d) => d.platform === "windows") ?? rows[0];
  if (!device) return <Empty title={computers ? "No computer is enrolled" : "No device is enrolled"}>Enroll one in the Device Manager to see its data here.</Empty>;
  return (
    <>
      {rows.length > 1 && (
        <div role="group" aria-label="Device" className="flex flex-wrap gap-2 px-4 pb-2 sm:px-5">
          {rows.map((d) => <Button key={d.id} aria-pressed={d === device} className={picked(d === device)} onClick={() => setChosen(d.id)}>{deviceName(d)}</Button>)}
        </div>
      )}
      <div key={device.id}>{children(device)}</div>
    </>
  );
}

// --- Traffic -------------------------------------------------------------------------------

function HourChart({ title, rows }: { title: string; rows: Hour[] }) {
  return (
    <div className="h-52" role="img" aria-label={`${title} in each hour. The table below has every number.`}>
      <ResponsiveContainer width="100%" height="100%">
        <BarChart data={rows} margin={{ top: 4, right: 8, bottom: 0, left: 0 }} barCategoryGap={2}>
          <CartesianGrid vertical={false} stroke="var(--color-line)" />
          <XAxis dataKey="t" tickFormatter={hour} minTickGap={40} tick={{ fill: "var(--color-faint)", fontSize: 12 }} stroke="var(--color-line)" tickLine={false} />
          <YAxis tickFormatter={(n: number) => bytes(n).replace(" ", "\u00a0")} width={68} tickCount={4} tick={{ fill: "var(--color-faint)", fontSize: 12 }} axisLine={false} tickLine={false} />
          <Tooltip cursor={{ fill: "var(--color-raised)" }} isAnimationActive={false} content={({ active, payload }) => {
            const p = payload?.[0]?.payload as Hour | undefined;
            if (!active || !p || p.value === null) return null;
            return (
              <div className="rounded-md border border-line bg-raised px-3 py-2 text-sm">
                <p className="font-medium tabular-nums">{bytes(p.value)}</p><p className="text-soft">From {hour(p.t)}</p>
              </div>
            );
          }} />
          <Bar dataKey="value" fill="var(--color-accent)" radius={[4, 4, 0, 0]} maxBarSize={24} isAnimationActive={false} />
        </BarChart>
      </ResponsiveContainer>
    </div>
  );
}

function TrafficOf({ d }: { d: Device }) {
  const [days, setDays] = useState(1);
  const now = useNow(60_000);
  const query = useQuery({ queryKey: ["traffic", d.id, days], queryFn: () => api<Traffic>(`/devices/${d.id}/traffic?days=${days}`), refetchInterval: 60_000 });
  const t = query.data;
  return (
    <>
      <div role="group" aria-label="Period" className="flex flex-wrap gap-2 px-4 sm:px-5">
        {([[1, "24 hours"], [7, "7 days"]] as const).map(([n, label]) => <Button key={n} aria-pressed={n === days} className={picked(n === days)} onClick={() => setDays(n)}>{label}</Button>)}
      </div>
      <div className="px-5"><ErrorNote error={query.error} /></div>
      {query.isPending && <Loading />}
      {t && !t.measured && <Empty title="No numbers in this period">{d.platform === "android" ? "The phone reports them only while its app may read usage data." : "The device did not report, or could not read its counters."}</Empty>}
      {t?.measured && (
        <>
          <div className="grid gap-x-8 xl:grid-cols-2">
            {(["received", "sent"] as const).map((f) => (
              <Panel key={f} title={f === "received" ? "Received" : "Sent"}>
                <p className="mb-3 text-3xl font-semibold tabular-nums">{bytes(total(t, f))}</p>
                <HourChart title={f === "received" ? "Data received" : "Data sent"} rows={bars(t, f, now)} />
              </Panel>
            ))}
          </div>
          <p className="max-w-[75ch] px-4 pt-3 text-sm text-soft sm:px-5">
            Hours without a bar had no report or no traffic.
            {t.unplaced_received + t.unplaced_sent > 0 && ` ${bytes(t.unplaced_received + t.unplaced_sent)} moved while no report came. It is in the totals, but not in a bar.`}
            {t.restarts > 0 && ` The counters started again ${t.restarts === 1 ? "once" : `${t.restarts} times`}, so what moved just before ${t.restarts === 1 ? "that" : "each"} is missing.`}
          </p>
          <details className="px-4 pt-3 sm:px-5">
            <summary className="min-h-10 cursor-pointer text-soft">Every hour as a table</summary>
            <table className="w-full max-w-xl text-left text-sm tabular-nums">
              <thead className="text-faint"><tr><th scope="col" className="py-2 font-medium">Hour from</th><th scope="col" className="py-2 text-right font-medium">Received</th><th scope="col" className="py-2 text-right font-medium">Sent</th></tr></thead>
              <tbody>{[...t.hours].reverse().map((h) => (
                <tr key={h.at} className="border-t border-line"><th scope="row" className="py-1.5 font-normal">{hour(Date.parse(h.at))}</th><td className="py-1.5 text-right">{bytes(h.received)}</td><td className="py-1.5 text-right">{bytes(h.sent)}</td></tr>
              ))}</tbody>
            </table>
          </details>
        </>
      )}
      <p className="max-w-[75ch] px-4 pt-6 text-sm text-faint sm:px-5">
        These are the counters of the device itself, for all programs together. Windows does not say how much each program used without a driver or administrator rights, so SENTINEL X does not guess it. What was in the traffic is never read.
      </p>
    </>
  );
}

export const TrafficPage = () => <PerDevice>{(d) => <TrafficOf d={d} />}</PerDevice>;

// --- The two private lists -----------------------------------------------------------------

/** Off until the owner has read what the list holds. Turning it off deletes it. */
function Switch({ kind, name, children }: { kind: keyof ListOptions; name: string; children: ReactNode }) {
  const client = useQueryClient(), me = useMe();
  const query = useQuery({ queryKey: ["home", "options"], queryFn: () => api<ListOptions>("/network/options") });
  const turn = useMutation({
    mutationFn: (enabled: boolean) => api<ListOptions>(`/network/options/${kind}`, "PUT", { enabled }),
    onSuccess: (now) => {
      client.setQueryData(["home", "options"], now);
      void client.invalidateQueries({ queryKey: ["home", "devices"] });
      void client.invalidateQueries({ queryKey: ["inventory"] });
    },
  });
  if (query.isPending) return <Loading />;
  if (!query.data) return <div className="px-5"><ErrorNote error={query.error} /></div>;
  const on = query.data[kind];
  return (
    <div className="flex flex-wrap items-center gap-x-6 gap-y-3 px-4 pb-4 sm:px-5">
      <div className="max-w-[65ch] min-w-0">
        <p className="flex items-center gap-2 font-medium">{on && <CheckCircle2 size={16} className="text-ok" aria-hidden />}{name} is {on ? "on" : "off"}</p>
        <p className="mt-1 text-sm text-soft">{children}</p>
        <ErrorNote error={turn.error} />
      </div>
      {me.data?.role === "owner" && <Button kind={on ? "secondary" : "primary"} busy={turn.isPending} onClick={() => turn.mutate(!on)}>{on ? "Turn off and delete" : "Turn on"}</Button>}
    </div>
  );
}

const useOptions = () => useQuery({ queryKey: ["home", "options"], queryFn: () => api<ListOptions>("/network/options") });
const useList = (d: Device, kind: InventoryKind) => useQuery({ queryKey: ["inventory", d.id, kind], queryFn: () => api<Inventory | null>(`/devices/${d.id}/inventory/${kind}`) });

function NamesOf({ d }: { d: Device }) {
  const now = useNow();
  const [search, setSearch] = useState("");
  const list = useList(d, "names"), connected = useList(d, "connections");
  if (list.isPending) return <Loading />;
  const inv = list.data;
  if (list.error && !inv) return <div className="px-5"><ErrorNote error={list.error} /></div>;
  if (!inv) return <Empty title="Waiting for the first list">The agent sends it within a minute or two, from version 0.24.0 on.</Empty>;
  if (!inv.collected_at) return <Empty title={CAPABILITY_TEXT[inv.status]}>{inv.detail}</Empty>;
  const rows = inv.items.map((i): [Item, string[]] => [i, programsOf(i, connected.data?.items ?? [])])
    .filter(([i, who]) => matches(i, search) || who.some((w) => w.toLowerCase().includes(search.toLowerCase())));
  return (
    <Panel title={`Names on ${deviceName(d)}`} flush action={<input type="search" value={search} onChange={(e) => setSearch(e.target.value)} placeholder="Search" aria-label="Search names" className="min-h-10 rounded-md border border-edge bg-base px-3 text-sm" />}>
      <p className="px-4 pb-3 text-sm text-soft sm:px-5">{inv.detail} <span className="text-faint">Read {ago(inv.collected_at, now).toLowerCase()}.</span></p>
      <div className="overflow-x-auto border-t border-line" tabIndex={0} role="region" aria-label="Names table">
        <table className="w-full min-w-[44rem] text-left text-sm">
          <thead className="text-faint"><tr>{["Name", "Connected now", "Addresses"].map((h) => <th key={h} scope="col" className="px-4 py-2 font-medium sm:px-5">{h}</th>)}</tr></thead>
          <tbody>
            {rows.slice(0, 300).map(([i, who]) => (
              <tr key={i.key} className="border-t border-line align-top">
                <th scope="row" className="px-4 py-2 font-normal break-all sm:px-5">{i.name}{!i.exists && <span className="block text-faint">No such name</span>}</th>
                <td className="px-4 py-2 text-soft sm:px-5">{who.length ? who.join(", ") : <span className="text-faint">Nobody</span>}</td>
                <td className="px-4 py-2 text-soft tabular-nums sm:px-5">{i.addresses ?? <span className="text-faint">None given</span>}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
      {rows.length === 0 && <p className="px-4 py-6 text-soft sm:px-5">{search ? "Nothing matches your search." : "Windows remembers no names right now."}</p>}
      {rows.length > 300 && <p className="px-4 py-3 text-sm text-soft sm:px-5">Showing 300 of {rows.length}. Search to narrow the list.</p>}
    </Panel>
  );
}

export function NamesPage() {
  const options = useOptions();
  return (
    <>
      <Switch kind="names" name="The list of names">
        It shows which websites and services this computer asked for, so it says a lot about you. It stays on this computer. Only the newest list is kept, and turning this off deletes it.
      </Switch>
      {options.data?.names && <PerDevice computers>{(d) => <NamesOf d={d} />}</PerDevice>}
      <p className="max-w-[75ch] px-4 pt-6 text-sm text-faint sm:px-5">
        Windows remembers a name for minutes or hours, and does not say who asked for it. “Connected now” lists programs that are connected to an address of that name. Several names can share an address, so read it as a hint. Browsers with their own encrypted lookups do not appear.
      </p>
    </>
  );
}

function NameDialog({ d, onClose }: { d: HomeDevice; onClose: () => void }) {
  const client = useQueryClient();
  const [label, setLabel] = useState(d.label ?? d.name ?? "");
  const save = useMutation({
    mutationFn: () => api(`/network/home/${d.id}`, "PATCH", { label: label.trim() }),
    onSuccess: () => { void client.invalidateQueries({ queryKey: ["home", "devices"] }); void client.invalidateQueries({ queryKey: ["notices"] }); onClose(); },
  });
  const submit = (e: FormEvent) => { e.preventDefault(); save.mutate(); };
  return (
    <Dialog title="Whose device is this?" onClose={onClose}>
      <form onSubmit={submit} className="space-y-4">
        <Field label="Name" value={label} onChange={(e) => setLabel(e.target.value)} maxLength={80} required autoFocus hint="For example: Living room TV. It is stored only here." />
        <ErrorNote error={save.error} />
        <Button type="submit" kind="primary" busy={save.isPending} disabled={!label.trim()}>Save</Button>
      </form>
    </Dialog>
  );
}

function HomeList() {
  const now = useNow(), me = useMe();
  const [naming, setNaming] = useState<HomeDevice | null>(null);
  const query = useQuery({ queryKey: ["home", "devices"], queryFn: () => api<{ items: HomeDevice[] }>("/network/home"), refetchInterval: 60_000 });
  if (query.isPending) return <Loading />;
  if (!query.data) return <div className="px-5"><ErrorNote error={query.error} /></div>;
  const networks = [...new Set(query.data.items.map((d) => d.network))];
  return (
    <>
      {networks.map((n) => (
        <Panel key={n} title={`Devices on ${n}`} flush>
          <ul aria-label={`Devices on ${n}`}>
            {homeOrder(query.data.items.filter((d) => d.network === n)).map((d) => (
              <li key={d.id} className="flex flex-wrap items-center gap-x-6 gap-y-2 border-t border-line px-4 py-3 first:border-t-0 sm:px-5">
                <div className="min-w-0 flex-1 basis-64">
                  <p className="font-medium break-words">{homeName(d)}</p>
                  <p className="text-sm break-words text-soft">{d.address}, hardware address <span className="font-mono text-xs">{d.mac}</span>{d.name && d.name !== homeName(d) && `, calls itself ${d.name}`}</p>
                  {d.made_up && <p className="text-sm text-faint">The hardware address is made up by the device, as phones do for privacy. It can come back as a new one.</p>}
                </div>
                <div className="text-sm">
                  {d.state === "new" ? <p className="flex items-center gap-2 text-warn"><TriangleAlert size={15} aria-hidden />New here</p> : <p className="text-soft">{d.state === "known" ? "Named by you" : "Here since the first day"}</p>}
                  <p className="text-faint" title={`First seen ${dateTime(d.first_at)}`}>Seen {ago(d.last_at, now).toLowerCase()}</p>
                </div>
                {me.data?.role === "owner" && <Button className={cx(d.state === "new" && "font-medium")} onClick={() => setNaming(d)} aria-label={`Name ${homeName(d)}, ${d.address}`}>{d.state === "known" ? "Rename" : "I know it"}</Button>}
              </li>
            ))}
          </ul>
        </Panel>
      ))}
      {naming && <NameDialog d={naming} onClose={() => setNaming(null)} />}
    </>
  );
}

function Looked({ d }: { d: Device }) {
  const now = useNow(), list = useList(d, "neighbors"), inv = list.data;
  if (list.isPending) return null;
  return (
    <p className="px-4 pb-2 text-sm text-soft sm:px-5">
      {deviceName(d)}: {!inv ? "has not looked yet. The agent does it every 5 minutes, from version 0.24.0 on." : <>{inv.detail} <span className="text-faint">Tried {ago(inv.checked_at, now).toLowerCase()}.</span></>}
    </p>
  );
}

export function HomePage() {
  const options = useOptions(), devices = useDevices();
  const computers = (devices.data ?? []).filter((d) => d.status === "active" && d.platform !== "android");
  return (
    <>
      <Switch kind="neighbors" name="Looking for devices">
        Your computer then asks every 5 minutes which devices are on your home network. That says who is at home, so it stays on this computer, and turning it off deletes it. Use it only on a network that is yours. It never looks on a network that Windows treats as public.
      </Switch>
      {options.data?.neighbors && <>{computers.map((d) => <Looked key={d.id} d={d} />)}{computers.length === 0 && devices.data && <Empty title="No computer is enrolled">A computer has to do the looking.</Empty>}<HomeList /></>}
      <p className="max-w-[75ch] px-4 pt-6 text-sm text-faint sm:px-5">
        Everything found on the first day is the starting point, so look through it once yourself. Later arrivals are marked as new, and you get a notice. A sleeping device may not answer. SENTINEL X tries no ports and cannot say what a device does. To shut one out, change the Wi-Fi password in your router.
      </p>
    </>
  );
}

// --- Hardware ------------------------------------------------------------------------------

const GROUPS: [string, string][] = [["processor", "Processor"], ["memory", "Memory"], ["graphics", "Graphics"], ["disk", "Disks"], ["network", "Network adapters"], ["security", "Security parts"], ["system", "System"]];

export function HardwareOf({ d }: { d: Device }) {
  const now = useNow(), list = useList(d, "hardware"), inv = list.data;
  if (list.isPending) return <Loading />;
  if (list.error && !inv) return <div className="px-5"><ErrorNote error={list.error} /></div>;
  if (!inv) return <Empty title="No report yet">The agent sends this when it starts, from version 0.24.0 on.</Empty>;
  if (!inv.collected_at) return <Empty title={CAPABILITY_TEXT[inv.status]}>{inv.detail}</Empty>;
  return (
    <>
      <div className="grid items-start gap-x-8 lg:grid-cols-2">
        {GROUPS.map(([group, title]) => {
          const parts = inv.items.filter((i) => i.group === group);
          return parts.length > 0 && (
            <Panel key={group} title={title} flush>
              <ul aria-label={title}>
                {parts.map((i) => (
                  <li key={i.key} className="flex gap-3 border-t border-line px-4 py-3 first:border-t-0 sm:px-5">
                    {i.good === true && <CheckCircle2 size={17} className="mt-1 shrink-0 text-ok" aria-label="Good" />}
                    {i.good === false && <TriangleAlert size={17} className="mt-1 shrink-0 text-warn" aria-label="Needs a look" />}
                    <div className="min-w-0"><p className="font-medium break-words">{i.name}</p><p className="break-words text-soft">{i.value}</p></div>
                  </li>
                ))}
              </ul>
            </Panel>
          );
        })}
      </div>
      <p className="max-w-[75ch] px-4 pt-5 text-sm text-faint sm:px-5">Read from the system {ago(inv.collected_at, now).toLowerCase()}. Serial numbers and hardware addresses are not read. A part that the system does not name is missing here.</p>
    </>
  );
}

export const HardwarePage = () => <PerDevice computers>{(d) => <HardwareOf d={d} />}</PerDevice>;
