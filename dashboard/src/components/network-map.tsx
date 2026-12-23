"use client";

import { useQuery } from "@tanstack/react-query";
import { ChevronRight } from "lucide-react";
import { useMemo, useState } from "react";
import { api, type Device, type Inventory } from "@/lib/api";
import { ago, endpoint } from "@/lib/facts";
import { useNow, useOpenEvents } from "@/lib/hooks";
import { layout, MAX_SECTORS, radar, RING, type Dot, type Peer, type Program } from "@/lib/radar";
import { LEVEL } from "./threats";
import { cx, ErrorNote, Panel } from "./ui";

const W = 940, H = 580;
const short = (name: string) => (name.length > 24 ? `${name.slice(0, 23)}…` : name);
const title = (p: Program) => p.name ?? "Program not known";
const paint = (p: Peer) => (!p.event ? "var(--color-accent)" : p.event.level === "unusual" ? "var(--color-warn)" : "var(--color-bad)");
const WHERE = { local: "Local network", internet: "Internet" };
const plural = (n: number, one: string, many = `${one}s`) => `${n} ${n === 1 ? one : many}`;

function RadarMap({ programs, device, chosen, onChoose }: { programs: Program[]; device: Device; chosen: string | null; onChoose: (name: string) => void }) {
  const [hover, setHover] = useState<{ dot: Dot; program: Program } | null>(null);
  const sectors = useMemo(() => layout(programs), [programs]);
  const peers = programs.flatMap((p) => p.peers);
  const dim = (p: Program) => chosen !== null && title(p) !== chosen;
  return (
    <div className="overflow-hidden">
      {/* On a phone only the circle fits. The list beside it names the programs. */}
      <div className="relative -mx-[31%] sm:mx-0">
        <svg viewBox={`${-W / 2} ${-H / 2} ${W} ${H}`} className="block w-full" role="img"
          aria-label={`Map of ${device.name}: ${plural(programs.filter((p) => p.name !== null).length, "program")} connected to ${plural(new Set(peers.filter((p) => p.reach === "internet").map((p) => p.address)).size, "internet address", "internet addresses")} and ${plural(new Set(peers.filter((p) => p.reach === "local").map((p) => p.address)).size, "address", "addresses")} on the local network. The list beside it has the same information.`}>
          {[RING.local, RING.internet].map((r) => <circle key={r} r={r} fill="none" stroke="var(--color-line)" strokeWidth={38} opacity={0.45} />)}
          {(["local", "internet"] as const).map((ring) => (
            <text key={ring} y={RING[ring] + 4} textAnchor="middle" className="fill-faint text-[12px]">{WHERE[ring]}</text>
          ))}
          {sectors.map((s) => (
            <g key={title(s.program)} className="transition-opacity" opacity={dim(s.program) ? 0.18 : 1}>
              <line x2={s.hub.x} y2={s.hub.y} stroke="var(--color-edge)" />
              {s.dots.map((d) => (
                <line key={d.peer.address} x1={s.hub.x} y1={s.hub.y} x2={d.x} y2={d.y} stroke={d.peer.event ? paint(d.peer) : "var(--color-edge)"} strokeWidth={d.peer.event ? 1.5 : 1} opacity={d.peer.event ? 1 : 0.4} />
              ))}
              <g className="cursor-pointer" onClick={() => onChoose(title(s.program))}>
                <circle cx={s.hub.x} cy={s.hub.y} r={14} fill="transparent" />
                <circle cx={s.hub.x} cy={s.hub.y} r={5} fill="var(--color-panel)" stroke="var(--color-soft)" strokeWidth={2} />
                <text x={s.label.x} y={s.label.y} dy={4} textAnchor={s.label.right ? "start" : "end"} className="hidden fill-ink text-[13px] sm:block">
                  {short(title(s.program))}<tspan className="fill-faint">{`  ${s.program.peers.length}`}{s.hidden > 0 && `, ${s.dots.length} drawn`}</tspan>
                </text>
              </g>
              {s.dots.map((d) => (
                <g key={d.peer.address} className="cursor-pointer" onClick={() => onChoose(title(s.program))} onPointerEnter={() => setHover({ dot: d, program: s.program })} onPointerLeave={() => setHover(null)}>
                  <circle cx={d.x} cy={d.y} r={10} fill="transparent" />
                  {d.peer.event && <circle cx={d.x} cy={d.y} r={9} fill="none" stroke={paint(d.peer)} strokeWidth={1.5} />}
                  <circle cx={d.x} cy={d.y} r={4.5} fill={d.peer.active ? paint(d.peer) : "var(--color-panel)"} stroke={paint(d.peer)} strokeWidth={d.peer.active ? 0 : 1.5} />
                </g>
              ))}
            </g>
          ))}
          <circle r={36} fill="var(--color-raised)" stroke="var(--color-accent)" strokeWidth={1.5} />
          <text textAnchor="middle" dy={4} className="fill-ink text-[12px] font-medium">{device.name.length > 9 ? "Computer" : device.name}</text>
        </svg>
        {hover && (
          <div className={cx("pointer-events-none absolute z-[1] w-max max-w-64 -translate-x-1/2 rounded-md border border-line bg-raised px-3 py-2 text-sm", hover.dot.y > -100 ? "-translate-y-[calc(100%+12px)]" : "translate-y-3")}
            style={{ left: `${((hover.dot.x + W / 2) / W) * 100}%`, top: `${((hover.dot.y + H / 2) / H) * 100}%` }}>
            <p className="font-mono text-xs break-all">{hover.dot.peer.address}</p>
            <p className="text-soft">{title(hover.program)}, {hover.dot.peer.ports.length === 1 ? "port" : "ports"} {hover.dot.peer.ports.slice(0, 4).join(", ")}</p>
            <p className="text-soft">{hover.dot.peer.active ? plural(hover.dot.peer.connections, "connection") : "Closing or not answered"}</p>
            {hover.dot.peer.event && <p>{LEVEL[hover.dot.peer.event.level][0]}: {hover.dot.peer.event.title}</p>}
          </div>
        )}
      </div>
    </div>
  );
}

function Addresses({ program }: { program: Program }) {
  return (
    <ul className="space-y-2 px-4 pb-4 pl-11 text-sm sm:pl-12">
      {program.peers.map((p) => {
        const Icon = p.event && LEVEL[p.event.level][2];
        return (
          <li key={p.address}>
            <span className="font-mono text-xs break-all">{p.ports.length === 1 ? endpoint(p.address, p.ports[0]!) : p.address}</span>
            <span className="block text-faint">{WHERE[p.reach]}{p.ports.length > 1 && `, ports ${p.ports.join(", ")}`}{!p.active && ", closing or not answered"}</span>
            {p.event && Icon && <span className="flex gap-2"><Icon size={15} className={cx("mt-1 shrink-0", LEVEL[p.event.level][1])} aria-hidden />{p.event.title}</span>}
          </li>
        );
      })}
    </ul>
  );
}

/** One snapshot as a picture: programs around the computer, and how far each connection goes. */
export function NetworkMap({ device }: { device: Device }) {
  const now = useNow();
  const [chosen, setChosen] = useState<string | null>(null);
  const events = useOpenEvents();
  const query = useQuery({
    queryKey: ["inventory", device.id, "connections"],
    queryFn: () => api<Inventory | null>(`/devices/${device.id}/inventory/connections`),
  });
  const inv = query.data;
  const mine = events.data?.items;
  const data = useMemo(() => radar(inv?.items ?? [], (mine ?? []).filter((e) => e.device_id === device.id)), [inv, mine, device.id]);
  // The table below explains a list that is loading, missing or not allowed.
  if (!inv?.collected_at) return null;
  const { programs, open, inside } = data;
  const all = programs.flatMap((p) => p.peers);
  const count = (reach: Peer["reach"]) => new Set(all.filter((p) => p.reach === reach).map((p) => p.address)).size;
  const choose = (name: string) => setChosen((old) => (old === name ? null : name));
  const stale = device.presence !== "online";
  return (
    <Panel title={`Map of ${device.name}`} flush action={<span className={cx("text-sm", stale ? "text-warn" : "text-faint")}>{stale ? "Not live. Snapshot" : "Snapshot"} from {ago(inv.collected_at, now).toLowerCase()}</span>}>
      <dl className="grid grid-cols-2 gap-px border-b border-line bg-line lg:grid-cols-4">
        {([["Programs connected", programs.filter((p) => p.name !== null).length], ["Internet addresses", count("internet")], ["Local addresses", count("local")], ["Ports open to the network", open.length]] as const).map(([label, n]) => (
          <div key={label} className="flex flex-col-reverse justify-end bg-panel px-4 py-3 sm:px-5">
            <dt className="text-sm text-soft">{label}</dt><dd className="font-display text-xl font-semibold">{n}</dd>
          </div>
        ))}
      </dl>
      {events.error && !events.data && <div className="px-5 pt-4"><ErrorNote error={events.error} /></div>}
      {programs.length === 0 ? <p className="px-4 py-10 text-soft sm:px-5">No program was connected to another device in this snapshot.</p> : (
        <div className="xl:grid xl:grid-cols-[minmax(0,1fr)_20rem]">
          <div className="min-w-0 p-2 sm:p-4">
            <RadarMap programs={programs} device={device} chosen={chosen} onChoose={choose} />
            <ul aria-label="Legend" className="flex flex-wrap justify-center gap-x-5 gap-y-1 px-2 pt-2 pb-3 text-sm text-soft">
              {([["Address, connected", "var(--color-accent)", true, false], ["Closing or not answered", "var(--color-accent)", false, false], ["Named in an open security event", "var(--color-warn)", true, true]] as const).map(([label, color, full, ring]) => (
                <li key={label} className="flex items-center gap-2">
                  <svg width="20" height="20" viewBox="-10 -10 20 20" aria-hidden>
                    {ring && <circle r={8.5} fill="none" stroke={color} strokeWidth={1.5} />}
                    <circle r={4.5} fill={full ? color : "none"} stroke={color} strokeWidth={full ? 0 : 1.5} />
                  </svg>
                  {label}
                </li>
              ))}
            </ul>
          </div>
          <div className="border-t border-line xl:relative xl:border-t-0 xl:border-l">
            <div className="max-h-[36rem] overflow-y-auto xl:absolute xl:inset-0 xl:max-h-none" tabIndex={0} role="region" aria-label="Connected programs">
              <ul>
                {programs.map((p) => {
                  const name = title(p), on = name === chosen;
                  const event = p.peers.find((x) => x.event)?.event;
                  const Icon = event && LEVEL[event.level][2];
                  return (
                    <li key={name} className="border-b border-line">
                      <button type="button" aria-expanded={on} onClick={() => choose(name)} className={cx("flex min-h-11 w-full items-center gap-3 px-4 py-2 text-left transition-colors hover:bg-raised focus-visible:-outline-offset-2 sm:px-5", on && "bg-raised")}>
                        <ChevronRight size={16} className={cx("shrink-0 text-faint transition-transform", on && "rotate-90")} aria-hidden />
                        <span className="min-w-0 flex-1 truncate">{name}</span>
                        {event && Icon && <Icon size={15} className={cx("shrink-0", LEVEL[event.level][1])} aria-label={LEVEL[event.level][0]} />}
                        <span className="shrink-0 text-sm text-faint tabular-nums">{plural(p.peers.length, "address", "addresses")}</span>
                      </button>
                      {on && <div className="bg-raised"><Addresses program={p} /></div>}
                    </li>
                  );
                })}
              </ul>
              {open.length > 0 && (
                <div className="px-4 py-4 sm:px-5">
                  <h3 className="font-medium">Ports open to the network</h3>
                  <p className="text-sm text-faint">Unless a firewall blocks them.</p>
                  <ul className="mt-2 space-y-1 text-sm">
                    {open.map((o) => <li key={`${o.protocol}${o.port}`} className="flex justify-between gap-4"><span className="font-mono text-xs leading-6">{o.port} {o.protocol.toUpperCase()}</span><span className="min-w-0 truncate text-soft">{o.program ?? "Program not known"}</span></li>)}
                  </ul>
                </div>
              )}
            </div>
          </div>
        </div>
      )}
      <p className="border-t border-line px-4 py-3 text-sm text-faint sm:px-5">
        The inner ring is your local network, the outer ring the internet. Distance and position mean nothing else.
        {programs.length > MAX_SECTORS && ` The map draws ${MAX_SECTORS} of ${programs.length} programs, the list has all.`}
        {inside > 0 && ` ${plural(inside, "connection")} inside this computer ${inside === 1 ? "is" : "are"} left out.`}
      </p>
    </Panel>
  );
}
