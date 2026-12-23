"use client";

import { useQuery } from "@tanstack/react-query";
import { ChevronRight } from "lucide-react";
import { useMemo, useState } from "react";
import { api, type Device, type Inventory } from "@/lib/api";
import { ago, endpoint, nodeChecks } from "@/lib/facts";
import { useDetection, useNow, useOpenEvents } from "@/lib/hooks";
import { MAX_SECTORS, radar, type Peer, type Program } from "@/lib/radar";
import { MapLegend, plural, programTitle as title, RadarMap } from "./radar-map";
import { LEVEL } from "./threats";
import { cx, ErrorNote, Panel } from "./ui";

const WHERE = { local: "Local network", internet: "Internet" };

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
  const detection = useDetection();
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
          <div className="min-w-0 bg-base p-2 sm:p-4">
            <RadarMap center={{ device, checks: nodeChecks(device, detection.data?.coverage ?? [], now) }} programs={programs} snapshot={inv.collected_at} chosen={chosen} onChoose={choose} />
            <MapLegend />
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
        The inner ring is your local network, the outer ring the internet. Distance and position mean nothing else. Moving marks show that a connection is open, not how much it carries.
        {programs.length > MAX_SECTORS && ` The map draws ${MAX_SECTORS} of ${programs.length} programs, the list has all.`}
        {inside > 0 && ` ${plural(inside, "connection")} inside this computer ${inside === 1 ? "is" : "are"} left out.`}
      </p>
    </Panel>
  );
}
