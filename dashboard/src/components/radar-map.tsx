"use client";

import { Laptop, Smartphone } from "lucide-react";
import Link from "next/link";
import { useMemo, useState } from "react";
import type { Device } from "@/lib/api";
import type { Check } from "@/lib/facts";
import { at, layout, MAX_OTHERS, namesAngle, otherAngle, RING, type Dot, type Peer, type Program } from "@/lib/radar";
import { LEVEL } from "./threats";
import { cx } from "./ui";

const W = 940, H = 600;
const EDGE = 262;
const short = (name: string) => (name.length > 24 ? `${name.slice(0, 23)}…` : name);
export const programTitle = (p: Program) => p.name ?? "Program not known";
export const plural = (n: number, one: string, many = `${one}s`) => `${n} ${n === 1 ? one : many}`;
const paint = (p: Peer) => (!p.event ? "var(--color-accent)" : p.event.level === "unusual" ? "var(--color-warn)" : "var(--color-bad)");
const TONE: Record<Check["state"], string> = { ok: "var(--color-ok)", warn: "var(--color-warn)", bad: "var(--color-bad)", unknown: "var(--color-edge)" };
/** Phones often report the maker inside the name. The model alone says enough here. */
export const deviceName = (d: Device) => (d.model && d.name.includes(d.model) ? d.model : d.name);

export interface Node { device: Device; checks: Check[] }

const corner = (n: number, r: number) => at((n * Math.PI) / 3, r);
const hexagon = (r: number) => Array.from({ length: 6 }, (_, n) => { const c = corner(n, r); return `${c.x.toFixed(1)},${c.y.toFixed(1)}`; }).join(" ");

/** A device. Each side of the hexagon is one of its checks, in the order of its list. */
function Hexagon({ node, r }: { node: Node; r: number }) {
  const Icon = node.device.platform === "android" ? Smartphone : Laptop;
  const size = r * 0.72;
  return (
    <>
      <polygon points={hexagon(r - 7)} fill="var(--color-raised)" />
      {node.checks.map((c, n) => {
        const a = corner(n, r), b = corner(n + 1, r);
        const part = (t: number) => ({ x: a.x + (b.x - a.x) * t, y: a.y + (b.y - a.y) * t });
        const from = part(0.09), to = part(0.91);
        return <line key={c.label} x1={from.x} y1={from.y} x2={to.x} y2={to.y} stroke={TONE[c.state]} strokeWidth={4} />;
      })}
      <Icon x={-size / 2} y={-size / 2} width={size} height={size} strokeWidth={1.4} color="var(--color-ink)" aria-hidden />
    </>
  );
}

export function NodeMark({ node }: { node: Node }) {
  return <svg viewBox="-34 -34 68 68" className="w-14 shrink-0" aria-hidden><Hexagon node={node} r={31} /></svg>;
}

/** Programs around a computer, and how far each of their connections goes. */
export function RadarMap({ center, others = [], programs, snapshot, chosen, onChoose }: {
  center: Node; others?: Node[]; programs: Program[]; snapshot: string | null; chosen: string | null; onChoose: (name: string) => void;
}) {
  const [hover, setHover] = useState<{ dot: Dot; program: Program } | null>(null);
  const shown = others.slice(0, MAX_OTHERS);
  const sectors = useMemo(() => layout(programs, shown.length), [programs, shown.length]);
  const peers = programs.flatMap((p) => p.peers);
  const count = (reach: Peer["reach"]) => new Set(peers.filter((p) => p.reach === reach).map((p) => p.address)).size;
  const dim = (p: Program) => chosen !== null && programTitle(p) !== chosen;
  const name = deviceName(center.device);
  const live = center.device.presence === "online";
  return (
    <div className="overflow-hidden">
      {/* On a phone only the circle fits. The list below it names the programs. */}
      <div className="relative -mx-[31%] sm:mx-0">
        {snapshot && live && <div key={snapshot} aria-hidden className="sweep pointer-events-none absolute" style={{ left: `${50 - (EDGE / W) * 100}%`, width: `${(2 * EDGE / W) * 100}%`, top: `${50 - (EDGE / H) * 100}%`, height: `${(2 * EDGE / H) * 100}%` }} />}
        <svg viewBox={`${-W / 2} ${-H / 2} ${W} ${H}`} className="relative block w-full" role="img"
          aria-label={`Map of ${center.device.name}: ${plural(programs.filter((p) => p.name !== null).length, "program")} connected to ${plural(count("internet"), "internet address", "internet addresses")} and ${plural(count("local"), "address", "addresses")} on the local network. The lists on this page have the same information.`}>
          <defs>
            <pattern id="hex" width="24.25" height="42" patternUnits="userSpaceOnUse" patternTransform="translate(-12.1 -21)">
              <path d="M12.12 0V7L0 14V28L12.12 35V42M12.12 7L24.25 14V28L12.12 35" fill="none" stroke="var(--color-line)" strokeWidth={0.8} />
            </pattern>
          </defs>
          <circle r={EDGE} fill="none" stroke="var(--color-line)" />
          {Array.from({ length: 72 }, (_, n) => {
            const a = (n * Math.PI) / 36, from = at(a, n % 6 ? EDGE - 4 : EDGE - 10), to = at(a, EDGE);
            return <line key={n} x1={from.x.toFixed(2)} y1={from.y.toFixed(2)} x2={to.x.toFixed(2)} y2={to.y.toFixed(2)} stroke="var(--color-edge)" opacity={n % 6 ? 0.5 : 1} />;
          })}
          <circle r={RING.local + 38} fill="var(--color-base)" stroke="var(--color-edge)" strokeOpacity={0.6} />
          <circle r={RING.local + 38} fill="url(#hex)" />
          {(["local", "internet"] as const).map((ring) => {
            const p = at(namesAngle(shown.length), ring === "local" ? RING.local + 14 : RING.internet - 4);
            return <text key={ring} x={p.x} y={p.y} textAnchor="middle" stroke="var(--color-base)" strokeWidth={6} paintOrder="stroke" className="fill-soft text-[12px]">{ring === "local" ? "Local network" : "Internet"}</text>;
          })}
          {shown.map((o, n) => {
            const p = at(otherAngle(n, shown.length), RING.local);
            return <line key={o.device.id} x2={p.x} y2={p.y} stroke="var(--color-edge)" strokeDasharray={o.device.presence === "online" ? undefined : "3 5"} />;
          })}
          {sectors.map((s) => (
            <g key={programTitle(s.program)} className="transition-opacity" opacity={dim(s.program) ? 0.15 : 1}>
              <line x2={s.hub.x} y2={s.hub.y} stroke="var(--color-edge)" />
              {s.dots.map((d) => {
                const line = { x1: s.hub.x, y1: s.hub.y, x2: d.x, y2: d.y, stroke: paint(d.peer) };
                return (
                  <g key={d.peer.address}>
                    <line {...line} strokeWidth={d.peer.event ? 1.5 : 1} opacity={d.peer.event ? 0.9 : 0.28} />
                    {live && d.peer.active && <line {...line} className="flow" strokeWidth={2} />}
                  </g>
                );
              })}
              <g className="cursor-pointer" onClick={() => onChoose(programTitle(s.program))}>
                <circle cx={s.hub.x} cy={s.hub.y} r={14} fill="transparent" />
                <rect x={s.hub.x - 4.5} y={s.hub.y - 4.5} width={9} height={9} transform={`rotate(45 ${s.hub.x} ${s.hub.y})`} fill="var(--color-base)" stroke="var(--color-soft)" strokeWidth={1.8} />
                <text x={s.label.x} y={s.label.y} dy={4} textAnchor={s.label.right ? "start" : "end"} className="hidden font-mono text-[12.5px] sm:block" fill={s.program.peers.some((p) => p.event) ? "var(--color-warn)" : "var(--color-ink)"}>
                  {short(programTitle(s.program))}<tspan className="fill-faint">{` ${s.program.peers.length}`}{s.hidden > 0 && `, ${s.dots.length} drawn`}</tspan>
                </text>
              </g>
              {s.dots.map((d) => (
                <g key={d.peer.address} className="cursor-pointer" onClick={() => onChoose(programTitle(s.program))} onPointerEnter={() => setHover({ dot: d, program: s.program })} onPointerLeave={() => setHover(null)}>
                  <circle cx={d.x} cy={d.y} r={10} fill="transparent" />
                  {d.peer.event && <rect x={d.x - 8} y={d.y - 8} width={16} height={16} transform={`rotate(45 ${d.x} ${d.y})`} fill="var(--color-base)" stroke={paint(d.peer)} strokeWidth={1.8} />}
                  <circle cx={d.x} cy={d.y} r={4} fill={d.peer.active ? paint(d.peer) : "var(--color-base)"} stroke={paint(d.peer)} strokeWidth={d.peer.active ? 0 : 1.5} />
                </g>
              ))}
            </g>
          ))}
          {shown.map((o, n) => {
            const p = at(otherAngle(n, shown.length), RING.local);
            return (
              <Link key={o.device.id} href={`/devices/view?id=${o.device.id}`} tabIndex={-1} aria-hidden>
                <g transform={`translate(${p.x} ${p.y})`} opacity={o.device.presence === "online" ? 1 : 0.6}>
                  <Hexagon node={o} r={30} />
                  <text y={46} textAnchor="middle" stroke="var(--color-base)" strokeWidth={6} paintOrder="stroke" className="fill-ink text-[12px] font-medium">{short(deviceName(o.device))}</text>
                </g>
              </Link>
            );
          })}
          <Hexagon node={center} r={50} />
          <text y={68} textAnchor="middle" stroke="var(--color-base)" strokeWidth={6} paintOrder="stroke" className="fill-ink text-[13px] font-semibold">{short(name)}</text>
        </svg>
        {hover && (
          <div className={cx("pointer-events-none absolute z-[1] w-max max-w-64 -translate-x-1/2 rounded-md border border-edge bg-raised px-3 py-2 text-sm", hover.dot.y > -100 ? "-translate-y-[calc(100%+12px)]" : "translate-y-3")}
            style={{ left: `${((hover.dot.x + W / 2) / W) * 100}%`, top: `${((hover.dot.y + H / 2) / H) * 100}%` }}>
            <p className="font-mono text-xs break-all">{hover.dot.peer.address}</p>
            <p className="text-soft">{programTitle(hover.program)}, {hover.dot.peer.ports.length === 1 ? "port" : "ports"} {hover.dot.peer.ports.slice(0, 4).join(", ")}</p>
            <p className="text-soft">{hover.dot.peer.active ? plural(hover.dot.peer.connections, "connection") : "Closing or not answered"}</p>
            {hover.dot.peer.event && <p>{LEVEL[hover.dot.peer.event.level][0]}: {hover.dot.peer.event.title}</p>}
          </div>
        )}
      </div>
    </div>
  );
}

export function MapLegend() {
  return (
    <ul aria-label="Legend" className="flex flex-wrap justify-center gap-x-5 gap-y-1 px-2 pt-2 pb-3 text-sm text-soft">
      {(["Connected", "Closing or not answered", "Named in an open security event"] as const).map((label, n) => (
        <li key={label} className="flex items-center gap-2">
          <svg width="20" height="20" viewBox="-10 -10 20 20" aria-hidden>
            {n === 2 && <rect x={-6} y={-6} width={12} height={12} transform="rotate(45)" fill="none" stroke="var(--color-warn)" strokeWidth={1.6} />}
            <circle r={n === 2 ? 3 : 4} fill={n === 1 ? "none" : n === 2 ? "var(--color-warn)" : "var(--color-accent)"} stroke={n === 1 ? "var(--color-accent)" : "none"} strokeWidth={1.5} />
          </svg>
          {label}
        </li>
      ))}
      <li className="flex items-center gap-2">
        <svg width="20" height="20" viewBox="-10 -10 20 20" aria-hidden><polygon points={hexagon(8.5)} fill="none" stroke="var(--color-ok)" strokeWidth={2} /></svg>
        Device, one side per check
      </li>
    </ul>
  );
}
