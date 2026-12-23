"use client";

import { Pause, Play } from "lucide-react";
import { useEffect, useMemo } from "react";
import type { ConnectionHistory, SecurityEvent } from "@/lib/api";
import { density, nextMoment } from "@/lib/rewind";
import { toneOf } from "@/lib/space";
import { Button, cx } from "./ui";

const SLOTS = 120, STEP = 60_000;
const stamp = (t: number, day: boolean) => new Date(t).toLocaleString(undefined, { hour: "2-digit", minute: "2-digit", ...(day ? { weekday: "short" } : {}) });

/** The last hours as a strip. Moving the handle shows the picture as it was then. */
export function Timeline({ histories, events, now, at, setAt, days, setDays, playing, setPlaying, off }: {
  histories: ConnectionHistory[]; events: SecurityEvent[]; now: number; at: number | null; setAt: (t: number | null) => void;
  days: number; setDays: (days: number) => void; playing: boolean; setPlaying: (on: boolean) => void; off: boolean;
}) {
  const to = Math.floor(now / STEP) * STEP, from = to - days * 86_400_000;
  const bars = useMemo(() => density(histories, from, to, SLOTS), [histories, from, to]);
  const most = Math.max(1, ...bars.map((b) => b ?? 0)), empty = bars.every((b) => b === null);
  const shown = at ?? to;
  useEffect(() => {
    if (!playing) return;
    const id = setTimeout(() => {
      const next = nextMoment(histories, at ?? from, days * 2 * STEP, to);
      if (next === null) setPlaying(false);
      setAt(next);
    }, 120);
    return () => clearTimeout(id);
  }, [playing, at, histories, from, to, days, setAt, setPlaying]);
  const play = () => {
    if (!playing && at === null) setAt(nextMoment(histories, from, STEP, to));
    setPlaying(!playing);
  };
  return (
    <section aria-label="Rewind" className="border-line bg-base/90 px-4 py-3 max-lg:border-t sm:px-5">
      <div className="mb-2 flex flex-wrap items-center gap-x-3 gap-y-2">
        <Button className="px-3" onClick={play} disabled={empty} aria-label={playing ? "Pause" : "Play the past"}>{playing ? <Pause size={16} aria-hidden /> : <Play size={16} aria-hidden />}</Button>
        <p className={cx("font-mono text-xl tabular-nums", at === null ? "text-ink" : "text-accent-bright")}>{at === null ? "Now" : stamp(at, days > 1)}</p>
        {at !== null && <Button kind="primary" onClick={() => { setPlaying(false); setAt(null); }}>Back to now</Button>}
        <span className="ml-auto flex gap-1" role="group" aria-label="Period">
          {([[1, "24 hours"], [3, "3 days"]] as const).map(([d, label]) => (
            <Button key={d} kind="quiet" aria-pressed={days === d} className={cx("px-3", days === d && "text-ink underline decoration-accent decoration-2 underline-offset-8")}
              onClick={() => { setPlaying(false); setAt(null); setDays(d); }}>{label}</Button>
          ))}
        </span>
      </div>
      <div className="relative">
        <svg viewBox={`0 0 ${SLOTS} 28`} preserveAspectRatio="none" className="block h-9 w-full" aria-hidden>
          <rect y={27.4} width={SLOTS} height={0.6} fill="var(--color-line)" />
          {bars.map((b, n) => b !== null && <rect key={n} x={n + 0.1} width={0.8} y={26 - (b / most) * 20} height={(b / most) * 20 + 1} fill="var(--color-accent)" opacity={from + (n + 0.5) * ((to - from) / SLOTS) <= shown ? 0.75 : 0.25} />)}
          {events.map((e) => { const t = Date.parse(e.first_at); return t > from && t <= to && <rect key={e.id} x={((t - from) / (to - from)) * SLOTS - 0.2} width={0.4} height={28} fill={`var(--color-${toneOf(e.level)})`} />; })}
        </svg>
        <input type="range" min={from} max={to} step={STEP} value={Math.max(from, shown)} disabled={empty} aria-label="Moment" aria-valuetext={at === null ? "Now" : stamp(at, true)}
          onChange={(e) => { setPlaying(false); const t = Number(e.target.value); setAt(t >= to ? null : t); }}
          className="rewind absolute inset-0 h-full w-full" />
      </div>
      <p className="mt-1 flex justify-between gap-4 text-sm text-faint">
        <span className="shrink-0">{stamp(from, true)}</span>
        <span className="text-center">{off ? "The history is off. You can turn it on in Settings." : empty ? "No history yet. It grows while your computer reports." : <>Connected addresses<span className="max-sm:hidden">. Gaps: nothing was reported</span></>}</span>
        <span className="shrink-0">Now</span>
      </p>
    </section>
  );
}
