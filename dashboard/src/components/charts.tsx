"use client";

import { useState } from "react";
import { CartesianGrid, Line, LineChart, ResponsiveContainer, Tooltip, XAxis, YAxis } from "recharts";
import type { Point } from "@/lib/facts";
import { Button, Panel } from "./ui";

const clock = (t: number) => new Date(t).toLocaleTimeString(undefined, { hour: "2-digit", minute: "2-digit" });

interface Series { title: string; points: Point[]; format: (n: number) => string; max?: number; from: number; to: number }

/** The bare line. `small` is for a row that shows the latest reading itself. */
export function TimePlot({ title, points, format, max, from, to, small }: Series & { small?: boolean }) {
  const measured = points.filter((p): p is { t: number; value: number } => p.value !== null);
  const latest = measured.at(-1);
  return (
    <div className={small ? "h-20" : "h-44"} role="img" aria-label={`${title}, ${latest ? `latest reading ${format(latest.value)}` : "no readings"}.${small ? "" : " Use Show table for all readings."}`}>
      <ResponsiveContainer width="100%" height="100%">
        <LineChart data={points} margin={{ top: 4, right: 8, bottom: 0, left: 0 }}>
          <CartesianGrid vertical={false} stroke="var(--color-line)" />
          <XAxis
            dataKey="t" hide={small} type="number" domain={[from, to]} tickFormatter={clock} minTickGap={48}
            tick={{ fill: "var(--color-faint)", fontSize: 12 }} stroke="var(--color-line)" tickLine={false}
          />
          <YAxis
            domain={[0, max ?? "auto"]} tickFormatter={(n: number) => format(n).replace(" ", "\u00a0")} width={68} tickCount={small ? 2 : max ? 5 : 4}
            tick={{ fill: "var(--color-faint)", fontSize: 12 }} axisLine={false} tickLine={false}
          />
          <Tooltip
            cursor={{ stroke: "var(--color-edge)" }}
            isAnimationActive={false}
            content={({ active, payload }) => {
              const p = payload?.[0]?.payload as Point | undefined;
              if (!active || !p || p.value === null) return null;
              return (
                <div className="rounded-md border border-line bg-raised px-3 py-2 text-sm">
                  <p className="font-medium tabular-nums">{format(p.value)}</p>
                  <p className="text-soft">{new Date(p.t).toLocaleTimeString()}</p>
                </div>
              );
            }}
          />
          <Line
            dataKey="value" stroke="var(--color-accent)" strokeWidth={2} isAnimationActive={false} connectNulls={false}
            dot={measured.length < 3 ? { r: 4, fill: "var(--color-accent)", strokeWidth: 0 } : false}
            activeDot={{ r: 5, stroke: "var(--color-panel)", strokeWidth: 2 }}
          />
        </LineChart>
      </ResponsiveContainer>
    </div>
  );
}

/** One measure over time. Breaks in the line are periods without a reading. */
export function TimeChart({ title, points, format, max, from, to }: Series) {
  const [table, setTable] = useState(false);
  const measured = points.filter((p): p is { t: number; value: number } => p.value !== null);
  const latest = measured.at(-1);
  return (
    <Panel
      title={title}
      action={
        measured.length > 0 && (
          <Button kind="quiet" onClick={() => setTable(!table)} aria-pressed={table}>
            {table ? "Show chart" : "Show table"}
          </Button>
        )
      }
    >
      {!latest ? (
        <p className="py-12 text-soft">No readings in this period.</p>
      ) : table ? (
        <div className="max-h-56 overflow-auto" tabIndex={0} role="region" aria-label={`${title} readings`}>
          <table className="w-full text-sm">
            <thead className="sticky top-0 bg-panel text-left text-faint">
              <tr><th className="py-1 font-medium">Time</th><th className="py-1 text-right font-medium">Reading</th></tr>
            </thead>
            <tbody className="tabular-nums">
              {[...measured].reverse().map((p) => (
                <tr key={p.t} className="border-t border-line">
                  <td className="py-1">{new Date(p.t).toLocaleTimeString()}</td>
                  <td className="py-1 text-right">{format(p.value)}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      ) : (
        <>
          <p className="mb-3 text-sm text-soft">
            Latest <span className="ml-1 text-lg font-medium text-ink tabular-nums">{format(latest.value)}</span>
          </p>
          <TimePlot title={title} points={points} format={format} max={max} from={from} to={to} />
        </>
      )}
    </Panel>
  );
}

/** A labelled share of a whole. Unmeasured values say so instead of drawing an empty bar. */
export function MeterRow({ label, value }: { label: string; value: number | null | undefined }) {
  const known = value !== null && value !== undefined;
  return (
    <div className="flex items-center gap-3 text-sm">
      <span className="w-16 shrink-0 text-faint">{label}</span>
      <span className={known ? "h-1 flex-1 overflow-hidden rounded-sm bg-line" : "flex-1"} aria-hidden>
        {known && <span className="block h-full rounded-sm bg-accent" style={{ width: `${value}%` }} />}
      </span>
      <span className="min-w-10 text-right tabular-nums">{known ? `${Math.round(value)}%` : "Not measured"}</span>
    </div>
  );
}
