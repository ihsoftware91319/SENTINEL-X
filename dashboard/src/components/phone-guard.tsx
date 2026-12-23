"use client";

import { ShieldCheck, ShieldOff, TriangleAlert, UserCheck, UserX } from "lucide-react";
import Link from "next/link";
import type { Device } from "@/lib/api";
import { ago, dateTime, duration, guardReport, presenceReport, type GuardReport, type PresenceReport } from "@/lib/facts";
import { useNow, useOpenEvents } from "@/lib/hooks";
import { cx, Empty, Facts, Panel } from "./ui";

/** Phones report about every 15 minutes, so anything older says little about now. */
const OLD = 45 * 60_000;

const HOLDER: Record<PresenceReport["state"], [text: string, tone: string, Icon: typeof UserCheck]> = {
  owner_likely_present: ["You probably have it", "text-ok", UserCheck],
  owner_presence_uncertain: ["Not clear who has it", "text-faint", UserX],
  device_handoff_suspected: ["Somebody else may have it", "text-warn", TriangleAlert],
  unusual_movement: ["Moved in an unusual way", "text-warn", TriangleAlert],
  trusted_wearable_disconnected: ["Your Bluetooth device is out of reach", "text-faint", UserX],
};

function Age({ at, now }: { at: string; now: number }) {
  const old = now - Date.parse(at) > OLD;
  return (
    <p className={cx("text-sm", old ? "text-warn" : "text-faint")}>
      As of {ago(at, now).toLowerCase()}.{old && " The phone has not reported since, so this may no longer be true."}
    </p>
  );
}

function Presence({ d, now }: { d: Device; now: number }) {
  const p = presenceReport(d);
  if (!p) return <Off d={d} title={`Who has ${d.name}`} what="It estimates nothing until then." />;
  const [text, tone, Icon] = HOLDER[p.state];
  return (
    <Panel title={`Who has ${d.name}`}>
      <div className="grid gap-x-10 gap-y-6 md:grid-cols-[minmax(0,1fr)_minmax(0,1.3fr)]">
        <div>
          <p className="flex items-start gap-3 font-display text-xl font-semibold"><Icon size={22} className={cx("mt-1 shrink-0", tone)} aria-hidden />{text}</p>
          <p className="mt-3 font-display text-3xl font-semibold tabular-nums">{p.confidence}<span className="text-base font-normal text-soft"> of 100 that you have it</span></p>
          <p className="mt-3 max-w-[45ch] text-soft">Inferred on the phone from the signs beside this. It never proves a person, and nothing is locked or erased because of it.</p>
          <div className="mt-3"><Age at={p.at} now={now} /></div>
          {!p.running && <p className="mt-2 text-sm text-warn">Android had stopped the watch, so signs may be missing.</p>}
        </div>
        <ul aria-label="Signs">
          {p.reasons.map((r) => (
            <li key={r.text} className="grid grid-cols-[3.5rem_minmax(0,1fr)] gap-x-4 border-t border-line py-2.5 first:border-t-0">
              <span className={cx("text-right font-mono text-sm tabular-nums", r.points < 0 ? "text-warn" : r.points > 0 ? "text-accent" : "text-faint")}>{r.points > 0 ? "+" : ""}{r.points}</span>
              <span>
                {r.text}
                <span aria-hidden className="mt-1.5 block h-1 rounded-full bg-raised">
                  <span className={cx("block h-1 rounded-full", r.points < 0 ? "bg-warn" : "bg-accent")} style={{ width: `${Math.min(100, Math.abs(r.points) * 2)}%` }} />
                </span>
              </span>
            </li>
          ))}
        </ul>
      </div>
    </Panel>
  );
}

function Off({ d, title, what }: { d: Device; title: string; what: string }) {
  const known = d.capabilities.some((c) => c.key === "theft.guard");
  const cannot = d.capabilities.find((c) => c.key === "theft.guard" && c.status === "HARDWARE_REQUIRED");
  return (
    <Panel title={title} flush>
      {cannot ? <Empty title="Not possible on this phone">{cannot.detail}</Empty>
        : known ? <Empty title="Off on this phone">Open the SENTINEL X app on the phone, choose Guard and turn it on. {what}</Empty>
        : <Empty title="The app is too old for this">Install version 0.9.0 or newer on the phone.</Empty>}
    </Panel>
  );
}

const PHASE: Record<GuardReport["phase"], [text: string, tone: string, Icon: typeof ShieldCheck]> = {
  off: ["Ready, not guarding", "text-faint", ShieldOff],
  waiting: ["Starts when the phone is locked and lies still", "text-faint", ShieldOff],
  guarding: ["Guarding", "text-ok", ShieldCheck],
  warning: ["Moved, waiting to be unlocked", "text-warn", TriangleAlert],
  alarm: ["Alarm", "text-bad", TriangleAlert],
};

function Guard({ d, now }: { d: Device; now: number }) {
  const g = guardReport(d);
  if (!g) return <Off d={d} title={`Guard on ${d.name}`} what="You start the guard there too, never from here." />;
  const [text, tone, Icon] = PHASE[g.phase];
  const last = g.last;
  const used = last && !last.charged && last.battery_from >= last.battery_to ? `${last.battery_from - last.battery_to}% in ${duration((Date.parse(last.to) - Date.parse(last.from)) / 1000)}` : "Not known, it was charging";
  return (
    <Panel title={`Guard on ${d.name}`}>
      <p className="flex items-start gap-3 font-display text-xl font-semibold"><Icon size={22} className={cx("mt-1 shrink-0", tone)} aria-hidden />{text}</p>
      <div className="mt-1"><Age at={d.capabilities_at ?? d.enrolled_at} now={now} /></div>
      {g.problem && <p className="mt-3 flex gap-2 text-warn"><TriangleAlert size={18} className="mt-0.5 shrink-0" aria-hidden />{g.problem}</p>}
      <div className="mt-4">
        <Facts rows={[
          ["Guarding since", g.since ? dateTime(g.since) : "Not now"],
          ["Alarm", g.sound ? "Loud, and vibration" : "Vibration only"],
          ...(last ? [
            ["Last time", `${dateTime(last.from)}, ended because: ${last.ended}`],
            ["Alarms then", String(last.alarms)],
            ["Battery used then", used],
          ] as [string, string][] : [["Last time", "Not used yet"]] as [string, string][]),
        ]} />
      </div>
    </Panel>
  );
}

export function PhoneGuard({ devices, view }: { devices: Device[]; view: "presence" | "antitheft" }) {
  const now = useNow();
  const open = useOpenEvents();
  const phones = devices.filter((d) => d.platform === "android");
  const thefts = (open.data?.items ?? []).filter((e) => e.rule.startsWith("theft."));
  if (phones.length === 0) return <Panel title="Your phones" flush><Empty title="No phone is enrolled">Install the app on your phone and connect it under Device Manager.</Empty></Panel>;
  return (
    <div className="space-y-5">
      {view === "antitheft" && thefts.length > 0 && (
        <Panel title={`To review (${thefts.length})`} flush action={<Link href="/m/threats" className="text-sm text-accent underline underline-offset-4">Review in the Threat Center</Link>}>
          <ul>
            {thefts.map((e) => (
              <li key={e.id} className="border-t border-line px-4 py-3 first:border-t-0 sm:px-5">
                <p className="flex items-start gap-2 font-medium"><TriangleAlert size={16} className="mt-1 shrink-0 text-warn" aria-hidden />{e.title}</p>
                <p className="mt-1 max-w-[75ch] text-sm text-soft">{phones.find((d) => d.id === e.device_id)?.name ?? "Another phone"}, {dateTime(e.first_at)}. {e.action}</p>
              </li>
            ))}
          </ul>
        </Panel>
      )}
      {phones.map((d) => view === "presence" ? <Presence key={d.id} d={d} now={now} /> : <Guard key={d.id} d={d} now={now} />)}
      {view === "antitheft" && <p className="max-w-[75ch] text-sm text-faint">Away from home the phone cannot reach this computer. What it noticed arrives when it is back, so this page cannot find a lost phone. SENTINEL X does not record where a phone is.</p>}
    </div>
  );
}
