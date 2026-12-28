"use client";

import { CircleDashed, Eye, EyeOff, ShieldCheck, TriangleAlert } from "lucide-react";
import type { Device } from "@/lib/api";
import { ago, dateTime, drillReport, type DrillReport, type Outcome } from "@/lib/facts";
import { useNow } from "@/lib/hooks";
import { Command } from "./file-watch";
import { cx, Empty } from "./ui";

const LOOK: Record<Outcome, [title: string, tone: string, icon: typeof Eye]> = {
  missed: ["Missed", "text-bad", EyeOff], caught: ["Noticed", "text-ok", Eye],
  stopped: ["Blocked by Windows", "text-ok", ShieldCheck], untried: ["Not tried", "text-faint", CircleDashed],
};

function Group({ report, outcome, device }: { report: DrillReport; outcome: Outcome; device: string }) {
  const rows = report.results[outcome], [title, tone, Icon] = LOOK[outcome];
  if (rows.length === 0) return null;
  return (
    <section>
      <h3 className="flex items-center gap-3 font-display text-xl font-semibold"><Icon size={22} className={tone} aria-hidden />{title}<span className={cx("tabular-nums", tone)}>{rows.length}</span></h3>
      <ul aria-label={`${title} on ${device}`} className={cx("mt-3", outcome === "untried" && "grid gap-x-14 lg:grid-cols-2")}>
        {rows.map((r) => (
          <li key={r.id} className="border-t border-line py-3">
            <p className="font-medium">{r.name}</p>
            <p className="mt-1 max-w-[65ch] text-sm break-words text-soft">{r.detail}</p>
          </li>
        ))}
      </ul>
    </section>
  );
}

function Drilled({ d, now }: { d: Device; now: number }) {
  const report = drillReport(d), phone = d.platform === "android";
  if (report === "old") return <Empty title={`The ${phone ? "app" : "agent"} on ${d.name} is too old for this`}>{phone ? "Install the new app on this phone first." : "Update SENTINEL X on this computer first."}</Empty>;
  if (!report) return <Empty title={`No drill has run on ${d.name} yet`}>So nothing is known here about what it would notice. {phone ? "Start one in the app, under Safety." : "Start one on that computer with the command below."}</Empty>;
  const { caught, missed, stopped } = report.results, tried = caught.length + missed.length + stopped.length;
  return (
    <section aria-label={`Drill on ${d.name}`} className="px-4 sm:px-5">
      <p className="text-sm text-faint">{d.name}, <time dateTime={report.at} title={dateTime(report.at)}>{ago(report.at, now).toLowerCase()}</time>. Imitated attacks, not real ones.</p>
      <h2 className="mt-1 max-w-[24ch] font-display text-3xl leading-tight font-semibold sm:text-4xl">{missed.length} of {tried} {tried === 1 ? "attack" : "attacks"} got past SENTINEL X</h2>
      {[...report.warnings, ...report.left.map((l) => `The drill could not remove: ${l}`)].map((w) => (
        <p key={w} className="mt-3 flex max-w-[70ch] items-start gap-2"><TriangleAlert size={17} className="mt-1 shrink-0 text-warn" aria-hidden />{w}</p>
      ))}
      <div className="mt-8 grid gap-x-14 gap-y-10 lg:grid-cols-2">
        <Group report={report} outcome="missed" device={d.name} />
        <div className="space-y-10"><Group report={report} outcome="caught" device={d.name} /><Group report={report} outcome="stopped" device={d.name} /></div>
      </div>
      <div className="mt-10"><Group report={report} outcome="untried" device={d.name} /></div>
    </section>
  );
}

export function AttackDrill({ devices }: { devices: Device[] }) {
  const now = useNow();
  return (
    <div className="space-y-12">
      {devices.length === 0 && <Empty title="No device is enrolled">Enroll one in the Device Manager.</Empty>}
      {devices.map((d) => <Drilled key={d.id} d={d} now={now} />)}
      <div className="max-w-[72ch] space-y-3 px-4 text-soft sm:px-5">
        <h2 className="text-lg font-medium text-ink">Start a drill</h2>
        <p>Only you can start it, on the device itself. On the phone: open the app, then Safety, then Attack drill. On a computer: in Git Bash, in the project folder: <Command>drill</Command></p>
        <p>On a computer it makes harmless files, programs and startup entries of its own, looks at them with the same checks and rules as always, and removes them again. Your files and your protection are not touched. On the phone it installs nothing: it adds made-up attacks to a copy of what the app knows, and the same rules as always judge them.</p>
        <p>With <Command>drill --virus</Command> Microsoft Defender also gets the official test virus, a text that every antivirus knows. Defender then shows a warning and keeps it in its history.</p>
        <p className="text-sm text-faint">Being noticed here is no promise. Real attacks come in more forms than these. If a regular check happens to run during a drill, the Threat Center shows an event that begins with “Drill”. Mark it as expected.</p>
      </div>
    </div>
  );
}
