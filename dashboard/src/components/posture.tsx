"use client";

import { useQuery } from "@tanstack/react-query";
import { CheckCircle2, CircleHelp, ShieldAlert, TriangleAlert } from "lucide-react";
import Link from "next/link";
import { api, type Device, type Diagnostics, type Policy, type SecondStep, type Session, type Vault } from "@/lib/api";
import { useActions, useDetection, useMe, useNow } from "@/lib/hooks";
import { deviceGuards, ownGuards, tally, verdict, worstFirst, type Guarded } from "@/lib/posture";
import { deviceName } from "@/lib/scope";
import { cx, Empty, ErrorNote, Loading, Panel } from "./ui";

const MARK = { bad: ["text-bad", ShieldAlert, "Off"], warn: ["text-warn", TriangleAlert, "Could be stronger"], unknown: ["text-faint", CircleHelp, "Not known"], ok: ["text-ok", CheckCircle2, "In place"] } as const;

function Rows({ rows }: { rows: Guarded[] }) {
  return (
    <ul>
      {worstFirst(rows).map((r) => {
        const [tone, Icon, says] = MARK[r.state];
        return (
          <li key={r.label} className="flex flex-wrap items-start justify-between gap-x-6 gap-y-1 border-t border-line px-4 py-3 first:border-t-0 sm:px-5">
            <div className="flex min-w-0 flex-1 basis-64 gap-3">
              <Icon size={18} className={cx("mt-0.5 shrink-0", tone)} aria-label={says} />
              <div className="min-w-0">
                <p><span className="font-medium">{r.label}</span> <span className="text-soft">{r.text}</span></p>
                {r.advice && <p className="max-w-[65ch] text-sm text-soft">{r.advice}</p>}
              </div>
            </div>
            {r.href && <Link href={r.href} aria-label={`Open ${r.label}`} className="text-sm text-accent underline underline-offset-4">Open</Link>}
          </li>
        );
      })}
    </ul>
  );
}

const count = (rows: Guarded[]) => {
  const t = tally(rows);
  return [t.bad && `${t.bad} off`, t.warn && `${t.warn} to improve`, t.unknown && `${t.unknown} not known`, `${t.ok} in place`].filter(Boolean).join(", ");
};

export function Posture({ devices }: { devices: Device[] }) {
  const now = useNow(60_000), detection = useDetection(), actions = useActions(), me = useMe();
  const own = useQuery({
    queryKey: ["posture"], refetchInterval: 60_000,
    queryFn: async () => {
      const [second, sessions, vault, policies, health] = await Promise.all([
        api<SecondStep>("/auth/second-step"), api<Session[]>("/auth/sessions"), api<Vault>("/vault"), api<Policy[]>("/policies"), api<Diagnostics>("/diagnostics"),
      ]);
      return ownGuards(second, sessions.length, vault, policies, health.server.find((c) => c.name === "Encryption on disk")?.state ?? "unknown");
    },
  });
  if (own.isPending || detection.isPending) return <Loading />;
  if (!own.data || !detection.data) return <ErrorNote error={own.error ?? detection.error} />;
  const parts = devices.map((d) => ({ d, rows: deviceGuards(d, detection.data.coverage, now) }));
  const all = [...own.data, ...parts.flatMap((p) => p.rows)], says = verdict(all, devices, now), [tone, Icon] = MARK[says.state];
  const open = detection.data.open, events = open.malicious + open.suspicious + open.unusual;
  const decisions = actions.data?.waiting.filter((a) => a.state === "waiting").length ?? 0;
  return (
    <div className="space-y-5">
      <section aria-label="In one sentence" className="px-4 sm:px-5">
        <p className="flex items-start gap-3 font-display text-2xl font-semibold"><Icon size={26} className={cx("mt-1 shrink-0", tone)} aria-hidden />{says.text}</p>
        <p className="mt-2 max-w-[70ch] text-soft">This is about protections that are on or off. It is not a score, and nothing here proves that a device is clean.</p>
        {(events > 0 || decisions > 0) && (
          <p className="mt-3 flex flex-wrap gap-x-5 gap-y-1">
            {events > 0 && <Link href="/m/threats" className="text-accent underline underline-offset-4">{events} {events === 1 ? "finding" : "findings"} to review</Link>}
            {decisions > 0 && <Link href="/m/automation" className="text-accent underline underline-offset-4">{decisions} {decisions === 1 ? "change waits" : "changes wait"} for your decision</Link>}
          </p>
        )}
      </section>
      {parts.map(({ d, rows }) => (
        <Panel key={d.id} title={deviceName(d)} flush action={<span className="text-sm text-soft">{count(rows)}</span>}><Rows rows={rows} /></Panel>
      ))}
      {parts.length === 0 && <Panel title="Your devices" flush><Empty title="No device is enrolled">Add one in the <Link href="/manager" className="text-accent underline">Device Manager</Link>.</Empty></Panel>}
      <Panel title={me.data ? `SENTINEL X and the account ${me.data.username}` : "SENTINEL X and your account"} flush action={<span className="text-sm text-soft">{count(own.data)}</span>}><Rows rows={own.data} /></Panel>
    </div>
  );
}
