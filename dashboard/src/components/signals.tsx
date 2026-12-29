"use client";

import { CheckCircle2, CircleHelp, CircleSlash } from "lucide-react";
import Link from "next/link";
import type { Device } from "@/lib/api";
import { ago, presenceReport } from "@/lib/facts";
import { useNow } from "@/lib/hooks";
import { sources } from "@/lib/posture";
import { deviceName } from "@/lib/scope";
import { CapabilityLabel, cx, Empty, Panel } from "./ui";

/** Which signs a phone has, what each can tell, and what they add up to. The adding happens on the phone. */
export function SignalStudio({ devices }: { devices: Device[] }) {
  const now = useNow(), phones = devices.filter((d) => d.platform === "android");
  if (!phones.length) return <Panel title="Signs of a phone" flush><Empty title="No phone is enrolled">Computers have no motion sensors that SENTINEL X reads. Connect your phone in the Device Manager.</Empty></Panel>;
  return (
    <div className="space-y-5">
      {phones.map((d) => {
        const p = presenceReport(d), most = Math.max(1, ...(p?.reasons ?? []).map((r) => Math.abs(r.points)));
        const motion = d.capabilities.find((c) => c.key === "sensors.motion");
        return (
          <section key={d.id} aria-label={deviceName(d)} className="space-y-5">
            <Panel title={`What ${deviceName(d)} can sense`} flush>
              <ul>
                {sources(d).map((s) => {
                  const [Icon, tone, says] = s.there ? [CheckCircle2, "text-ok", "There"] : s.there === null ? [CircleHelp, "text-faint", "Not known"] : [CircleSlash, "text-faint", "Not there"];
                  return (
                    <li key={s.name} className="grid gap-x-6 border-t border-line px-4 py-3 first:border-t-0 sm:px-5 md:grid-cols-[13rem_minmax(0,1fr)_minmax(0,1fr)]">
                      <p className="flex items-start gap-2 font-medium"><Icon size={17} className={cx("mt-1 shrink-0", tone)} aria-hidden />{s.name}<span className="sr-only">: {says}</span></p>
                      <p>{s.tells}</p><p className="text-soft">{s.limit}</p>
                    </li>
                  );
                })}
              </ul>
              {motion && <p className="border-t border-line px-4 py-3 text-sm text-soft sm:px-5">{motion.detail}</p>}
            </Panel>
            <Panel title="What the signs add up to">
              {!p ? <p className="text-soft">Nothing yet, because Guard is off in the app. The phone adds nothing up before you turn it on.</p> : (
                <>
                  <p className="max-w-[70ch] text-soft">Each sign moves the estimate towards you or away from you. Together they make {p.confidence} of 100, as of {ago(p.at, now).toLowerCase()}. This is inferred, and it never proves a person.</p>
                  <ul className="mt-4 space-y-3" aria-label="Weight of each sign">
                    {p.reasons.map((r) => (
                      <li key={r.text}>
                        <p className="flex justify-between gap-4"><span>{r.text}</span><span className="font-mono text-sm tabular-nums">{r.points > 0 ? "+" : ""}{r.points}</span></p>
                        <span aria-hidden className="mt-1 grid grid-cols-2 gap-0.5">
                          <span className="flex justify-end rounded-l-full bg-raised">{r.points < 0 && <span className="h-2 rounded-l-full bg-warn" style={{ width: `${(-r.points / most) * 100}%` }} />}</span>
                          <span className="rounded-r-full bg-raised">{r.points > 0 ? <span className="block h-2 rounded-r-full bg-accent" style={{ width: `${(r.points / most) * 100}%` }} /> : <span className="block h-2" />}</span>
                        </span>
                      </li>
                    ))}
                  </ul>
                </>
              )}
              <p className="mt-4"><Link href="/m/presence" className="text-accent underline underline-offset-4">Owner Presence</Link></p>
            </Panel>
          </section>
        );
      })}
    </div>
  );
}

const NEVER = ["No fingerprint, face or voice is ever read, stored or sent. Neither Windows nor Android gives them to a program.", "The device only answers yes or no. SENTINEL X cannot tell whose finger it was.", "Somebody who knows your PIN gets the same yes on most devices."];

export function Biometrics({ devices }: { devices: Device[] }) {
  return (
    <div className="space-y-5">
      <Panel title="What your devices report" flush>
        {devices.length === 0 ? <Empty title="No device is enrolled">Add one in the Device Manager.</Empty> : (
          <ul>
            {devices.map((d) => {
              const c = d.capabilities.find((x) => x.key === (d.platform === "android" ? "biometric.prompt" : "biometric.hello"));
              const lock = d.capabilities.find((x) => x.key === "security.config")?.data.screen_lock;
              return (
                <li key={d.id} className="border-t border-line px-4 py-4 first:border-t-0 sm:px-5">
                  <p className="flex flex-wrap items-center justify-between gap-3"><span className="font-medium">{deviceName(d)}</span>{c && <CapabilityLabel value={c.status} />}</p>
                  <p className="mt-1 max-w-[70ch] text-soft">{c?.detail ?? (d.platform === "linux" ? "Not read on Linux." : "Not reported yet.")}</p>
                  {typeof lock === "boolean" && <p className="mt-1 text-soft">{lock ? "A screen lock is set." : "No screen lock is set, so a fingerprint protects nothing."}</p>}
                </li>
              );
            })}
          </ul>
        )}
      </Panel>
      <Panel title="What stays true for every device"><ul className="list-disc space-y-1 pl-5">{NEVER.map((t) => <li key={t} className="max-w-[70ch]">{t}</li>)}</ul></Panel>
    </div>
  );
}
