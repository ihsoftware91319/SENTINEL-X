"use client";

import Link from "next/link";
import { useState } from "react";
import { Button, CapabilityLabel, Empty, ErrorNote, Loading, PageHeader, Panel, PresenceLabel } from "@/components/ui";
import type { Capability, Feature } from "@/lib/api";
import { CAPABILITY_NAME, CAPABILITY_TEXT } from "@/lib/facts";
import { useCatalog, useDevices } from "@/lib/hooks";
import { deviceName } from "@/lib/scope";

/** What a missing capability means for the owner. Only the first two can be changed by them. */
const GROUPS: [title: string, about: string, states: Capability[]][] = [
  ["You can allow these", "Something has to be turned on or permitted on the device.", ["PERMISSION_REQUIRED"]],
  ["Partly working", "It works with the limits named here.", ["LIMITED"]],
  ["Not known", "Nobody could check this here, or the check exists only for another system.", ["NOT_TESTED"]],
  ["Not possible on this device", "The device lacks the part, or its system does not allow it. Nothing you do in SENTINEL X changes that.", ["HARDWARE_REQUIRED", "OS_RESTRICTED", "UNAVAILABLE", "FUTURE_COMPATIBLE"]],
];

const uses = (features: Feature[], key: string, android: boolean) =>
  features.filter((f) => f.state !== "PLANNED" && (android ? f.capability.android : f.capability.windows) === key).map((f) => f.name);

export default function Devices() {
  const { data, error, isPending } = useDevices(), catalog = useCatalog();
  const [only, setOnly] = useState<Capability | null>(null);
  if (isPending) return <Loading />;
  if (!data) return <ErrorNote error={error} />;
  const active = data.filter((d) => d.status === "active");
  const all = active.flatMap((d) => d.capabilities), states = [...new Set(all.map((c) => c.status))].sort();
  const keys = [...new Set(all.filter((c) => !only || c.status === only).map((c) => c.key))].sort();
  return (
    <>
      <PageHeader title="Capability Center">
        What each device reported it can do, and what is missing for the rest. This shows support on the device, not whether SENTINEL X has built the feature.
      </PageHeader>
      <div className="space-y-5">
        {all.length > 0 && GROUPS.map(([title, about, wanted]) => {
          const rows = active.flatMap((d) => d.capabilities.filter((c) => wanted.includes(c.status)).map((c) => ({ d, c })));
          if (!rows.length) return null;
          return (
            <Panel key={title} title={`${title} (${rows.length})`} flush>
              <p className="px-4 pb-3 text-soft sm:px-5">{about}</p>
              <ul>
                {rows.map(({ d, c }) => {
                  const needed = uses(catalog.data?.features ?? [], c.key, d.platform === "android");
                  return (
                    <li key={d.id + c.key} className="grid gap-x-8 gap-y-1 border-t border-line px-4 py-3 sm:px-5 md:grid-cols-[minmax(0,1fr)_14rem]">
                      <div className="min-w-0">
                        <p className="font-medium">{CAPABILITY_NAME[c.key] ?? c.key}</p>
                        <p className="max-w-[70ch] break-words text-soft">{c.detail}</p>
                        {needed.length > 0 && <p className="text-sm text-faint">Used by: {needed.join(", ")}</p>}
                      </div>
                      <div className="text-sm md:text-right"><Link href={`/devices/view?id=${d.id}`} className="text-accent underline underline-offset-4">{deviceName(d)}</Link><span className="block"><CapabilityLabel value={c.status} /></span></div>
                    </li>
                  );
                })}
              </ul>
            </Panel>
          );
        })}
        <Panel title="Capability matrix" flush>
          {all.length === 0 ? (
            <Empty title="No capability reports yet">
              Enroll a device in <Link href="/manager" className="text-accent underline">Device Manager</Link> and start its agent.
            </Empty>
          ) : (
            <>
              <div role="group" aria-label="Show only" className="flex flex-wrap gap-2 px-4 pb-3 sm:px-5">
                {[null, ...states].map((s) => <Button key={s ?? "all"} aria-pressed={only === s} className={only === s ? "bg-accent! text-accent-ink!" : ""} onClick={() => setOnly(s)}>{s ? CAPABILITY_TEXT[s] : "All"}</Button>)}
              </div>
              <div className="overflow-x-auto" tabIndex={0} role="region" aria-label="Capability matrix">
                <table className="w-full text-left">
                  <thead>
                    <tr className="align-top">
                      <th scope="col" className="px-4 py-3 text-sm font-medium text-faint sm:px-5">Capability</th>
                      {active.map((d) => (
                        <th key={d.id} scope="col" className="min-w-48 px-4 py-3 font-medium">
                          <Link href={`/devices/view?id=${d.id}`} className="underline decoration-edge underline-offset-4 hover:decoration-accent">{d.name}</Link>
                          <span className="mt-1 block font-normal"><PresenceLabel value={d.presence} /></span>
                        </th>
                      ))}
                    </tr>
                  </thead>
                  <tbody>
                    {keys.map((k) => (
                      <tr key={k} className="border-t border-line">
                        <th scope="row" className="px-4 py-3 font-normal whitespace-nowrap sm:px-5">{CAPABILITY_NAME[k] ?? k}</th>
                        {active.map((d) => {
                          const c = d.capabilities.find((x) => x.key === k);
                          return <td key={d.id} className="px-4 py-3">{c ? <CapabilityLabel value={c.status} /> : <span className="text-sm text-faint">Not reported</span>}</td>;
                        })}
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </>
          )}
        </Panel>
      </div>
    </>
  );
}
