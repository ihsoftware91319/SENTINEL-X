"use client";

import Link from "next/link";
import { CapabilityLabel, Empty, ErrorNote, Loading, PageHeader, Panel, PresenceLabel } from "@/components/ui";
import { CAPABILITY_NAME } from "@/lib/facts";
import { useDevices } from "@/lib/hooks";

export default function Devices() {
  const { data, error, isPending } = useDevices();
  if (isPending) return <Loading />;
  if (!data) return <ErrorNote error={error} />;
  const active = data.filter((d) => d.status === "active");
  const keys = [...new Set(active.flatMap((d) => d.capabilities.map((c) => c.key)))].sort();
  return (
    <>
      <PageHeader title="Device Intelligence">
        What each device reported it can do. This shows support on the device, not whether SENTINEL X has built the feature.
      </PageHeader>
      <Panel title="Capability matrix" flush>
        {keys.length === 0 ? (
          <Empty title="No capability reports yet">
            Enroll a device in <Link href="/manager" className="text-accent underline">Device Manager</Link> and start its agent.
          </Empty>
        ) : (
          <div className="overflow-x-auto" tabIndex={0} role="region" aria-label="Capability matrix">
            <table className="w-full text-left">
              <thead>
                <tr className="align-top">
                  <th scope="col" className="px-4 py-3 text-sm font-medium text-faint sm:px-5">Capability</th>
                  {active.map((d) => (
                    <th key={d.id} scope="col" className="min-w-48 px-4 py-3 font-medium">
                      <Link href={`/devices/view?id=${d.id}`} className="underline decoration-edge underline-offset-4 hover:decoration-accent">{d.name}</Link>
                      <span className="mt-0.5 block font-normal"><PresenceLabel value={d.presence} /></span>
                    </th>
                  ))}
                </tr>
              </thead>
              <tbody>
                {keys.map((k) => (
                  <tr key={k} className="border-t border-line">
                    <th scope="row" className="px-4 py-2.5 font-normal whitespace-nowrap sm:px-5">{CAPABILITY_NAME[k] ?? k}</th>
                    {active.map((d) => {
                      const c = d.capabilities.find((x) => x.key === k);
                      return <td key={d.id} className="px-4 py-2.5">{c ? <CapabilityLabel value={c.status} /> : <span className="text-sm text-faint">Not reported</span>}</td>;
                    })}
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </Panel>
    </>
  );
}
