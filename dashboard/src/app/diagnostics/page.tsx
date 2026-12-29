"use client";

import { useQuery } from "@tanstack/react-query";
import { CheckCircle2, CircleHelp, TriangleAlert, XCircle, type LucideIcon } from "lucide-react";
import { Button, cx, ErrorNote, Loading, PageHeader, Panel } from "@/components/ui";
import { api, type DiagnosticCheck, type Diagnostics } from "@/lib/api";
import { dateTime } from "@/lib/facts";
import { useDevices } from "@/lib/hooks";
import { verdict } from "@/lib/overview";
import { deviceName } from "@/lib/scope";

const LOOK: Record<DiagnosticCheck["state"], [LucideIcon, string, string]> = {
  ok: [CheckCircle2, "text-ok", "Works"], warn: [TriangleAlert, "text-warn", "Needs a look"], bad: [XCircle, "text-bad", "Broken"], unknown: [CircleHelp, "text-faint", "Cannot say"],
};

function Checks({ title, checks }: { title: string; checks: DiagnosticCheck[] }) {
  return (
    <Panel title={title} flush>
      <ul aria-label={title}>
        {checks.map((c) => {
          const [Icon, tone, word] = LOOK[c.state];
          return (
            <li key={c.name} className="flex gap-3 border-t border-line px-4 py-3 first:border-t-0 sm:px-5">
              <Icon size={18} className={cx("mt-1 shrink-0", tone)} aria-hidden />
              <div className="min-w-0 flex-1">
                <p className="flex flex-wrap justify-between gap-x-4"><span className="font-medium">{c.name}</span><span className="text-sm text-faint">{word}</span></p>
                <p className="break-words text-soft">{c.text}</p>
                {c.advice && <p className="mt-1">{c.advice}</p>}
              </div>
            </li>
          );
        })}
      </ul>
    </Panel>
  );
}

export default function DiagnosticsPage() {
  const devices = useDevices();
  const run = useQuery({ queryKey: ["diagnostics"], queryFn: () => api<Diagnostics>("/diagnostics"), staleTime: 0 });
  const all = run.data ? [...run.data.server, ...run.data.devices.flatMap((d) => d.checks)] : [];
  const said = verdict(all), [Icon, tone] = LOOK[said.state];
  return (
    <>
      <PageHeader title="Diagnostics" action={<Button busy={run.isFetching} onClick={() => void run.refetch()}>Check again</Button>}>
        Whether SENTINEL X itself works. It says nothing about threats.
      </PageHeader>
      <div className="px-5"><ErrorNote error={run.error} /></div>
      {run.isPending && <Loading label="Checking" />}
      {run.data && (
        <>
          <p role="status" className="flex items-center gap-3 px-4 text-xl sm:px-5"><Icon size={22} className={tone} aria-hidden /> {said.text}</p>
          <p className="px-4 pt-1 text-sm text-faint sm:px-5">Checked {dateTime(run.data.at)}</p>
          <div className="mt-4 grid items-start gap-x-8 xl:grid-cols-2">
            <Checks title="This computer" checks={run.data.server} />
            <div>{run.data.devices.map((d) => { const found = devices.data?.find((x) => x.id === d.device_id); return <Checks key={d.device_id} title={found ? deviceName(found) : "A device"} checks={d.checks} />; })}</div>
          </div>
        </>
      )}
    </>
  );
}
