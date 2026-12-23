"use client";

import { useQuery } from "@tanstack/react-query";
import { CircleHelp, ClipboardCheck, ShieldAlert, TriangleAlert } from "lucide-react";
import Link from "next/link";
import { useState } from "react";
import { AuditList } from "@/components/audit-list";
import { NetworkActivity, NodeCard, Posture, RecentEvents } from "@/components/command";
import { EnrollDialog } from "@/components/enroll-dialog";
import { Button, Empty, ErrorNote, Loading, PageHeader, Panel } from "@/components/ui";
import { api, type AuditPage } from "@/lib/api";
import { findings, unchecked, waiting } from "@/lib/facts";
import { useActions, useCatalog, useDetection, useDevices, useNow, useOpenEvents } from "@/lib/hooks";

export default function CommandCenter() {
  const devices = useDevices();
  const catalog = useCatalog();
  const detection = useDetection();
  const actions = useActions();
  const newest = useOpenEvents();
  const activity = useQuery({ queryKey: ["audit", "recent"], queryFn: () => api<AuditPage>("/audit?limit=8") });
  const now = useNow();
  const [enrolling, setEnrolling] = useState(false);

  if (devices.isPending) return <Loading />;
  if (!devices.data) return <ErrorNote error={devices.error} />;
  const active = devices.data.filter((d) => d.status === "active");
  const reporting = active.filter((d) => d.presence === "online").length;
  const issues = findings(active);
  const skipped = unchecked(active);
  const open = detection.data?.open;
  const events = open ? open.malicious + open.suspicious + open.unusual : 0;
  const pending = waiting(detection.data?.coverage ?? []);
  const incidents = detection.data?.open_incidents ?? 0;
  const decisions = actions.data?.waiting.filter((a) => a.state === "waiting").length ?? 0;
  const attention = issues.length + events + decisions;
  const features = catalog.data?.features ?? [];
  const serious = issues.some((f) => f.level === "bad") || (open?.malicious ?? 0) + (open?.suspicious ?? 0) > 0;
  const posture = serious ? "bad" : attention > 0 ? "warn" : !detection.data || pending.size || skipped.length ? "unknown" : "ok";
  const count = (s: string) => features.filter((f) => f.state === s).length;

  return (
    <>
      <PageHeader title="Command Center" action={<Button kind="primary" onClick={() => setEnrolling(true)}>Enroll a device</Button>}>
        {active.length === 0
          ? "No devices are enrolled, so there is nothing to assess yet."
          : `${reporting} of ${active.length} ${active.length === 1 ? "device" : "devices"} reporting. ${
              attention === 0 ? (pending.size ? "Waiting for the first checks to finish." : !detection.data || skipped.length ? "Protection has not been checked on every device." : "No open problems in the checks that run today.") : `${attention} ${attention === 1 ? "thing needs" : "things need"} attention.`}`}
      </PageHeader>
      {devices.error && <div className="mb-4"><ErrorNote error={devices.error} /></div>}

      {active.length > 0 && (
        <Posture state={posture} counts={[
          { label: "Devices reporting", value: reporting, of: active.length, href: "/devices" },
          { label: "Events to review", value: open && events, href: "/m/threats", tone: serious ? "bad" : "warn" },
          { label: "Open incidents", value: detection.data?.open_incidents, href: "/m/threats", tone: "warn" },
          { label: "Pending approvals", value: actions.data && decisions, href: "/m/automation", tone: "warn" },
        ]} />
      )}

      <div className="grid gap-5 xl:grid-cols-[minmax(0,1fr)_20rem] 2xl:grid-cols-[minmax(0,1fr)_24rem]">
        <div className="min-w-0 space-y-5">
          <Panel title="Security nodes" flush action={active.length > 0 && <span className="text-sm text-faint">Each one protects itself, also without this dashboard</span>}>
            {active.length === 0 ? (
              <Empty title="Add your first device" action={<Button onClick={() => setEnrolling(true)}>Enroll a device</Button>}>
                Install the agent on a computer you own and enroll it with a one-time code.
              </Empty>
            ) : (
              <ul className={`grid gap-px overflow-hidden rounded-b-lg bg-line ${active.length > 1 ? "md:grid-cols-2" : ""}`}>
                {active.map((d) => <NodeCard key={d.id} device={d} rows={detection.data?.coverage ?? []} now={now} />)}
                {active.length > 1 && active.length % 2 === 1 && <li aria-hidden className="hidden bg-panel md:block" />}
              </ul>
            )}
          </Panel>

          {active.length > 0 && (
            <Panel title="Needs attention" flush>
              {detection.error && !detection.data && <div className="px-4 py-3 sm:px-5"><ErrorNote error={detection.error} /></div>}
              {detection.data && attention === 0 ? (
                <div className="px-4 py-4 sm:px-5">
                  <p>{pending.size ? "Nothing found so far. Some checks have not reported yet." : "Nothing found by the checks that ran."}</p>
                  <p className="mt-1 max-w-[65ch] text-soft">SENTINEL X checks reporting state, Defender, Windows Firewall and a fixed set of <Link href="/m/threats" className="text-accent underline underline-offset-4">detection rules</Link>. It is not an antivirus, so this does not mean a device is clean.</p>
                </div>
              ) : (
                <ul>
                  {open && events > 0 && (
                    <li className="flex gap-3 border-t border-line px-4 py-3 first:border-t-0 sm:px-5">
                      <ShieldAlert size={18} className={`mt-1 shrink-0 ${open.malicious + open.suspicious ? "text-bad" : "text-warn"}`} aria-hidden />
                      <div>
                        <Link href="/m/threats" className="underline decoration-edge underline-offset-4 hover:decoration-accent">{events} security {events === 1 ? "event" : "events"} to review</Link>
                        <p className="text-sm text-soft">{[["malicious", open.malicious], ["suspicious", open.suspicious], ["unusual", open.unusual]].filter(([, n]) => n).map(([l, n]) => `${n} ${l}`).join(", ")}{incidents > 0 && `. ${incidents} open ${incidents === 1 ? "incident" : "incidents"}.`}</p>
                      </div>
                    </li>
                  )}
                  {decisions > 0 && (
                    <li className="flex gap-3 border-t border-line px-4 py-3 first:border-t-0 sm:px-5">
                      <ClipboardCheck size={18} className="mt-1 shrink-0 text-accent" aria-hidden />
                      <div>
                        <Link href="/m/automation" className="underline decoration-edge underline-offset-4 hover:decoration-accent">{decisions} {decisions === 1 ? "change waits" : "changes wait"} for your decision</Link>
                        <p className="text-sm text-soft">Nothing happens until you approve.</p>
                      </div>
                    </li>
                  )}
                  {issues.map((f) => {
                    const Icon = f.level === "bad" ? ShieldAlert : TriangleAlert;
                    return (
                      <li key={f.id} className="flex gap-3 border-t border-line px-4 py-3 first:border-t-0 sm:px-5">
                        <Icon size={18} className={`mt-1 shrink-0 ${f.level === "bad" ? "text-bad" : "text-warn"}`} aria-label={f.level === "bad" ? "Problem" : "Warning"} />
                        <div><p>{f.device.name}: {f.title}</p><p className="text-sm text-soft">{f.action}</p></div>
                      </li>
                    );
                  })}
                </ul>
              )}
              {active.filter((d) => pending.has(d.id)).map((d) => (
                <p key={d.id} className="flex gap-3 border-t border-line px-4 py-3 text-soft sm:px-5">
                  <CircleHelp size={18} className="mt-1 shrink-0 text-faint" aria-hidden /> {d.name}: some checks have not reported yet. The first ones take a few minutes while the agent runs.
                </p>
              ))}
              {skipped.map(({ device, missing }) => (
                <p key={device.id} className="flex gap-3 border-t border-line px-4 py-3 text-soft sm:px-5">
                  <CircleHelp size={18} className="mt-1 shrink-0 text-faint" aria-hidden /> {device.name}: {missing} not checked
                </p>
              ))}
            </Panel>
          )}
          {active.length > 0 && newest.data && <RecentEvents events={newest.data.items} devices={active} now={now} />}
        </div>

        <div className="min-w-0 space-y-5">
          {active.length > 0 && <NetworkActivity devices={active} now={now} />}
          <Panel title="Recent activity" flush action={<Link href="/audit" className="text-sm text-accent hover:underline">Audit log</Link>}>
            {activity.data ? <AuditList items={activity.data.items} /> : activity.error ? <div className="p-5"><ErrorNote error={activity.error} /></div> : <Loading />}
          </Panel>
          {features.length > 0 && (
            <Panel title="What works today">
              <p className="text-soft">
                {count("WORKING")} of {features.length} features work, {count("PARTIAL")} work partly and {count("PLANNED")} are not built yet.
                Modules marked Planned in the menu list what they will do and what your devices support.
              </p>
            </Panel>
          )}
        </div>
      </div>
      {enrolling && <EnrollDialog onClose={() => setEnrolling(false)} />}
    </>
  );
}
