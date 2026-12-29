"use client";

import { useInfiniteQuery, useMutation, useQueryClient } from "@tanstack/react-query";
import { CheckCircle2, CircleHelp, Eye, ShieldAlert, ShieldX, TriangleAlert } from "lucide-react";
import Link from "next/link";
import { useState } from "react";
import { api, type Device, type EventPage, type EventState, type SecurityEvent, type ThreatLevel } from "@/lib/api";
import { ago, cannotManage, coverage, dateTime, EVIDENCE_TEXT, phoneChecks } from "@/lib/facts";
import { Ask } from "./actions";
import { Explain } from "./analyst";
import { Incidents } from "./incidents";
import { Answers, ThreatDatabases } from "./intel";
import { useDetection, useMe, useNow } from "@/lib/hooks";
import { Button, Empty, ErrorNote, Facts, Loading, Panel } from "./ui";

export const LEVEL: Record<ThreatLevel, [name: string, tone: string, icon: typeof Eye]> = {
  malicious: ["Known malicious", "text-bad", ShieldX],
  suspicious: ["Suspicious", "text-bad", ShieldAlert],
  unusual: ["Unusual", "text-warn", TriangleAlert],
};
export const STATE: Record<EventState, string> = { open: "To review", expected: "Expected", resolved: "Dealt with" };

export function EventRow({ e, device: found, owner, now }: { e: SecurityEvent; device: Device | undefined; owner: boolean; now: number }) {
  const device = found?.name ?? "a removed device";
  const client = useQueryClient();
  const review = useMutation({
    mutationFn: (state: EventState) => api<SecurityEvent>(`/events/${e.id}/review`, "POST", { state }),
    onSuccess: () => client.invalidateQueries({ queryKey: ["events"] }),
  });
  const follow = useMutation({
    mutationFn: () => api(`/events/${e.id}/incident`, "POST"),
    onSuccess: () => client.invalidateQueries({ queryKey: ["events"] }),
  });
  const [level, tone, Icon] = LEVEL[e.level];
  const act = (state: EventState, label: string) => (
    <Button key={state} busy={review.isPending} aria-label={`${label}: ${e.title}`} onClick={() => review.mutate(state)}>{label}</Button>
  );
  return (
    <li className="border-t border-line px-4 py-4 first:border-t-0 sm:px-5">
      <div className="flex gap-3">
        <Icon size={18} className={`mt-1 shrink-0 ${tone}`} aria-hidden />
        <div className="min-w-0 flex-1">
          <h3 className="font-medium break-words">{e.title}</h3>
          <p className="text-sm text-faint">
            {level} on {device}. {EVIDENCE_TEXT[e.evidence]}. Last seen <time dateTime={e.last_at} title={dateTime(e.last_at)}>{ago(e.last_at, now).toLowerCase()}</time>.
            {e.state !== "open" && ` ${STATE[e.state]}.`}
          </p>
          <p className="mt-2 max-w-[70ch] text-soft">{e.reason}</p>
          <p className="mt-1 max-w-[70ch]"><span className="font-medium">What to do:</span> {e.action}</p>
          <details className="mt-2">
            <summary className="min-h-8 w-fit text-sm text-accent">Evidence</summary>
            <div className="mt-1 text-sm">
              <Facts rows={[
                ...e.facts.map((f): [string, string] => [f.label, f.value]),
                ["First seen", dateTime(e.first_at)], ["Noticed by SENTINEL X", dateTime(e.noticed_at)],
              ]} />
              {e.seen.length > 0 && <ul className="mt-2 text-soft">{e.seen.map((s) => <li key={s} className="break-all tabular-nums">{s}</li>)}</ul>}
              <Answers items={e.intel} now={now} />
              {e.seen.length >= 20 && <p className="mt-1 text-faint">Only the first 20 are kept.</p>}
            </div>
          </details>
          {owner && found && e.state === "open" && cannotManage(found) === null && e.offers.length > 0 && (
            <div className="mt-3 flex flex-wrap gap-2">
              {e.offers.map((o) => <Ask key={o.title} device={found} change={o.change} eventId={e.id}>{o.title}</Ask>)}
            </div>
          )}
          {owner && (
            <div className="mt-3 flex flex-wrap gap-2">
              {e.state === "open" ? [act("expected", "This is expected"), act("resolved", "I dealt with it")] : act("open", "Review again")}
              {e.incident_id === null && e.state === "open" && (
                <Button kind="quiet" busy={follow.isPending} aria-label={`Follow as an incident: ${e.title}`} onClick={() => follow.mutate()}>Follow as an incident</Button>
              )}
              <Explain subject={{ subject: "event", subject_id: e.id }} title={e.title} />
            </div>
          )}
          <p className="mt-2 text-sm"><Link href={`/m/forensics?entry=event-${e.id}`} className="text-accent underline underline-offset-4">What else happened around then</Link></p>
          {e.incident_id !== null && <p className="mt-2 text-sm"><Link href={`/investigate?id=${e.incident_id}`} className="text-accent underline underline-offset-4">Part of an incident</Link></p>}
          <ErrorNote error={review.error ?? follow.error} />
        </div>
      </div>
    </li>
  );
}

function Events({ level, reviewed, devices, owner }: { level?: ThreatLevel; reviewed: boolean; devices: Device[]; owner: boolean }) {
  const now = useNow();
  const query = useInfiniteQuery({
    queryKey: ["events", reviewed, level],
    queryFn: ({ pageParam }) =>
      api<EventPage>(`/events?reviewed=${reviewed}${level ? `&level=${level}` : ""}${pageParam ? `&before=${pageParam}` : ""}`),
    initialPageParam: 0,
    getNextPageParam: (last) => last.next_before,
    refetchInterval: 60_000,
  });
  if (query.isPending) return <Loading />;
  if (!query.data) return <div className="p-5"><ErrorNote error={query.error} /></div>;
  const rows = query.data.pages.flatMap((p) => p.items);
  if (rows.length === 0) return <p className="px-4 py-6 text-soft sm:px-5">Nothing here.</p>;
  return (
    <>
      <ul>{rows.map((e) => <EventRow key={e.id} e={e} owner={owner} now={now} device={devices.find((d) => d.id === e.device_id)} />)}</ul>
      {query.hasNextPage && <div className="border-t border-line p-4"><Button busy={query.isFetchingNextPage} onClick={() => void query.fetchNextPage()}>Show older</Button></div>}
    </>
  );
}

type View = "open" | "incidents" | "reviewed";

export function ThreatCenter({ devices }: { devices: Device[] }) {
  const detection = useDetection();
  const now = useNow();
  const me = useMe();
  const [view, setView] = useState<View>("open");
  if (detection.isPending) return <Loading />;
  if (!detection.data) return <ErrorNote error={detection.error} />;
  const { open, open_incidents: incidents, rules, coverage: rows } = detection.data;
  const reviewed = view === "reviewed";
  const levels = (Object.keys(LEVEL) as ThreatLevel[]).filter((l) => open[l] > 0);
  const owner = me.data?.role === "owner";
  const phones = devices.filter((d) => d.platform === "android");
  const computers = devices.filter((d) => d.platform !== "android");
  const checked = rows.some((c) => c.collected_at !== null) || phones.some((d) => phoneChecks(d));
  const phoneRules = [...new Set(phones.flatMap((d) => phoneChecks(d)?.rules ?? []))];
  const list = (level?: ThreatLevel) => <Events level={level} reviewed={reviewed} devices={devices} owner={owner} />;
  return (
    <div className="space-y-5">
      <div role="group" aria-label="Events" className="flex flex-wrap gap-2 px-4 sm:px-5">
        {([["open", "To review"], ["incidents", incidents ? `Incidents (${incidents})` : "Incidents"], ["reviewed", "Reviewed"]] as const).map(([value, label]) => (
          <Button key={value} aria-pressed={value === view} className={value === view ? "bg-accent! text-accent-ink!" : ""} onClick={() => setView(value)}>{label}</Button>
        ))}
      </div>
      {view === "incidents" ? <Incidents devices={devices} owner={owner} />
        : reviewed ? <Panel title="Reviewed events" flush>{list()}</Panel>
        : levels.length > 0 ? levels.map((l) => <Panel key={l} title={`${LEVEL[l][0]} (${open[l]})`} flush>{list(l)}</Panel>)
        : (
          <Panel title="Events to review" flush>
            {checked
              ? <Empty title="No rule found anything to review">This covers only what the rules below could read. It does not prove a device is clean, so keep Microsoft Defender and Google Play Protect on.</Empty>
              : <Empty title="Nothing has been checked yet">Enroll a computer and run the agent on it. The rules run on each list it sends.</Empty>}
          </Panel>
        )}
      <p className="max-w-[75ch] text-sm text-faint">“This is expected” keeps repeats of the same finding quiet. “I dealt with it” brings it back if it is seen again. Neither changes anything on the device. A button that starts with “Block” first shows what would change and asks for your password.</p>

      <ThreatDatabases owner={owner} />

      <Panel title="What was checked" flush>
        <ul>
          {computers.map((d) => {
            const c = coverage(rows.filter((r) => r.device_id === d.id));
            return (
              <li key={d.id} className="border-t border-line px-4 py-3 first:border-t-0 sm:px-5">
                <p className="font-medium">{d.name}</p>
                {c.read.length > 0 && <p className="flex gap-2 text-sm text-soft"><CheckCircle2 size={15} className="mt-1 shrink-0 text-ok" aria-hidden />Checked: {c.read.join(", ")}</p>}
                {c.partly.map((t) => <p key={t} className="flex gap-2 text-sm text-soft"><TriangleAlert size={15} className="mt-1 shrink-0 text-warn" aria-hidden />Partly checked, {t}</p>)}
                {c.missing.map((t) => <p key={t} className="flex gap-2 text-sm text-soft"><CircleHelp size={15} className="mt-1 shrink-0 text-faint" aria-hidden />Not checked, {t}</p>)}
              </li>
            );
          })}
          {phones.map((d) => {
            const c = phoneChecks(d);
            return (
              <li key={d.id} className="border-t border-line px-4 py-3 first:border-t-0 sm:px-5">
                <p className="font-medium">{d.name}</p>
                {c && c.read.length > 0 && <p className="flex gap-2 text-sm text-soft"><CheckCircle2 size={15} className="mt-1 shrink-0 text-ok" aria-hidden />Checked on the phone: {c.read.join(", ")}. Last check {ago(c.at, now).toLowerCase()}.</p>}
                {c?.missing.map((t) => <p key={t} className="flex gap-2 text-sm text-soft"><CircleHelp size={15} className="mt-1 shrink-0 text-faint" aria-hidden />Not checked, {t}</p>)}
                {!c && <p className="flex gap-2 text-sm text-soft"><CircleHelp size={15} className="mt-1 shrink-0 text-faint" aria-hidden />Not checked. The app has not sent its first check.</p>}
              </li>
            );
          })}
          {devices.length === 0 && <li className="px-4 py-6 text-soft sm:px-5">No devices are enrolled.</li>}
        </ul>
      </Panel>

      <Panel title={`Detection rules (${rules.length + phoneRules.length})`} flush>
        {phoneRules.length > 0 && <h3 className="px-4 py-3 text-sm text-faint sm:px-5">On computers</h3>}
        <ul>{rules.map((r) => <li key={r.id} className="border-t border-line px-4 py-3 first:border-t-0 sm:px-5">{r.name}</li>)}</ul>
        {phoneRules.length > 0 && (
          <>
            <h3 className="border-t border-line px-4 py-3 text-sm text-faint sm:px-5">On phones, judged by the app itself</h3>
            <ul>{phoneRules.map((name) => <li key={name} className="border-t border-line px-4 py-3 sm:px-5">{name}</li>)}</ul>
          </>
        )}
        <p className="border-t border-line px-4 py-3 text-sm text-faint sm:px-5">Fixed rules, no AI and no score. Where an address is in the world is never a reason. “Known malicious” needs a match in a threat database or a serious detection by Microsoft Defender.</p>
      </Panel>
    </div>
  );
}
