"use client";

import { useInfiniteQuery, useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Download, Pin } from "lucide-react";
import Link from "next/link";
import { useSearchParams } from "next/navigation";
import { useState, type FormEvent } from "react";
import { api, type Incident, type IncidentPage, type SavedFile, type Timeline, type TimelineEntry } from "@/lib/api";
import { ago, dateTime, describeSubject } from "@/lib/facts";
import { save } from "@/lib/files";
import { useDevices, useMe, useNow } from "@/lib/hooks";
import { around, keep, story } from "@/lib/investigate";
import { deviceName } from "@/lib/scope";
import { Answer, canAsk, useAnalyst, useAnswers, useAsk } from "./analyst";
import { Entry } from "./forensics";
import { EventRow, LEVEL } from "./threats";
import { Button, Empty, ErrorNote, Loading, PageHeader, Panel } from "./ui";

const LINK = "text-accent underline underline-offset-4";
const WINDOWS = [[1, "1 hour"], [6, "6 hours"], [24, "1 day"]] as const;

/** Which incident to work on. */
function Choose() {
  const now = useNow(), devices = useDevices();
  const [closed, setClosed] = useState(false);
  const query = useInfiniteQuery({
    queryKey: ["events", "incidents", closed],
    queryFn: ({ pageParam }) => api<IncidentPage>(`/incidents?closed=${closed}${pageParam ? `&before=${pageParam}` : ""}`),
    initialPageParam: 0, getNextPageParam: (last) => last.next_before,
  });
  const rows = query.data?.pages.flatMap((p) => p.items) ?? [];
  return (
    <>
      <PageHeader title="Investigation Workspace">Everything about one incident in one place: the evidence, what else happened around it, your notes, and what the AI makes of it.</PageHeader>
      <Panel title={closed ? "Closed incidents" : "Open incidents"} flush action={<Button kind="quiet" onClick={() => setClosed(!closed)}>{closed ? "Show open" : "Show closed"}</Button>}>
        {query.isPending ? <Loading /> : !query.data ? <div className="p-5"><ErrorNote error={query.error} /></div>
          : rows.length === 0 ? <Empty title={closed ? "No closed incidents" : "Nothing to investigate"}>Related events become an incident by themselves when one of them is suspicious. To look into any other event, choose “Follow as an incident” in the <Link href="/m/threats" className={LINK}>Threat Center</Link>.</Empty>
          : (
            <ul aria-label="Incidents">
              {rows.map((i) => {
                const [level, tone, Icon] = LEVEL[i.level], device = devices.data?.find((d) => d.id === i.device_id);
                return (
                  <li key={i.id} className="border-t border-line first:border-t-0">
                    <Link href={`/investigate?id=${i.id}`} className="flex gap-3 px-4 py-4 transition-colors hover:bg-raised sm:px-5">
                      <Icon size={18} className={`mt-1 shrink-0 ${tone}`} aria-hidden />
                      <span className="min-w-0"><span className="block font-medium break-words">{i.title}</span><span className="text-sm text-soft">{level} on {device ? deviceName(device) : "a removed device"}, {i.events.length === 1 ? "1 event" : `${i.events.length} events`}, opened {ago(i.opened_at, now).toLowerCase()}</span></span>
                    </Link>
                  </li>
                );
              })}
            </ul>
          )}
        {query.hasNextPage && <div className="border-t border-line p-4"><Button busy={query.isFetchingNextPage} onClick={() => void query.fetchNextPage()}>Show older</Button></div>}
      </Panel>
    </>
  );
}

function Around({ i, owner, onKeep, keeping }: { i: Incident; owner: boolean; onKeep: (text: string) => void; keeping: boolean }) {
  const devices = useDevices(), now = useNow(60_000);
  const [hours, setHours] = useState<number>(1), [open, setOpen] = useState<string | null>(null);
  const span = around(i, hours, now);
  const query = useQuery({
    queryKey: ["events", "around", i.id, hours, i.events.length], refetchInterval: 60_000,
    queryFn: () => api<Timeline>(`/timeline?start=${encodeURIComponent(span.start)}&end=${encodeURIComponent(span.end)}&device_id=${i.device_id}`),
  });
  const own = new Set(i.events.map((e) => `event-${e.id}`));
  const rows = story(query.data?.entries ?? []), kept = i.notes.map((n) => n.text);
  const row = (e: TimelineEntry) => (
    <div key={e.id} className={own.has(e.id) ? "border-l-2 border-accent pl-3" : "pl-3.5"}>
      <ul><Entry e={e} open={open === e.id} choose={() => setOpen(open === e.id ? null : e.id)} devices={devices.data ?? []} /></ul>
      {open === e.id && (
        <p className="pb-4 pl-7">
          {own.has(e.id) ? <span className="text-sm text-soft">Part of this incident.</span>
            : kept.includes(keep(e)) ? <span className="text-sm text-soft">Kept in your notes.</span>
            : owner && <Button busy={keeping} onClick={() => onKeep(keep(e))}><Pin size={15} aria-hidden /> Keep it in this incident</Button>}
        </p>
      )}
    </div>
  );
  return (
    <Panel title="What else happened around then" action={(
      <div role="group" aria-label="Time around the events" className="flex flex-wrap gap-2">
        {WINDOWS.map(([h, label]) => <Button key={h} aria-pressed={h === hours} className={h === hours ? "bg-accent! text-accent-ink!" : ""} onClick={() => setHours(h)}>{label}</Button>)}
      </div>
    )}>
      <p className="pb-3 text-sm text-soft">Everything recorded on this device from {dateTime(span.start)} to {dateTime(span.end)}, the oldest first. The marked ones belong to this incident. Being close in time does not mean being connected.</p>
      {query.isPending ? <Loading /> : !query.data ? <ErrorNote error={query.error} /> : rows.length === 0 ? <p className="text-soft">Nothing else was recorded.</p> : <div role="region" aria-label="Around the incident">{rows.map(row)}</div>}
      {query.data?.silences.map((s) => <p key={s.start} className="pt-3 text-sm text-warn">No report came from {dateTime(s.start)} to {dateTime(s.end)}, so something can be missing there.</p>)}
    </Panel>
  );
}

function Workspace({ id }: { id: number }) {
  const client = useQueryClient(), me = useMe(), devices = useDevices(), now = useNow();
  const analyst = useAnalyst(), answers = useAnswers(50), ask = useAsk(() => undefined);
  const owner = me.data?.role === "owner";
  const query = useQuery({ queryKey: ["events", "incident", id], queryFn: () => api<Incident>(`/incidents/${id}`), refetchInterval: 60_000 });
  const act = useMutation({
    mutationFn: ([path, body]: [string, unknown?]) => api<Incident>(`/incidents/${id}/${path}`, "POST", body),
    onSuccess: () => client.invalidateQueries({ queryKey: ["events"] }),
  });
  const day = query.data && around(query.data, 24, now);
  const evidence = useMutation({
    mutationFn: () => api<SavedFile>("/evidence", "POST", { ...day, device_id: query.data!.device_id }),
    onSuccess: (f) => save(f.name, f.content, "application/json"),
  });
  if (query.isPending) return <Loading />;
  if (!query.data) return <div className="space-y-3 px-5"><ErrorNote error={query.error} /><Link href="/investigate" className={LINK}>All incidents</Link></div>;
  const i = query.data, device = devices.data?.find((d) => d.id === i.device_id), [level, tone, Icon] = LEVEL[i.level];
  const said = (answers.data ?? []).filter((a) => (a.subject === "incident" && a.subject_id === i.id) || (a.subject === "event" && i.events.some((e) => e.id === a.subject_id)));
  const note = (e: FormEvent<HTMLFormElement>) => {
    e.preventDefault();
    const form = e.currentTarget;
    act.mutate(["notes", { text: new FormData(form).get("text") }], { onSuccess: () => form.reset() });
  };
  return (
    <>
      <p className="px-4 pb-3 sm:px-5"><Link href="/investigate" className={LINK}>All incidents</Link></p>
      <PageHeader title={i.title}>
        <span className="flex items-center gap-2"><Icon size={19} className={`shrink-0 ${tone}`} aria-hidden />{level} on {device ? deviceName(device) : "a removed device"}. {i.open ? "Still open." : "Closed."}</span>
      </PageHeader>
      <div className="flex flex-wrap gap-2 px-4 sm:px-5">
        {owner && i.open && <Button kind="primary" busy={act.isPending} onClick={() => act.mutate(["close", { state: "resolved" }])}>Close, I dealt with it</Button>}
        {owner && i.open && <Button busy={act.isPending} onClick={() => act.mutate(["close", { state: "expected" }])}>Close, this is expected</Button>}
        {owner && !i.open && <Button busy={act.isPending} onClick={() => act.mutate(["reopen"])}>Open again</Button>}
        {owner && <Button busy={evidence.isPending} onClick={() => evidence.mutate()}><Download size={16} aria-hidden /> Save the evidence as a file</Button>}
      </div>
      <div className="px-5 pt-2"><ErrorNote error={act.error ?? evidence.error} /></div>
      <div className="grid items-start gap-x-10 xl:grid-cols-[minmax(0,3fr)_minmax(0,2fr)]">
        <div>
          <Panel title={`Evidence (${i.events.length})`} flush>
            {i.shared.length > 0 && <p className="px-4 pb-3 text-soft sm:px-5">These events are together because they share {i.shared.map(describeSubject).join(", ")}. That is a sign they are related, not proof.</p>}
            <ul>{i.events.map((e) => <EventRow key={e.id} e={e} device={device} owner={owner} now={now} />)}</ul>
          </Panel>
          <Around i={i} owner={owner} keeping={act.isPending} onKeep={(text) => act.mutate(["notes", { text }])} />
        </div>
        <div>
          <Panel title="Your notes">
            {i.notes.length === 0 && <p className="text-soft">Write down what you know, what you tried and what you found. It stays on this computer.</p>}
            <ol aria-label="Notes" className="space-y-3">
              {i.notes.map((n) => <li key={n.id}><p className="break-words whitespace-pre-wrap">{n.text}</p><p className="text-sm text-faint">{n.author}, {dateTime(n.at)}</p></li>)}
            </ol>
            {owner && (
              <form onSubmit={note} className="mt-4 space-y-3">
                <label htmlFor="note" className="block text-sm font-medium">Add a note</label>
                <textarea id="note" name="text" required maxLength={2000} rows={3} className="block w-full rounded-md border border-edge bg-panel px-4 py-3" />
                <Button type="submit" busy={act.isPending}>Add</Button>
              </form>
            )}
          </Panel>
          <Panel title="What the AI makes of it" flush>
            <div className="px-4 sm:px-5">
              <p className="text-soft">It gets the evidence, your notes and what changed around then. Its conclusions can be wrong, and it cannot change anything.</p>
              {analyst.data && !canAsk(analyst.data) ? <p className="mt-2 text-sm text-soft">{analyst.data.problem} <Link href="/m/analyst" className={LINK}>Set it up</Link></p>
                : owner && <div className="mt-3"><Button busy={ask.isPending} disabled={answers.data?.some((a) => a.state === "running")} onClick={() => ask.mutate({ subject: "incident", subject_id: i.id })}>Explain this incident</Button></div>}
              <div className="mt-2"><ErrorNote error={ask.error} /></div>
              {ask.dialog}
            </div>
            <ul>{said.map((a) => <Answer key={a.id} a={a} owner={owner} now={now} analyst={analyst.data} />)}</ul>
          </Panel>
        </div>
      </div>
    </>
  );
}

export function Investigation() {
  const id = Number(useSearchParams().get("id"));
  return Number.isInteger(id) && id > 0 ? <Workspace key={id} id={id} /> : <Choose />;
}
