"use client";

import { useInfiniteQuery, useMutation, useQueryClient } from "@tanstack/react-query";
import Link from "next/link";
import { useState, type FormEvent } from "react";
import { api, type Device, type Incident, type IncidentPage } from "@/lib/api";
import { ago, dateTime, describeSubject, EVIDENCE_TEXT } from "@/lib/facts";
import { useNow } from "@/lib/hooks";
import { Explain } from "./analyst";
import { LEVEL, STATE } from "./threats";
import { Button, Empty, ErrorNote, Field, Loading, Panel } from "./ui";

function IncidentRow({ i, device, owner, now }: { i: Incident; device: string; owner: boolean; now: number }) {
  const client = useQueryClient();
  const refresh = () => client.invalidateQueries({ queryKey: ["events"] });
  const act = useMutation({
    mutationFn: ([path, body]: [string, unknown?]) => api(`/incidents/${i.id}/${path}`, "POST", body),
    onSuccess: refresh,
  });
  const note = (e: FormEvent<HTMLFormElement>) => {
    e.preventDefault();
    const form = e.currentTarget;
    act.mutate(["notes", { text: new FormData(form).get("text") }], { onSuccess: () => form.reset() });
  };
  const [level, tone, Icon] = LEVEL[i.level];
  // What happened and what the owner wrote, in the order it happened.
  const timeline = [
    ...i.events.map((e) => ({ at: e.first_at, key: `e${e.id}`, body: <>{e.title} <span className="text-sm text-faint">{EVIDENCE_TEXT[e.evidence]}. {STATE[e.state]}.</span></> })),
    ...i.notes.map((n) => ({ at: n.at, key: `n${n.id}`, body: <><span className="text-sm text-faint">Note by {n.author}:</span> <span className="whitespace-pre-wrap">{n.text}</span></> })),
  ].sort((a, b) => Date.parse(a.at) - Date.parse(b.at));
  return (
    <li className="border-t border-line px-4 py-4 first:border-t-0 sm:px-5">
      <div className="flex gap-3">
        <Icon size={18} className={`mt-1 shrink-0 ${tone}`} aria-hidden />
        <div className="min-w-0 flex-1">
          <h3 className="font-medium break-words">{i.title}</h3>
          <p className="text-sm text-faint">{level} on {device}. Opened <time dateTime={i.opened_at} title={dateTime(i.opened_at)}>{ago(i.opened_at, now).toLowerCase()}</time>.</p>
          <p className="mt-2 max-w-[70ch] break-words text-soft">
            {i.origin === "owner" && "You started this incident. "}
            {i.shared.length > 0 ? `These events are together because they share ${i.shared.map(describeSubject).join(", ")}. That is a sign they are related, not proof.` : i.origin === "rule" ? "These events were linked through one that has expired." : ""}
          </p>
          <ol className="mt-3 border-l border-edge pl-4" aria-label="Timeline">
            {timeline.map((t) => (
              <li key={t.key} className="py-2 break-words">
                <time dateTime={t.at} className="block text-sm text-faint tabular-nums">{dateTime(t.at)}</time>{t.body}
              </li>
            ))}
          </ol>
          {owner && (
            <>
              <form onSubmit={note} className="mt-3 flex max-w-xl flex-wrap items-end gap-3">
                <div className="min-w-0 flex-1 basis-56"><Field label="Add a note" name="text" required maxLength={2000} autoComplete="off" /></div>
                <Button type="submit" busy={act.isPending}>Add</Button>
              </form>
              <div className="mt-3 flex flex-wrap gap-2">
                {i.open ? (
                  <>
                    <Button busy={act.isPending} aria-label={`Close as dealt with: ${i.title}`} onClick={() => act.mutate(["close", { state: "resolved" }])}>Close, I dealt with it</Button>
                    <Button busy={act.isPending} aria-label={`Close as expected: ${i.title}`} onClick={() => act.mutate(["close", { state: "expected" }])}>Close, this is expected</Button>
                  </>
                ) : <Button busy={act.isPending} aria-label={`Open again: ${i.title}`} onClick={() => act.mutate(["reopen"])}>Open again</Button>}
                <Explain subject={{ subject: "incident", subject_id: i.id }} title={i.title} />
              </div>
            </>
          )}
          <p className="mt-2 text-sm"><Link href={`/investigate?id=${i.id}`} aria-label={`Open the workspace: ${i.title}`} className="text-accent underline underline-offset-4">Open the workspace</Link></p>
          <ErrorNote error={act.error} />
        </div>
      </div>
    </li>
  );
}

export function Incidents({ devices, owner }: { devices: Device[]; owner: boolean }) {
  const now = useNow();
  const [closed, setClosed] = useState(false);
  const query = useInfiniteQuery({
    // Under "events", because every change to an event can change an incident.
    queryKey: ["events", "incidents", closed],
    queryFn: ({ pageParam }) => api<IncidentPage>(`/incidents?closed=${closed}${pageParam ? `&before=${pageParam}` : ""}`),
    initialPageParam: 0,
    getNextPageParam: (last) => last.next_before,
    refetchInterval: 60_000,
  });
  const rows = query.data?.pages.flatMap((p) => p.items) ?? [];
  return (
    <Panel title={closed ? "Closed incidents" : "Open incidents"} flush action={<Button kind="quiet" onClick={() => setClosed(!closed)}>{closed ? "Show open" : "Show closed"}</Button>}>
      {query.isPending ? <Loading /> : !query.data ? <div className="p-5"><ErrorNote error={query.error} /></div>
        : rows.length === 0 ? <Empty title={closed ? "No closed incidents" : "No open incidents"}>An incident joins events that are about the same file, address or account, when at least one is suspicious. You can also follow a single event as an incident to keep notes on it.</Empty>
        : <ul>{rows.map((i) => <IncidentRow key={i.id} i={i} owner={owner} now={now} device={devices.find((d) => d.id === i.device_id)?.name ?? "a removed device"} />)}</ul>}
      {query.hasNextPage && <div className="border-t border-line p-4"><Button busy={query.isFetchingNextPage} onClick={() => void query.fetchNextPage()}>Show older</Button></div>}
    </Panel>
  );
}
