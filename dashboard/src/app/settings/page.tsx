"use client";

import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import Link from "next/link";
import { useRef, useState, type FormEvent } from "react";
import { SecondStepPanel } from "@/components/second-step";
import { SoundToggle } from "@/components/sound";
import { Button, Dialog, ErrorNote, Field, Loading, PageHeader, Panel } from "@/components/ui";
import { api, type HistoryState, type Session, type SystemInfo } from "@/lib/api";
import { ago, bytes } from "@/lib/facts";
import { useMe, useNow } from "@/lib/hooks";

function Password() {
  const client = useQueryClient();
  const form = useRef<HTMLFormElement>(null);
  const [mismatch, setMismatch] = useState(false);
  const change = useMutation({
    mutationFn: (body: Record<string, string>) => api("/auth/password", "POST", body),
    onSuccess: () => {
      form.current?.reset();
      void client.invalidateQueries({ queryKey: ["sessions"] });
    },
  });
  const submit = (e: FormEvent<HTMLFormElement>) => {
    e.preventDefault();
    const { repeat, ...body } = Object.fromEntries(new FormData(e.currentTarget)) as Record<string, string>;
    setMismatch(repeat !== body.new_password);
    if (repeat === body.new_password) change.mutate(body);
  };
  return (
    <Panel title="Password">
      <form ref={form} onSubmit={submit} className="max-w-sm space-y-4">
        <Field label="Current password" name="current_password" type="password" required autoComplete="current-password" />
        <Field label="New password" name="new_password" type="password" required minLength={12} autoComplete="new-password" hint="At least 12 characters. Other sessions will be signed out." />
        <Field label="Repeat new password" name="repeat" type="password" required autoComplete="new-password" />
        {mismatch ? <p role="alert" className="text-sm text-bad">The new passwords do not match.</p> : <ErrorNote error={change.error} />}
        {change.isSuccess && !mismatch && <p role="status" className="text-sm text-ok">Password changed. Other sessions were signed out.</p>}
        <Button type="submit" busy={change.isPending}>Change password</Button>
      </form>
    </Panel>
  );
}

function Sessions() {
  const now = useNow();
  const client = useQueryClient();
  const sessions = useQuery({ queryKey: ["sessions"], queryFn: () => api<Session[]>("/auth/sessions") });
  const end = useMutation({
    mutationFn: (id: string) => api(`/auth/sessions/${id}`, "DELETE"),
    onSettled: () => client.invalidateQueries({ queryKey: ["sessions"] }),
  });
  return (
    <Panel title="Signed-in sessions" flush>
      {sessions.isPending && <Loading />}
      <ul>
        {sessions.data?.map((s) => (
          <li key={s.id} className="flex flex-wrap items-center justify-between gap-3 border-t border-line px-4 py-3 first:border-t-0 sm:px-5">
            <div className="min-w-0 flex-1 basis-48">
              <p className="truncate" title={s.user_agent}>{s.user_agent || "Unknown browser"}</p>
              <p className="text-sm text-faint">{s.ip}, active {ago(s.last_seen_at, now).toLowerCase()}</p>
            </div>
            {s.current ? <span className="text-sm text-soft">This session</span> : <Button busy={end.isPending} onClick={() => end.mutate(s.id)}>End session</Button>}
          </li>
        ))}
      </ul>
      {(sessions.error || end.error) && <div className="p-5"><ErrorNote error={sessions.error ?? end.error} /></div>}
    </Panel>
  );
}

function History() {
  const now = useNow(), client = useQueryClient(), me = useMe();
  const [asking, setAsking] = useState(false);
  const history = useQuery({ queryKey: ["connection-history", "state"], queryFn: () => api<HistoryState>("/connection-history") });
  const done = () => { setAsking(false); void client.invalidateQueries({ queryKey: ["connection-history"] }); };
  const turn = useMutation({ mutationFn: (enabled: boolean) => api("/connection-history", "PUT", { enabled }), onSuccess: done });
  const remove = useMutation({ mutationFn: () => api("/connection-history", "DELETE"), onSuccess: done });
  const h = history.data;
  return (
    <Panel title="Connection history">
      {!h ? (history.error ? <ErrorNote error={history.error} /> : <Loading />) : (
        <>
          <p>{h.enabled ? "On" : "Off"}. {h.entries === 0 ? "Nothing is stored." : `${h.entries} ${h.entries === 1 ? "connection" : "connections"} stored, the oldest from ${ago(h.oldest_at, now).toLowerCase()}.`}</p>
          <p className="mt-2 max-w-[70ch] text-soft">This is what the slider in the Command Center shows. For each computer it holds a program&apos;s name, the address it was connected to, and from when to when. It stays on this computer and is deleted after {h.kept_days} {h.kept_days === 1 ? "day" : "days"}.</p>
          {me.data?.role === "owner" && (
            <div className="mt-4 flex flex-wrap gap-2">
              <Button busy={turn.isPending} onClick={() => turn.mutate(!h.enabled)}>{h.enabled ? "Stop keeping it" : "Keep it"}</Button>
              {h.entries > 0 && <Button kind="danger" onClick={() => setAsking(true)}>Delete the history</Button>}
            </div>
          )}
          <div className="mt-2"><ErrorNote error={turn.error} /></div>
        </>
      )}
      {asking && (
        <Dialog title="Delete the connection history?" onClose={() => setAsking(false)}>
          <p className="text-soft">The slider then starts again from now. This cannot be undone. Security events stay.</p>
          <div className="mt-3"><ErrorNote error={remove.error} /></div>
          <div className="mt-4 flex flex-wrap gap-2"><Button kind="danger" busy={remove.isPending} onClick={() => remove.mutate()}>Delete it</Button><Button kind="quiet" onClick={() => setAsking(false)}>Cancel</Button></div>
        </Dialog>
      )}
    </Panel>
  );
}

export default function SettingsPage() {
  const system = useQuery({ queryKey: ["system"], queryFn: () => api<SystemInfo>("/system") });
  const s = system.data;
  const rows: [string, string][] = s ? [
    ["Version", s.version], ["Address", s.listen], ["Encrypted connections (TLS)", s.tls ? "On" : "Off, this computer only"],
    ["Phones on your home network", s.phone_address ?? (s.phone_problem ? `Cannot connect: ${s.phone_problem}` : "Off")],
    ["Database", `${s.database}${s.database_bytes === null ? "" : `, ${bytes(s.database_bytes)}`}`], ["Data folder", s.data_dir],
    ["Devices report every", `${s.heartbeat_interval_seconds} seconds`], ["Readings kept for", `${s.heartbeat_retention_days} days`], ["Changes kept for", `${s.change_retention_days} days`],
    ["Sign out after", `${s.session_idle_minutes} idle minutes or ${s.session_absolute_hours} hours`],
  ] : [];
  return (
    <>
      <PageHeader title="Settings" />
      <div className="grid items-start gap-5 xl:grid-cols-2">
        <div className="min-w-0 space-y-5"><Password /><SecondStepPanel /></div>
        <div className="min-w-0 space-y-5">
          <Sessions />
          <History />
          <Panel title="Sounds">
            <p className="mb-4 max-w-[70ch] text-soft">Two soft notes when something new needs you, while the dashboard is open in this browser. Off unless you turn them on. A browser allows them only after you have clicked on the page.</p>
            <SoundToggle />
          </Panel>
          <Panel title="System">
            {system.isPending && <Loading />}
            <ErrorNote error={system.error} />
            <dl>
              {rows.map(([k, v]) => (
                <div key={k} className="flex justify-between gap-6 border-b border-line py-2 first:pt-0"><dt className="text-soft">{k}</dt><dd className="min-w-0 text-right break-words">{v}</dd></div>
              ))}
            </dl>
            <p className="mt-3 text-sm text-faint">These are set with environment variables when the backend starts. See docs/INSTALLATION.md.</p>
            <Link href="/audit" className="mt-3 inline-block text-accent hover:underline">Open the audit log</Link>
          </Panel>
        </div>
      </div>
    </>
  );
}
