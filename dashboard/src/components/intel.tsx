"use client";

import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { CheckCircle2, CircleDashed, Info, ShieldX, TriangleAlert } from "lucide-react";
import { useState, type FormEvent } from "react";
import { api, type IntelAnswer, type IntelCheck, type IntelService } from "@/lib/api";
import { ago, EVIDENCE_TEXT } from "@/lib/facts";
import { useNow } from "@/lib/hooks";
import { Button, ErrorNote, Field, Loading, Panel } from "./ui";

const VERDICT: Record<IntelAnswer["verdict"], [name: string, tone: string, icon: typeof Info]> = {
  listed: ["Listed as malicious", "text-bad", ShieldX],
  mentioned: ["Mentioned", "text-warn", Info],
  // Not green: a missing entry does not make an address safe.
  not_listed: ["Not listed", "text-faint", CircleDashed],
};

export function Answers({ items, now }: { items: IntelAnswer[]; now: number }) {
  if (items.length === 0) return null;
  return (
    <div className="mt-3">
      <p className="font-medium">What threat databases say <span className="font-normal text-faint">({EVIDENCE_TEXT[items[0]!.evidence]})</span></p>
      <ul>
        {items.map((a) => {
          const [name, tone, Icon] = VERDICT[a.verdict];
          return (
            <li key={`${a.address} ${a.service}`} className="flex gap-2 border-b border-line py-2">
              <Icon size={15} className={`mt-1 shrink-0 ${tone}`} aria-hidden />
              <p className="min-w-0 break-words"><span className="tabular-nums">{a.address}</span>, {a.service}: {name}. <span className="text-soft">{a.summary}</span> <span className="text-faint">Asked {ago(a.checked_at, now).toLowerCase()}.</span></p>
            </li>
          );
        })}
      </ul>
    </div>
  );
}

function Service({ s, owner, now }: { s: IntelService; owner: boolean; now: number }) {
  const client = useQueryClient();
  const [editing, setEditing] = useState(false);
  const [every, setEvery] = useState(s.every_address);
  const refresh = () => client.invalidateQueries({ queryKey: ["intel"] });
  const save = useMutation({
    mutationFn: (key: string) => api(`/intel/${s.id}`, "PUT", { every_address: every, ...(key ? { key } : {}) }),
    onSuccess: () => { setEditing(false); return refresh(); },
  });
  const off = useMutation({
    mutationFn: () => api(`/intel/${s.id}`, "DELETE"),
    onSuccess: () => { setEditing(false); setEvery(false); return refresh(); },
  });
  const submit = (e: FormEvent<HTMLFormElement>) => {
    e.preventDefault();
    save.mutate(String(new FormData(e.currentTarget).get("key") ?? "").trim());
  };
  const Icon = !s.enabled ? CircleDashed : s.problem ? TriangleAlert : CheckCircle2;
  const paused = s.paused_until !== null && Date.parse(s.paused_until) > now;
  return (
    <li className="border-t border-line px-4 py-4 first:border-t-0 sm:px-5">
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div className="min-w-0 flex-1 basis-64">
          <h3 className="font-medium">{s.name}</h3>
          <p className="max-w-[65ch] text-soft">{s.about}</p>
          <p className="mt-1 flex gap-2 text-sm text-soft">
            <Icon size={15} className={`mt-1 shrink-0 ${!s.enabled ? "text-faint" : s.problem ? "text-warn" : "text-ok"}`} aria-hidden />
            <span>
              {!s.enabled ? "Off. Nothing is sent." : `On for ${s.every_address ? "every internet address your computers connect to" : "addresses in security events only"}. ${s.used_today} of ${s.daily_limit.toLocaleString()} lookups used today.`}
              {s.problem && ` ${s.problem}`}{s.problem && paused && ` Trying again after ${new Date(s.paused_until!).toLocaleTimeString(undefined, { timeStyle: "short" })}.`}
            </span>
          </p>
        </div>
        {owner && !editing && <Button aria-label={`${s.enabled ? "Change" : "Turn on"} ${s.name}`} onClick={() => { setEvery(s.every_address); setEditing(true); }}>{s.enabled ? "Change" : "Turn on"}</Button>}
      </div>
      {editing && (
        <form onSubmit={submit} className="mt-4 max-w-lg space-y-4">
          <p className="text-sm text-soft">Create a free account and key at <a href={s.key_url} target="_blank" rel="noreferrer" className="text-accent underline underline-offset-4">{new URL(s.key_url).host}</a>, then paste the key here. Keep it private.</p>
          <Field label={`${s.name} key`} name="key" type="password" autoComplete="off" required={!s.enabled} hint={s.enabled ? "Leave empty to keep the saved key." : "It is tried once, then stored encrypted on this computer."} />
          <fieldset>
            <legend className="mb-1.5 text-sm font-medium">Which addresses to send</legend>
            {([[false, "Only addresses in security events", "Sends little, so it can miss a bad address no rule noticed."],
              [true, "Every internet address my computers connect to", `Finds more, but ${s.name} can see much of where you go online.`]] as const).map(([value, label, hint]) => (
              <label key={label} className="flex min-h-10 cursor-pointer gap-3 py-1.5">
                <input type="radio" name="scope" checked={every === value} onChange={() => setEvery(value)} className="mt-1.5 size-4 shrink-0 accent-accent" />
                <span>{label}<span className="block text-sm text-faint">{hint}</span></span>
              </label>
            ))}
          </fieldset>
          <ErrorNote error={save.error ?? off.error} />
          <div className="flex flex-wrap gap-2">
            <Button kind="primary" type="submit" busy={save.isPending}>Save</Button>
            <Button kind="quiet" onClick={() => { setEditing(false); save.reset(); }}>Cancel</Button>
            {s.enabled && <Button kind="danger" busy={off.isPending} onClick={() => off.mutate()}>Turn off and delete the key</Button>}
          </div>
        </form>
      )}
    </li>
  );
}

function Check({ now }: { now: number }) {
  const check = useMutation({ mutationFn: (address: string) => api<IntelCheck>("/intel/check", "POST", { address }) });
  const submit = (e: FormEvent<HTMLFormElement>) => {
    e.preventDefault();
    check.mutate(String(new FormData(e.currentTarget).get("address") ?? ""));
  };
  return (
    <div className="border-t border-line px-4 py-4 sm:px-5">
      <form onSubmit={submit} className="flex max-w-lg flex-wrap items-end gap-3">
        <div className="min-w-0 flex-1 basis-56"><Field label="Check an address" name="address" required autoComplete="off" placeholder="8.8.8.8" /></div>
        <Button type="submit" busy={check.isPending}>Check</Button>
      </form>
      <div className="mt-3 text-sm" aria-live="polite">
        <ErrorNote error={check.error} />
        {check.data && <Answers items={check.data.answers} now={now} />}
        {check.data?.problems.map((p) => <p key={p} className="mt-2 text-warn">{p}</p>)}
        {check.data && check.data.answers.length === 0 && check.data.problems.length === 0 && <p className="text-soft">The databases you turned on cannot check this kind of address.</p>}
      </div>
    </div>
  );
}

export function ThreatDatabases({ owner }: { owner: boolean }) {
  const now = useNow();
  const services = useQuery({ queryKey: ["intel"], queryFn: () => api<IntelService[]>("/intel"), refetchInterval: 60_000 });
  return (
    <Panel title="Threat databases" flush>
      <div className="border-b border-line px-4 py-3 text-sm text-soft sm:px-5"><p className="max-w-[75ch]">Optional services on the internet that know addresses used in attacks. Each one stays off until you add your own key. Only the address is sent, never the computer, program or account. Answers are kept for 7 days.</p></div>
      {services.isPending ? <Loading /> : !services.data ? <div className="p-5"><ErrorNote error={services.error} /></div> : (
        <>
          <ul>{services.data.map((s) => <Service key={s.id} s={s} owner={owner} now={now} />)}</ul>
          {owner && services.data.some((s) => s.enabled) && <Check now={now} />}
        </>
      )}
    </Panel>
  );
}
