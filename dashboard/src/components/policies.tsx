"use client";

import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useState, type FormEvent } from "react";
import { api, type Policy } from "@/lib/api";
import { useMe } from "@/lib/hooks";
import { Button, Dialog, ErrorNote, Field, Loading, Panel } from "./ui";

const FIXED = [
  "Only the changes listed under Firewall and Emergency exist. There is no way to send a command.",
  "The AI can never approve a change, and it cannot ask for one.",
  "Parts of Windows, Microsoft Defender, your home network and SENTINEL X itself cannot be blocked.",
  "An approval is for one change on one computer and is valid for one hour.",
];

function TurnOn({ policy, onClose }: { policy: Policy; onClose: () => void }) {
  const client = useQueryClient();
  const on = useMutation({
    mutationFn: (password: string) => api(`/policies/${policy.id}`, "PUT", { enabled: true, password }),
    onSuccess: async () => { await client.invalidateQueries({ queryKey: ["policies"] }); onClose(); },
  });
  const submit = (e: FormEvent<HTMLFormElement>) => { e.preventDefault(); on.mutate(String(new FormData(e.currentTarget).get("password"))); };
  return (
    <Dialog title={`${policy.name}?`} onClose={onClose}>
      <form onSubmit={submit} className="space-y-4">
        <p className="text-soft">{policy.about}</p>
        <p>From then on, this one kind of change is made without asking you. Everything else still waits for your decision.</p>
        <Field label="Your password" name="password" type="password" autoComplete="current-password" required />
        <ErrorNote error={on.error} />
        <div className="flex flex-wrap gap-2"><Button kind="primary" type="submit" busy={on.isPending}>Turn on</Button><Button kind="quiet" onClick={onClose}>Cancel</Button></div>
      </form>
    </Dialog>
  );
}

export function PolicyEditor() {
  const client = useQueryClient(), me = useMe();
  const owner = me.data?.role === "owner";
  const [asking, setAsking] = useState<Policy | null>(null);
  const query = useQuery({ queryKey: ["policies"], queryFn: () => api<Policy[]>("/policies") });
  const set = useMutation({
    mutationFn: (p: Policy) => api(`/policies/${p.id}`, "PUT", { enabled: !p.enabled }),
    onSuccess: () => client.invalidateQueries({ queryKey: ["policies"] }),
  });
  const list = (items: Policy[]) => (
    <ul>
      {items.map((p) => (
        <li key={p.id} className="flex flex-wrap items-start justify-between gap-3 border-t border-line px-4 py-4 first:border-t-0 sm:px-5">
          <div className="min-w-0 flex-1 basis-64">
            <h3 className="font-medium">{p.name}</h3>
            <p className="max-w-[65ch] text-soft">{p.about}{!p.automatic && " It then waits for your decision."}</p>
            <p className={`mt-1 text-sm ${p.enabled && p.automatic ? "text-warn" : "text-faint"}`}>{p.enabled ? "On" : "Off"}</p>
          </div>
          {owner && <Button busy={set.isPending} aria-label={`Turn ${p.enabled ? "off" : "on"}: ${p.name}`} onClick={() => (p.automatic && !p.enabled ? setAsking(p) : set.mutate(p))}>Turn {p.enabled ? "off" : "on"}</Button>}
        </li>
      ))}
    </ul>
  );
  if (query.isPending) return <Loading />;
  if (!query.data) return <ErrorNote error={query.error} />;
  return (
    <div className="space-y-5">
      <ErrorNote error={set.error} />
      <Panel title="Prepare a change, and ask me" flush>{list(query.data.filter((p) => !p.automatic))}</Panel>
      <Panel title="Make a change without asking" flush>{list(query.data.filter((p) => p.automatic))}</Panel>
      <Panel title="Always true, whatever you set">
        <ul className="max-w-[75ch] list-disc space-y-1 pl-5 text-soft">{FIXED.map((t) => <li key={t}>{t}</li>)}</ul>
      </Panel>
      {asking && <TurnOn policy={asking} onClose={() => setAsking(null)} />}
    </div>
  );
}
