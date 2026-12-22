"use client";

import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { api, type Device, type Policy } from "@/lib/api";
import { useActions, useMe } from "@/lib/hooks";
import { ActionList } from "./actions";
import { Button, Empty, ErrorNote, Loading, Panel } from "./ui";

const FIXED = [
  "Every change to a computer needs your password, each time. No policy, rule or AI can approve one.",
  "Only the changes listed under Firewall exist. There is no way to send a command.",
  "Parts of Windows, Microsoft Defender, your home network and SENTINEL X itself cannot be blocked.",
  "An approval is for one change on one computer and is valid for one hour.",
];

function Policies({ owner }: { owner: boolean }) {
  const client = useQueryClient();
  const query = useQuery({ queryKey: ["policies"], queryFn: () => api<Policy[]>("/policies") });
  const set = useMutation({
    mutationFn: (p: Policy) => api(`/policies/${p.id}`, "PUT", { enabled: !p.enabled }),
    onSuccess: () => client.invalidateQueries({ queryKey: ["policies"] }),
  });
  return (
    <Panel title="Policies" flush>
      {query.isPending && <Loading />}
      {(query.error || set.error) && <div className="p-5"><ErrorNote error={query.error ?? set.error} /></div>}
      <ul>
        {query.data?.map((p) => (
          <li key={p.id} className="flex flex-wrap items-start justify-between gap-3 border-t border-line px-4 py-4 first:border-t-0 sm:px-5">
            <div className="min-w-0 flex-1 basis-64">
              <h3 className="font-medium">{p.name}</h3>
              <p className="max-w-[65ch] text-soft">{p.about} It then waits for your decision.</p>
              <p className="mt-1 text-sm text-faint">{p.enabled ? "On" : "Off"}</p>
            </div>
            {owner && <Button busy={set.isPending} aria-label={`Turn ${p.enabled ? "off" : "on"}: ${p.name}`} onClick={() => set.mutate(p)}>Turn {p.enabled ? "off" : "on"}</Button>}
          </li>
        ))}
      </ul>
      <div className="border-t border-line px-4 py-4 sm:px-5">
        <h3 className="font-medium">Always true, whatever you set</h3>
        <ul className="mt-1 max-w-[75ch] list-disc space-y-1 pl-5 text-soft">{FIXED.map((t) => <li key={t}>{t}</li>)}</ul>
      </div>
    </Panel>
  );
}

export function AutomationCenter({ devices }: { devices: Device[] }) {
  const me = useMe();
  const actions = useActions();
  if (actions.isPending) return <Loading />;
  if (!actions.data) return <ErrorNote error={actions.error} />;
  const owner = me.data?.role === "owner";
  const { waiting, blocks, history } = actions.data;
  const list = (items: typeof waiting) => <ActionList items={items} devices={devices} owner={owner} />;
  return (
    <div className="space-y-5">
      <Panel title="Waiting for your decision" flush>
        {waiting.length > 0 ? list(waiting) : <Empty title="Nothing is waiting">Changes you ask for, and those a policy suggests, wait here until you approve or decline them.</Empty>}
      </Panel>
      {blocks.length > 0 && <Panel title="Blocks in place" flush>{list(blocks)}</Panel>}
      <Policies owner={owner} />
      {history.length > 0 && <Panel title="Earlier" flush>{list(history)}</Panel>}
    </div>
  );
}
