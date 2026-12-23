"use client";

import { useMutation, useQueryClient } from "@tanstack/react-query";
import { Ban, CheckCircle2, CircleDashed, CircleHelp, Clock, TriangleAlert, XCircle } from "lucide-react";
import { useEffect, useState, type FormEvent, type ReactNode } from "react";
import { api, type Action, type ActionChange, type Device } from "@/lib/api";
import { ACTION_TEXT, ago, dateTime, ongoing } from "@/lib/facts";
import { useActions, useNow } from "@/lib/hooks";
import { Button, Dialog, ErrorNote, Field } from "./ui";

const ICON: Record<Action["state"], [tone: string, icon: typeof Clock]> = {
  waiting: ["text-accent", Clock], approved: ["text-accent", Clock], sent: ["text-accent", Clock],
  done: ["text-ok", CheckCircle2], failed: ["text-bad", XCircle], declined: ["text-faint", Ban],
  undone: ["text-faint", CircleDashed], expired: ["text-faint", CircleDashed], unconfirmed: ["text-warn", CircleHelp],
};

/** Shows exactly what would change. Only this form, with the password, can approve. */
function Decide({ action, device, onClose }: { action: Action; device: Device | undefined; onClose: () => void }) {
  const client = useQueryClient();
  const run = useMutation({
    mutationFn: ([verdict, body]: [string, unknown?]) => api(`/actions/${action.id}/${verdict}`, "POST", body),
    onSuccess: async () => {
      await client.invalidateQueries({ queryKey: ["actions"] });
      onClose();
    },
  });
  const approve = (e: FormEvent<HTMLFormElement>) => {
    e.preventDefault();
    run.mutate(["approve", { password: String(new FormData(e.currentTarget).get("password")) }]);
  };
  return (
    <Dialog title={`${action.title}?`} onClose={onClose}>
      <form onSubmit={approve} className="space-y-4">
        <div>
          <p className="font-medium">What changes on {device?.name ?? "the computer"}</p>
          <ul className="mt-1 list-disc space-y-1 pl-5 text-soft">{action.effects.map((t) => <li key={t} className="break-words">{t}</li>)}</ul>
        </div>
        {action.reason && <p className="break-words text-soft"><span className="font-medium text-ink">Why this came up:</span> {action.reason}</p>}
        {device && device.presence !== "online" && <p className="flex gap-2 text-sm text-warn"><TriangleAlert size={15} className="mt-1 shrink-0" aria-hidden />This computer is not reporting. An approval is only valid for one hour.</p>}
        <Field label="Your password" name="password" type="password" autoComplete="current-password" required hint="Needed for every change, so that nobody else can approve one." />
        <ErrorNote error={run.error} />
        <div className="flex flex-wrap gap-2">
          <Button kind="primary" type="submit" busy={run.isPending}>Approve</Button>
          <Button busy={run.isPending} onClick={() => run.mutate(["decline"])}>Decline</Button>
        </div>
      </form>
    </Dialog>
  );
}

/**
 * Writes down a request and opens it for a decision. Closing the dialog leaves it waiting. A change
 * that already waits is opened again, and one that is being made or in place says so instead.
 */
export function Ask({ device, change, eventId, children }: { device: Device; change: ActionChange; eventId?: number; children: ReactNode }) {
  const client = useQueryClient();
  const [action, setAction] = useState<Action | null>(null);
  const current = ongoing(useActions().data, device.id, change);
  const ask = useMutation({
    mutationFn: () => api<Action>("/actions", "POST", { device_id: device.id, change, event_id: eventId ?? null }),
    onSuccess: (a) => {
      setAction(a);
      void client.invalidateQueries({ queryKey: ["actions"] });
    },
    // Refused because of a change this page did not know about yet.
    onError: () => client.invalidateQueries({ queryKey: ["actions"] }),
  });
  // A refusal is about the moment of the click. Once the state of the change is known, that counts.
  const { reset } = ask;
  const outdated = current !== undefined && ask.isError;
  useEffect(() => { if (outdated) reset(); }, [outdated, reset]);
  return (
    <span className="inline-flex flex-wrap items-center gap-x-3 gap-y-1">
      <Button busy={ask.isPending} disabled={current !== undefined && current.state !== "waiting"} onClick={() => (current ? setAction(current) : ask.mutate())}>{children}</Button>
      {current && !action && <span role="status" className="text-sm text-soft">{current.state === "done" ? "Already blocked by SENTINEL X" : ACTION_TEXT[current.state]}.</span>}
      {!current && <ErrorNote error={ask.error} />}
      {action && <Decide action={action} device={device} onClose={() => setAction(null)} />}
    </span>
  );
}

function Row({ a, device, owner, now }: { a: Action; device: Device | undefined; owner: boolean; now: number }) {
  const client = useQueryClient();
  const [deciding, setDeciding] = useState<Action | null>(null);
  const undo = useMutation({
    mutationFn: () => api<Action>(`/actions/${a.id}/undo`, "POST"),
    onSuccess: (made) => {
      setDeciding(made);
      void client.invalidateQueries({ queryKey: ["actions"] });
    },
  });
  const gone = a.present === false;
  const [tone, Icon] = gone ? (["text-warn", TriangleAlert] as const) : ICON[a.state];
  const at = a.finished_at ?? a.decided_at ?? a.requested_at;
  return (
    <li className="border-t border-line px-4 py-4 first:border-t-0 sm:px-5">
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div className="flex min-w-0 flex-1 basis-64 gap-3">
          <Icon size={18} className={`mt-1 shrink-0 ${tone}`} aria-hidden />
          <div className="min-w-0">
            <h3 className="font-medium break-words">{a.title}</h3>
            <p className="text-sm text-faint">
              {device?.name ?? "A removed device"}. {gone ? "Someone removed or changed the rules in Windows, so this block may no longer work" : a.present ? "In place, seen in Windows' own list" : ACTION_TEXT[a.state]}. <time dateTime={at} title={dateTime(at)}>{ago(at, now)}</time>.
            </p>
            {(a.state === "waiting" || a.state === "approved") && a.reason && <p className="mt-1 max-w-[70ch] break-words text-soft">{a.origin === "policy" ? "Suggested by a policy: " : "From an event: "}{a.reason}</p>}
            {a.result && <p className="mt-1 max-w-[70ch] break-words text-soft">{a.result}</p>}
            <ErrorNote error={undo.error} />
          </div>
        </div>
        {owner && a.state === "waiting" && <Button kind="primary" aria-label={`Review: ${a.title}`} onClick={() => setDeciding(a)}>Review</Button>}
        {owner && a.can_undo && <Button busy={undo.isPending} aria-label={`Undo: ${a.title}`} onClick={() => undo.mutate()}>Undo</Button>}
      </div>
      {deciding && <Decide action={deciding} device={device} onClose={() => setDeciding(null)} />}
    </li>
  );
}

export function ActionList({ items, devices, owner }: { items: Action[]; devices: Device[]; owner: boolean }) {
  const now = useNow();
  return <ul>{items.map((a) => <Row key={a.id} a={a} owner={owner} now={now} device={devices.find((d) => d.id === a.device_id)} />)}</ul>;
}
