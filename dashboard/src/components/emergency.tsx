"use client";

import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { TriangleAlert, Unplug } from "lucide-react";
import Link from "next/link";
import type { ReactNode } from "react";
import { api, type Device, type Session } from "@/lib/api";
import { cannotManage } from "@/lib/facts";
import { useActions, useMe } from "@/lib/hooks";
import { ActionList, Ask } from "./actions";
import { Button, Empty, ErrorNote, Loading, Panel } from "./ui";

const LINK = "text-accent underline underline-offset-4";

function Step({ n, title, children, action }: { n: number; title: string; children: ReactNode; action?: ReactNode }) {
  return (
    <li className="flex flex-wrap items-start justify-between gap-3 border-t border-line px-4 py-4 first:border-t-0 sm:px-5">
      <div className="flex min-w-0 flex-1 basis-72 gap-3">
        <span className="text-lg text-accent tabular-nums" aria-hidden>{n}</span>
        <div className="min-w-0"><h3 className="font-medium">{title}</h3><div className="max-w-[65ch] text-soft">{children}</div></div>
      </div>
      {action}
    </li>
  );
}

function Others({ owner }: { owner: boolean }) {
  const client = useQueryClient();
  const sessions = useQuery({ queryKey: ["sessions"], queryFn: () => api<Session[]>("/auth/sessions") });
  const end = useMutation({ mutationFn: () => api("/auth/sessions", "DELETE"), onSettled: () => client.invalidateQueries({ queryKey: ["sessions"] }) });
  const others = sessions.data?.filter((s) => !s.current).length;
  return (
    <Step n={2} title="Sign out every other browser" action={owner && Boolean(others) && <Button busy={end.isPending} onClick={() => end.mutate()}>Sign out {others === 1 ? "the other one" : `the other ${others}`}</Button>}>
      <p>{others === undefined ? "Not known yet." : others === 0 ? "Only this browser is signed in." : `${others} other ${others === 1 ? "browser is" : "browsers are"} signed in to SENTINEL X.`} If someone may know your password, <Link href="/settings" className={LINK}>change it</Link> as well.</p>
      <ErrorNote error={end.error ?? sessions.error} />
    </Step>
  );
}

export function Emergency({ devices }: { devices: Device[] }) {
  const me = useMe(), actions = useActions();
  const owner = me.data?.role === "owner";
  const computers = devices.filter((d) => d.platform === "windows");
  const is = (kind: string) => kind === "cut_internet";
  const cut = actions.data?.blocks.filter((a) => is(a.kind)) ?? [];
  const waiting = actions.data?.waiting.filter((a) => is(a.kind) || cut.some((c) => c.id === a.target.action)) ?? [];
  if (actions.isPending) return <Loading />;
  if (!actions.data) return <ErrorNote error={actions.error} />;
  return (
    <div className="space-y-5">
      {cut.length > 0 && (
        <Panel title="Cut off right now" flush><ActionList items={cut} devices={devices} owner={owner} /></Panel>
      )}
      {waiting.length > 0 && <Panel title="Under way" flush><ActionList items={waiting} devices={devices} owner={owner} /></Panel>}
      <Panel title="In this order" flush>
        <ol>
          <Step n={1} title="Cut the computer off the internet">
            <p>Whoever is inside loses the connection, and nothing more can be sent out. Your home network keeps working, so you can still use SENTINEL X. You approve it with your password and can undo it at any time.</p>
            {computers.length === 0 && <p className="mt-2">No Windows computer is enrolled. For anything else, turn off its Wi-Fi.</p>}
            <ul className="mt-3 space-y-3">
              {computers.map((d) => {
                const why = cannotManage(d) ?? (!(d.capabilities.find((c) => c.key === "firewall.manage")?.data.actions as unknown[]).includes("cut_internet") ? "Update the agent on this computer first." : null);
                return (
                  <li key={d.id} className="flex flex-wrap items-center gap-x-4 gap-y-2 text-ink">
                    {why ? <p className="flex gap-2"><TriangleAlert size={16} className="mt-1 shrink-0 text-warn" aria-hidden /><span><span className="font-medium">{d.name}:</span> {why} Until then, turn off its Wi-Fi or unplug the cable.</span></p>
                      : owner && <Ask device={d} change={{ kind: "cut_internet" }}><Unplug size={16} aria-hidden />Cut off {d.name}</Ask>}
                  </li>
                );
              })}
            </ul>
          </Step>
          <Others owner={owner} />
          <Step n={3} title="Unplug backup drives">
            <p>Ransomware also reaches drives that are plugged in. If files keep turning unreadable, switch the computer off. SENTINEL X cannot do either for you.</p>
          </Step>
          <Step n={4} title="Keep the evidence before you clean up">
            <p>Save what was recorded as a signed file in <Link href="/m/forensics" className={LINK}>Digital Forensics</Link>, and look at the event in <Link href="/m/threats" className={LINK}>Threat Center</Link>.</p>
          </Step>
          <Step n={5} title="A device is lost or stolen">
            <p>Take away its access in <Link href="/manager" className={LINK}>Device Manager</Link>. It can then send nothing and read nothing here. Lock or erase a phone with Google&apos;s <a href="https://www.google.com/android/find" target="_blank" rel="noreferrer" className={LINK}>Find Hub</a>, since SENTINEL X cannot erase devices.</p>
          </Step>
        </ol>
      </Panel>
      {cut.length === 0 && waiting.length === 0 && <Panel title="Back to normal" flush><Empty title="No computer is cut off">A computer you cut off is listed here, with an Undo button.</Empty></Panel>}
      <p className="max-w-[75ch] px-4 text-sm text-faint sm:px-5">If this page cannot be reached any more, open Git Bash as administrator on the computer and run <code>sentinel-agent remove-blocks</code>. It removes every rule that SENTINEL X made and needs no internet.</p>
    </div>
  );
}
