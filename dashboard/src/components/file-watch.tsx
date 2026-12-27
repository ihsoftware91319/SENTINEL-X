"use client";

import { FolderCheck, FolderX, TriangleAlert } from "lucide-react";
import Link from "next/link";
import type { Device } from "@/lib/api";
import { ago, dateTime, watchReport } from "@/lib/facts";
import { useNow, useOpenEvents } from "@/lib/hooks";
import { cx, Empty, Panel } from "./ui";

export const Command = ({ children }: { children: string }) => <code className="rounded bg-raised px-1.5 py-0.5 font-mono text-sm break-words text-ink">.venv/Scripts/sentinel-agent {children}</code>;

function Computer({ d, now }: { d: Device; now: number }) {
  const w = watchReport(d), title = `Files on ${d.name}`;
  if (!w) return <Panel title={title} flush><Empty title="The agent is too old for this">Update SENTINEL X on this computer to version 0.10.0 or newer.</Empty></Panel>;
  const silent = d.presence !== "online", problems = w.watched.filter((r) => r.problem);
  const [text, tone, Icon] = !w.on ? ["No folder is watched for ransomware", "text-warn", FolderX] as const
    : silent ? ["Not known, this computer is not reporting", "text-faint", FolderX] as const
    : !w.lookedAt ? ["Starting to watch", "text-faint", FolderCheck] as const
    : problems.length ? ["Watching, but not everything", "text-warn", TriangleAlert] as const
    : ["Watching", "text-ok", FolderCheck] as const;
  return (
    <Panel title={title}>
      <p className="flex items-start gap-3 font-display text-xl font-semibold"><Icon size={22} className={cx("mt-1 shrink-0", tone)} aria-hidden />{text}</p>
      {!w.on && (
        <div className="mt-3 max-w-[70ch] space-y-3 text-soft">
          <p>You choose on the computer itself. In Git Bash, in the project folder, this watches your Desktop, Documents and Pictures:</p>
          <p><Command>watch on</Command></p>
        </div>
      )}
      {w.watched.length > 0 && (
        <ul aria-label={title} className="mt-4">
          {w.watched.map((r) => (
            <li key={r.label} className="grid gap-x-6 gap-y-1 border-t border-line py-2.5 first:border-t-0 sm:grid-cols-[minmax(0,1fr)_auto]">
              <span>{r.label}<span className="block text-sm text-faint">{r.unchanging ? "Every change is reported" : "Watched for files being made unreadable"}</span></span>
              <span className={cx("text-sm tabular-nums sm:text-right", r.problem ? "text-warn" : "text-soft")}>
                {r.files !== null && `${r.files.toLocaleString()} ${r.files === 1 ? "file" : "files"}`}
                {r.problem ? <span className="block">This {r.problem}</span> : r.files === null && "Not counted yet"}
              </span>
            </li>
          ))}
        </ul>
      )}
      <p className="mt-3 text-sm text-faint">
        {w.watched.length > 0 && w.lookedAt ? `Numbers are from ${ago(w.checkedAt, now).toLowerCase()} and are sent about once an hour. Warnings come at once. ` : ""}
        File and folder names stay on that computer. To see them there: <Command>watch</Command>
      </p>
    </Panel>
  );
}

export function FileWatch({ devices }: { devices: Device[] }) {
  const now = useNow();
  const open = useOpenEvents();
  const computers = devices.filter((d) => d.platform !== "android");
  const found = (open.data?.items ?? []).filter((e) => e.rule.startsWith("files."));
  if (computers.length === 0) return <Panel title="Your computers" flush><Empty title="No computer is enrolled">Enroll one in the Device Manager.</Empty></Panel>;
  return (
    <div className="space-y-5">
      {found.length > 0 && (
        <Panel title={`To review (${found.length})`} flush action={<Link href="/m/threats" className="text-sm text-accent underline underline-offset-4">Review in the Threat Center</Link>}>
          <ul>
            {found.map((e) => (
              <li key={e.id} className="border-t border-line px-4 py-3 first:border-t-0 sm:px-5">
                <p className="flex items-start gap-2 font-medium"><TriangleAlert size={16} className={cx("mt-1 shrink-0", e.level === "unusual" ? "text-warn" : "text-bad")} aria-hidden />{e.title}</p>
                <p className="mt-1 max-w-[75ch] text-sm text-soft">{computers.find((d) => d.id === e.device_id)?.name ?? "Another computer"}, {dateTime(e.last_at)}. {e.action}</p>
              </li>
            ))}
          </ul>
        </Panel>
      )}
      {computers.map((d) => <Computer key={d.id} d={d} now={now} />)}
      <p className="max-w-[75ch] text-sm text-faint">
        This warns after the first files are damaged. It does not stop the program, and it cannot bring files back, so keep a copy of important files on a drive that is not plugged in all the time.
        Windows can also block unknown programs from changing your folders: Windows Security, Virus and threat protection, Manage ransomware protection.
      </p>
    </div>
  );
}
