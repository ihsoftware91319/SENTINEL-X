"use client";

import type { AuditEntry } from "@/lib/api";
import { ago, dateTime, describeAudit } from "@/lib/facts";
import { useNow } from "@/lib/hooks";
import { cx } from "./ui";

export function AuditList({ items }: { items: AuditEntry[] }) {
  const now = useNow();
  return (
    <ol>
      {items.map((e) => (
        <li key={e.seq} className="flex items-baseline justify-between gap-4 border-t border-line px-4 py-2.5 first:border-t-0 sm:px-5">
          <div className="min-w-0">
            <p className={cx("break-words", e.outcome === "denied" && "text-warn")}>{describeAudit(e)}</p>
            <p className="truncate text-sm text-faint">{e.actor_label}{e.ip ? ` from ${e.ip}` : ""}</p>
          </div>
          <time dateTime={e.at} title={dateTime(e.at)} className="shrink-0 text-sm text-faint tabular-nums">{ago(e.at, now)}</time>
        </li>
      ))}
    </ol>
  );
}
