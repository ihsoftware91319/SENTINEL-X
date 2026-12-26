"use client";

import { useMutation } from "@tanstack/react-query";
import { CheckCircle2, CircleHelp, FileSearch, TriangleAlert } from "lucide-react";
import { useRef } from "react";
import { api, type FileCheck as Answer } from "@/lib/api";
import { dateTime } from "@/lib/facts";
import { fingerprint } from "@/lib/files";
import { Button, ErrorNote } from "./ui";

const KIND = { report: "report", evidence: "evidence file" };

/** Tells whether a saved report or evidence file is still exactly as it was written. */
export function FileCheck() {
  const input = useRef<HTMLInputElement>(null);
  const check = useMutation({ mutationFn: async (file: File) => api<Answer>("/files/check", "POST", { sha256: await fingerprint(file) }) });
  const a = check.data;
  return (
    <div>
      <input ref={input} type="file" accept=".html,.json" aria-label="Saved file" className="sr-only" tabIndex={-1}
        onChange={(e) => { const file = e.target.files?.[0]; if (file) check.mutate(file); e.target.value = ""; }} />
      <Button busy={check.isPending} onClick={() => input.current?.click()}><FileSearch size={16} aria-hidden /> Check a saved file</Button>
      <div role="status" className="mt-3 max-w-[60ch] text-sm">
        {a && (!a.log_intact ? <p className="flex gap-2 text-bad"><TriangleAlert size={16} className="mt-0.5 shrink-0" aria-hidden /> The audit log was altered, so it cannot vouch for a file.</p>
          : a.known ? <p className="flex gap-2"><CheckCircle2 size={16} className="mt-0.5 shrink-0 text-ok" aria-hidden /> Unchanged. This {KIND[a.kind!]} was saved here on {dateTime(a.made_at!)}, and covers {dateTime(a.start!)} to {dateTime(a.end!)}.</p>
          : <p className="flex gap-2"><CircleHelp size={16} className="mt-0.5 shrink-0 text-warn" aria-hidden /> Not known. This file was changed after it was saved, or it was not saved from this dashboard. A report that a computer wrote by itself is not known here either.</p>)}
        <ErrorNote error={check.error} />
      </div>
    </div>
  );
}
