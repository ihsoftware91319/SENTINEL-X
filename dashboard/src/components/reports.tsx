"use client";

import { keepPreviousData, useMutation, useQuery } from "@tanstack/react-query";
import { Download, Printer } from "lucide-react";
import Link from "next/link";
import { useRef, useState } from "react";
import { api, type Device, type SavedFile } from "@/lib/api";
import { save } from "@/lib/files";
import { useMe, useNow } from "@/lib/hooks";
import { deviceName } from "@/lib/scope";
import { DAYS } from "@/lib/wake";
import { FileCheck } from "./file-check";
import { Answer, canAsk, useAnalyst, useAnswers, useAsk } from "./analyst";
import { Button, cx, ErrorNote, Loading, Panel } from "./ui";

/** The same period in the words of an AI. The report above holds the facts and no AI. */
function Written({ days, owner }: { days: number; owner: boolean }) {
  const analyst = useAnalyst(), answers = useAnswers(50), ask = useAsk(() => undefined);
  const covered = days > 7 ? 30 : 7;
  const rows = (answers.data ?? []).filter((a) => a.subject === "report"), busy = answers.data?.some((a) => a.state === "running") ?? false;
  const now = useNow(busy ? 1_000 : 10_000);
  return (
    <Panel title="Written by the AI" flush>
      <div className="px-4 sm:px-5">
        <p className="max-w-[70ch] text-soft">The AI reads the counts and the most serious records of the last {covered} days, compares them with the {covered} days before, and writes it up. It can be wrong, so every sentence leads to its records.</p>
        {analyst.data && !canAsk(analyst.data) ? <p className="mt-2 text-soft">{analyst.data.problem} <Link href="/m/analyst" className="text-accent underline underline-offset-4">Set it up</Link></p>
          : owner && <div className="mt-3"><Button busy={ask.isPending} disabled={busy} onClick={() => ask.mutate({ subject: "report", subject_id: covered })}>Write about the last {covered} days</Button></div>}
        <div className="mt-2"><ErrorNote error={ask.error} /></div>
        {ask.dialog}
      </div>
      <ul>{rows.map((a) => <Answer key={a.id} a={a} owner={owner} now={now} analyst={analyst.data} />)}</ul>
    </Panel>
  );
}

/** The report is one file. What is shown here is that file, so saving and printing give exactly this. */
export function Reports({ devices }: { devices: Device[] }) {
  const me = useMe(), owner = me.data?.role === "owner";
  const [days, setDays] = useState<number>(7), [device, setDevice] = useState<string | null>(null), [height, setHeight] = useState(900);
  const paper = useRef<HTMLIFrameElement>(null);
  const report = useQuery({
    queryKey: ["report", days, device], placeholderData: keepPreviousData, staleTime: 60_000,
    queryFn: () => api<{ html: string }>(`/report?days=${days}${device ? `&device_id=${device}` : ""}`),
  });
  const saving = useMutation({
    mutationFn: () => api<SavedFile>("/report", "POST", { days, device_id: device }),
    onSuccess: (f) => save(f.name, f.content, "text/html"),
  });
  const chip = (on: boolean) => cx("px-4", on && "bg-accent! text-accent-ink!");
  const fit = () => { const page = paper.current?.contentDocument?.documentElement; if (page) setHeight(page.scrollHeight); };
  return (
    <div>
      <div className="flex flex-wrap items-center gap-x-8 gap-y-3 px-4 sm:px-5">
        <div role="group" aria-label="Period" className="flex flex-wrap gap-2">
          {DAYS.map(([d, label]) => <Button key={d} aria-pressed={days === d} className={chip(days === d)} onClick={() => setDays(d)}>{label}</Button>)}
        </div>
        {devices.length > 1 && (
          <div role="group" aria-label="Device" className="flex flex-wrap gap-2">
            <Button aria-pressed={device === null} className={chip(device === null)} onClick={() => setDevice(null)}>All devices</Button>
            {devices.map((d) => <Button key={d.id} aria-pressed={device === d.id} className={chip(device === d.id)} onClick={() => setDevice(d.id)}>{deviceName(d)}</Button>)}
          </div>
        )}
      </div>
      {!report.data ? (report.isPending ? <Loading label="Writing the report" /> : <div className="p-5"><ErrorNote error={report.error} /></div>) : (
        <>
          <div className="mt-6 flex flex-wrap items-center gap-2 px-4 sm:px-5">
            {owner && <Button kind="primary" className="min-h-12" busy={saving.isPending} onClick={() => saving.mutate()}><Download size={17} aria-hidden /> Save the report</Button>}
            <Button className="min-h-12" onClick={() => paper.current?.contentWindow?.print()}><Printer size={17} aria-hidden /> Print or save as PDF</Button>
            {report.isFetching && <span role="status" className="text-sm text-soft">Writing it anew…</span>}
          </div>
          <div className="mt-2 px-4 sm:px-5"><ErrorNote error={saving.error ?? report.error} /></div>
          {/* No scripts can run in it. The page may only measure and print it. */}
          <iframe ref={paper} title="Security report" srcDoc={report.data.html} sandbox="allow-same-origin allow-modals" onLoad={() => { fit(); const page = paper.current?.contentDocument; if (page?.body) new ResizeObserver(fit).observe(page.body); }}
            style={{ height }} className={cx("mx-auto mt-6 block w-full max-w-[72rem] rounded-lg shadow-[0_30px_90px_rgb(0_0_0/0.45)] transition-opacity", report.isPlaceholderData && "opacity-50")} />
        </>
      )}
      <Written days={days} owner={owner} />
      <div className="mt-8 grid gap-x-12 gap-y-6 px-4 sm:px-5 lg:grid-cols-2">
        {owner && (
          <div>
            <h2 className="mb-2 text-lg font-medium">Is a saved report still the same?</h2>
            <p className="mb-4 max-w-[60ch] text-soft">When you save a report, its fingerprint goes into the audit log. Choose the file later, and you see whether a single letter was changed. The file stays in your browser.</p>
            <FileCheck />
          </div>
        )}
        <div>
          <h2 className="mb-2 text-lg font-medium">Without this dashboard</h2>
          <p className="max-w-[60ch] text-soft">A computer can write its own report, even when SENTINEL X is not running here. In Git Bash, in the project folder:</p>
          <code className="mt-3 block w-fit max-w-full overflow-x-auto rounded-md bg-panel px-4 py-3 font-mono text-sm">.venv/Scripts/sentinel-agent report</code>
        </div>
      </div>
    </div>
  );
}
