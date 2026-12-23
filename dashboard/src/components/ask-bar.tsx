"use client";

import { useQuery } from "@tanstack/react-query";
import { AppWindow, ArrowRight, BrainCircuit, FileText, Laptop, Search, ShieldAlert } from "lucide-react";
import Link from "next/link";
import { usePathname, useRouter } from "next/navigation";
import { useEffect, useMemo, useRef, useState, type KeyboardEvent } from "react";
import { api, type AnalystAnswer, type Device, type SecurityEvent } from "@/lib/api";
import { find, reply, type Hit, type Known } from "@/lib/ask";
import { situation } from "@/lib/facts";
import { useActions, useDetection, useDevices, useMe, useNow, useOpenEvents } from "@/lib/hooks";
import { deviceName, isComputer, useLinks, useProcesses, useRecentChanges } from "@/lib/scope";
import { placeHref } from "@/lib/space";
import { useAnalyst, useAsk } from "./analyst";
import { Button, cx, ErrorNote } from "./ui";

const ICON: Record<Hit["kind"], typeof Laptop> = { Device: Laptop, Program: AppWindow, "Security event": ShieldAlert, Page: FileText };
const EXAMPLES = ["Is everything okay?", "What changed today?", "What is talking to the internet?", "What uses the most memory?"];
const NO_DEVICES: Device[] = [], NO_EVENTS: SecurityEvent[] = [];
const ROW = "flex min-h-11 w-full items-center gap-3 px-4 py-2 text-left hover:bg-raised focus-visible:bg-raised focus-visible:outline-offset-[-2px]";

/** What the bar can answer from. Loaded only while it is open. */
function useKnown(pages: Known["pages"]): Known | null {
  const devices = useDevices(), detection = useDetection(), actions = useActions(), newest = useOpenEvents(), now = useNow();
  const active = useMemo(() => devices.data?.filter((d) => d.status === "active") ?? NO_DEVICES, [devices.data]);
  const events = newest.data?.items ?? NO_EVENTS;
  const computers = useMemo(() => active.filter(isComputer), [active]);
  const links = useLinks(computers, events), processes = useProcesses(computers), changes = useRecentChanges(computers, true);
  if (!devices.data) return null;
  return {
    now, pages, events, devices: active, names: new Map(active.map((d) => [d.id, deviceName(d)])), rows: detection.data?.coverage ?? [],
    situation: situation(active, detection.data, actions.data), actions: actions.data,
    programs: links.map((l) => ({ device: l.device, list: l.programs })),
    processes: computers.map((device, n) => ({ device, list: processes[n]?.data?.items ?? null })),
    changes: computers.map((device, n) => ({ device, list: changes[n]?.data?.items ?? null })),
  };
}

/** A question that needs the language model. It runs on this computer and only reads. */
function Analyst({ question, known, close, go }: { question: string; known: Known; close: () => void; go: (href: string) => void }) {
  const analyst = useAnalyst(), me = useMe();
  const [asked, setAsked] = useState<number | null>(null);
  const ask = useAsk(() => undefined);
  const answers = useQuery({
    queryKey: ["analyst", "answers", "bar"], enabled: asked !== null, queryFn: () => api<AnalystAnswer[]>("/analyst/answers"),
    refetchInterval: (q) => (q.state.data?.some((a) => a.state === "running") ? 3_000 : 60_000),
  });
  const a = answers.data?.find((x) => x.id === asked);
  // The first device that a statement really cites, so the button leads to what the answer is about.
  const cited = new Set([...(a?.result?.summary?.evidence ?? []), ...(a?.result?.statements.flatMap((s) => s.evidence) ?? [])]);
  const device = known.devices.find((d) => d.id === a?.records.find((r) => cited.has(r.id) && r.device_id)?.device_id);
  if (me.data?.role !== "owner" || !analyst.data) return null;
  const ready = analyst.data.state === "ready";
  return (
    <div className="border-t border-line px-4 py-3">
      {asked === null ? (
        <>
          <p className="flex gap-2 text-sm text-soft"><BrainCircuit size={16} className="mt-0.5 shrink-0 text-intel" aria-hidden />
            {ready ? "The AI on this computer can read your records and answer in its own words. It can take a few minutes, and it can be wrong."
              : <span>Open questions need the AI analyst, which is not set up. <Link href="/m/analyst" onClick={close} className="text-accent underline underline-offset-4">Set it up</Link></span>}
          </p>
          {ready && <Button className="mt-3" busy={ask.isPending} onClick={() => ask.mutate({ subject: "question", question }, { onSuccess: (x) => setAsked(x.id) })}>Ask the AI: “{question.length > 40 ? `${question.slice(0, 39)}…` : question}”</Button>}
          <div className="mt-2"><ErrorNote error={ask.error} /></div>
        </>
      ) : (
        <div className="space-y-2">
          <p role="status" className="text-sm text-soft">{!a || a.state === "running" ? (a?.writing ? "The AI is writing the answer…" : "The AI is reading your records… You can close this. The answer stays on the AI Analyst page.") : a.state === "done" ? "Written by AI. It can be wrong." : "The AI did not finish."}</p>
          {a?.state === "failed" && <p className="text-warn">{a.problem}</p>}
          {a?.records.some((r) => r.odd) && <p className="text-sm text-warn">A name in the records reads like an order to an AI. Trust the records, not this answer.</p>}
          {a?.result?.summary && <p className="break-words">{a.result.summary.text}</p>}
          {a?.result && !a.result.summary && <p>{a.result.statements[0]?.text ?? "The records do not hold an answer to this."}</p>}
          <ErrorNote error={answers.error} />
          <div className="flex flex-wrap gap-2">
            {device && <Button onClick={() => go(placeHref({ device: device.id }))}>Fly to {deviceName(device)}</Button>}
            <Button kind="quiet" onClick={() => go("/m/analyst")}>See the records behind it</Button>
          </div>
        </div>
      )}
    </div>
  );
}

function Bar({ pages, close, go }: { pages: Known["pages"]; close: () => void; go: (href: string) => void }) {
  const [text, setText] = useState("");
  const known = useKnown(pages);
  const box = useRef<HTMLDivElement>(null);
  const answer = known && reply(text, known), hits = known ? find(text, known) : [];
  // Up and down move through the results, Enter in the field takes the first one.
  const keys = (e: KeyboardEvent) => {
    if (e.key !== "ArrowDown" && e.key !== "ArrowUp") return;
    const all = [...(box.current?.querySelectorAll<HTMLElement>("input, [data-row]") ?? [])];
    const next = all[(all.indexOf(document.activeElement as HTMLElement) + (e.key === "ArrowDown" ? 1 : -1) + all.length) % all.length];
    e.preventDefault();
    next?.focus();
  };
  const first = answer?.href ?? hits[0]?.href;
  return (
    <div ref={box} onKeyDown={keys}>
      <form onSubmit={(e) => { e.preventDefault(); if (first) go(first); }} className="flex items-center gap-3 border-b border-line px-4">
        <Search size={18} className="shrink-0 text-accent" aria-hidden />
        <input autoFocus value={text} onChange={(e) => setText(e.target.value)} aria-label="Ask or find" placeholder="Ask a question, or type a name" autoComplete="off" maxLength={500}
          className="min-h-14 min-w-0 flex-1 bg-transparent text-base text-ink outline-none placeholder:text-faint" />
        <Button kind="quiet" className="-mr-3 px-3" onClick={close}>Close</Button>
      </form>
      <div className="max-h-[min(32rem,70dvh)] overflow-y-auto">
        {!known && <p role="status" className="px-4 py-4 text-soft">Loading your devices…</p>}
        {known && !text.trim() && (
          <ul aria-label="Examples" className="py-2">
            {EXAMPLES.map((q) => <li key={q}><button type="button" data-row className={cx(ROW, "text-soft")} onClick={() => { setText(q); box.current?.querySelector("input")?.focus(); }}>{q}</button></li>)}
          </ul>
        )}
        {answer && (
          <section aria-label="Answer" className="px-4 py-4">
            <p aria-live="polite" className="text-base">{answer.text}</p>
            {answer.lines.length > 0 && <ul className="mt-2 space-y-1 text-sm text-soft">{answer.lines.map((l) => <li key={l} className="break-words">{l}</li>)}</ul>}
            <div className="mt-3 flex flex-wrap items-center gap-x-4 gap-y-2">
              {answer.href && <Button kind="primary" data-row onClick={() => go(answer.href!)}>{answer.go} <ArrowRight size={16} aria-hidden /></Button>}
              <span className="text-sm text-faint">From what your devices last reported. No AI.</span>
            </div>
          </section>
        )}
        {hits.length > 0 && (
          <ul aria-label="Found" className={cx("py-2", answer && "border-t border-line")}>
            {hits.map((h) => {
              const Icon = ICON[h.kind];
              return (
                <li key={h.id}>
                  <button type="button" data-row className={ROW} onClick={() => go(h.href)}>
                    <Icon size={17} className="shrink-0 text-faint" aria-hidden />
                    <span className="min-w-0 flex-1 truncate">{h.title}</span>
                    <span className="max-w-[45%] shrink-0 truncate text-sm text-faint">{h.detail}</span>
                  </button>
                </li>
              );
            })}
          </ul>
        )}
        {known && text.trim().length >= 3 && !answer && hits.length === 0 && <p role="status" className="px-4 py-4 text-soft">Nothing here has that name, and it is not a question I can answer from fixed rules.</p>}
        {known && text.trim().length >= 3 && <Analyst key={text.trim()} question={text.trim()} known={known} close={close} go={go} />}
      </div>
    </div>
  );
}

/** Opens anywhere with Ctrl and K, or with a slash. */
export function AskBar({ pages }: { pages: Known["pages"] }) {
  const [open, setOpen] = useState(false);
  const dialog = useRef<HTMLDialogElement>(null);
  const router = useRouter(), path = usePathname();
  useEffect(() => {
    const key = (e: globalThis.KeyboardEvent) => {
      const typing = e.target instanceof HTMLElement && e.target.closest("input, textarea, select, [contenteditable]");
      const wanted = (e.key.toLowerCase() === "k" && (e.ctrlKey || e.metaKey)) || (e.key === "/" && !typing && !e.ctrlKey && !e.metaKey && !e.altKey);
      if (!wanted || document.querySelector("dialog[open]")) return;
      e.preventDefault();
      setOpen(true);
    };
    window.addEventListener("keydown", key);
    return () => window.removeEventListener("keydown", key);
  }, []);
  useEffect(() => {
    const el = dialog.current;
    if (open && el && !el.open) el.showModal();
  }, [open]);
  const close = () => dialog.current?.close();
  const go = (href: string) => {
    close();
    // On the same page only the place changes, so nothing has to be loaded and the camera can fly.
    if (path === "/" && (href === "/" || href.startsWith("/?"))) window.history.pushState(null, "", href);
    else router.push(href);
  };
  return (
    <>
      <button type="button" onClick={() => setOpen(true)} aria-keyshortcuts="Control+K"
        className="flex min-h-10 min-w-0 items-center gap-3 rounded-md border border-line bg-panel px-3 text-sm text-soft transition-colors hover:border-accent hover:text-ink lg:w-full lg:max-w-md">
        <Search size={16} className="shrink-0 text-accent" aria-hidden /><span className="truncate">Ask<span className="hidden sm:inline"> or find anything</span></span>
        <kbd className="ml-auto hidden font-mono text-xs text-faint lg:block">Ctrl K</kbd>
      </button>
      {open && (
        <dialog ref={dialog} aria-label="Ask or find anything" onClose={() => setOpen(false)} onClick={(e) => { if (e.target === dialog.current) close(); }}
          className="mx-auto mt-[10dvh] w-[min(42rem,calc(100vw-2rem))] border border-line bg-panel p-0 text-ink shadow-[0_16px_48px_rgb(0_0_0/0.5)]">
          <Bar pages={pages} close={close} go={go} />
        </dialog>
      )}
    </>
  );
}
