"use client";

import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { BrainCircuit, CheckCircle2, CircleDashed, CircleHelp, TriangleAlert } from "lucide-react";
import Link from "next/link";
import { useRouter } from "next/navigation";
import { useRef, useState, useSyncExternalStore, type FormEvent, type ReactNode } from "react";
import { api, type Analyst, type AnalystAnswer, type AnalystPreview, type AnalystRecord, type AnalystSubject, type OnlineAI, type SavedFile } from "@/lib/api";
import { ago, bytes, dateTime, duration, recordSource } from "@/lib/facts";
import { save as saveFile } from "@/lib/files";
import { useMe, useNow } from "@/lib/hooks";
import { Command } from "./enroll-dialog";
import { Button, Dialog, Empty, ErrorNote, Field, Loading, Panel } from "./ui";

// The choice is about this computer's speed, so it stays in this browser.
const MODEL = "sentinel-analyst-model";
// Saved in place of a model's name. Ollama's names always hold a tag, so it cannot be one.
const ONLINE = "online";
const listeners = new Set<() => void>();
const saved = () => { try { return localStorage.getItem(MODEL); } catch { return null; } };
const save = (name: string) => { try { localStorage.setItem(MODEL, name); } catch { /* Then the suggested model is used. */ } listeners.forEach((f) => f()); };
const subscribe = (f: () => void) => { listeners.add(f); return () => { listeners.delete(f); }; };

export const useAnalyst = () => useQuery({ queryKey: ["analyst", "state"], queryFn: () => api<Analyst>("/analyst"), refetchInterval: 15_000 });

export const useAnswers = (limit: number) => useQuery({
  queryKey: ["analyst", "answers", limit], queryFn: () => api<AnalystAnswer[]>(`/analyst/answers?limit=${limit}`),
  refetchInterval: (q) => (q.state.data?.some((a) => a.state === "running") ? 5_000 : 60_000),
});

/** Whether there is any AI to ask: the one on this computer, or the online one the owner turned on. */
export const canAsk = (a: Analyst) => a.state === "ready" || a.online.enabled;

/** Which AI gets the next question: a model of this computer, or the online one. */
const choose = (a: Analyst, chosen: string | null) =>
  a.online.enabled && (chosen === ONLINE || a.state !== "ready") ? ONLINE : a.models.find((m) => m.name === chosen)?.name ?? a.default_model ?? "";

const useChoice = () => useSyncExternalStore(subscribe, saved, () => null);

/** Shows what would leave this computer. Only the button here sends it. */
function Preview({ preview, onClose, onSent }: { preview: AnalystPreview; onClose: () => void; onSent: (a: AnalystAnswer) => void }) {
  const send = useMutation({ mutationFn: () => api<AnalystAnswer>(`/analyst/previews/${preview.token}/send`, "POST"), onSuccess: onSent });
  const n = preview.records.length;
  return (
    <Dialog title={`Send this to ${preview.sent_to}?`} onClose={onClose}>
      <p>Nothing has been sent yet. {preview.sent_to} will get {preview.question ? "your question and " : ""}the {n === 1 ? "record" : `${n} records`} below over the internet.</p>
      <p className="mt-2 text-sm text-soft">
        {preview.replaced > 0 ? `${preview.replaced === 1 ? "One private name was" : `${preview.replaced} private names were`} replaced, for example by user-A or computer-A. Your answer will show the real ones.` : "No private names were found in it."} Program names, file names and internet addresses stay. If you see something private, choose Cancel.
      </p>
      {preview.question && <p className="mt-3 break-words"><span className="font-medium">Question:</span> {preview.question}</p>}
      <div role="region" aria-label="Records to send" tabIndex={0} className="mt-3 max-h-[38dvh] overflow-y-auto rounded-md border border-line bg-base px-3">
        <Records records={preview.records} prefix="preview-" />
        <details className="border-t border-line py-2">
          <summary className="min-h-8 w-fit text-sm text-accent">The complete text that is sent</summary>
          <pre className="mt-2 text-xs break-words whitespace-pre-wrap text-soft">{preview.body}</pre>
        </details>
      </div>
      <div className="mt-3"><ErrorNote error={send.error} /></div>
      <div className="mt-3 flex flex-wrap gap-2">
        <Button kind="primary" busy={send.isPending} onClick={() => send.mutate()}>Send to {preview.sent_to}</Button>
        <Button kind="quiet" onClick={onClose}>Cancel</Button>
      </div>
    </Dialog>
  );
}

/** Asks the chosen AI. Render `dialog`: for the online AI, nothing is sent before it is confirmed there. */
export function useAsk(onAsked: (a: AnalystAnswer) => void) {
  const client = useQueryClient();
  const [preview, setPreview] = useState<AnalystPreview | null>(null);
  const asked = async (a: AnalystAnswer) => {
    setPreview(null);
    await client.invalidateQueries({ queryKey: ["analyst", "answers"] });
    onAsked(a);
  };
  const ask = useMutation({
    mutationFn: async (subject: AnalystSubject) => {
      const model = choose(await api<Analyst>("/analyst"), saved());
      if (model === ONLINE) return setPreview(await api<AnalystPreview>("/analyst/previews", "POST", subject));
      return asked(await api<AnalystAnswer>("/analyst/answers", "POST", model ? { ...subject, model } : subject));
    },
  });
  const dialog = preview && <Preview key={preview.token} preview={preview} onClose={() => setPreview(null)} onSent={asked} />;
  return { mutate: ask.mutate, isPending: ask.isPending, error: ask.error, dialog };
}

/** Asks for an explanation from another page, then goes to where it appears. */
export function Explain({ subject, title }: { subject: AnalystSubject; title: string }) {
  const router = useRouter();
  const ask = useAsk(() => router.push("/m/analyst"));
  return (
    <>
      <Button kind="quiet" busy={ask.isPending} aria-label={`Explain with AI: ${title}`} onClick={() => ask.mutate(subject)}><BrainCircuit size={16} className="text-intel" aria-hidden /> Explain with AI</Button>
      {ask.dialog}
      {ask.error && <div className="basis-full"><ErrorNote error={ask.error} /><Link href="/m/analyst" className="text-sm text-accent underline underline-offset-4">Open the AI Analyst</Link></div>}
    </>
  );
}

function Setup({ analyst }: { analyst: Analyst }) {
  return (
    <Panel title="Set up the private AI on this computer">
      <p className="max-w-[70ch]">{analyst.problem} With Ollama, nothing leaves this computer and it works without internet, but it is slower. Everything else in SENTINEL X works without it.</p>
      <ol className="mt-4 max-w-[70ch] list-decimal space-y-4 pl-5">
        {analyst.state === "not_running" && <li>Install Ollama from <a href="https://ollama.com/download" target="_blank" rel="noreferrer" className="text-accent underline underline-offset-4">ollama.com/download</a>, or start it if you have it. It is free, and runs language models on your own computer.</li>}
        <li>Download the model, once. It takes about 3.5 GB of disk space.<div className="mt-2"><Command text={`ollama pull ${analyst.suggested}`} /></div></li>
        <li>Come back here. This page notices it by itself.</li>
      </ol>
      <p className="mt-4 max-w-[70ch] text-sm text-soft">If the computer becomes too slow, <span className="font-mono">{analyst.smaller}</span> needs about half the memory, but makes more mistakes.</p>
      {analyst.remote_models > 0 && <Remote n={analyst.remote_models} />}
    </Panel>
  );
}

/** The optional AI on the internet: off until the owner saves a key. */
function Online({ online, owner }: { online: OnlineAI; owner: boolean }) {
  const client = useQueryClient();
  const [editing, setEditing] = useState(false);
  const done = () => { setEditing(false); return client.invalidateQueries({ queryKey: ["analyst", "state"] }); };
  const on = useMutation({ mutationFn: (key: string) => api("/analyst/online", "PUT", { key }), onSuccess: () => { save(ONLINE); return done(); } });
  const off = useMutation({ mutationFn: () => api("/analyst/online", "DELETE"), onSuccess: () => { save(""); return done(); } });
  const submit = (e: FormEvent<HTMLFormElement>) => {
    e.preventDefault();
    on.mutate(String(new FormData(e.currentTarget).get("key") ?? "").trim());
  };
  const Icon = !online.enabled ? CircleDashed : online.problem ? TriangleAlert : CheckCircle2;
  return (
    <Panel title="Online AI">
      <p className="max-w-[70ch]">{online.name} runs a larger AI on its own computers. It answers in seconds and does not slow this computer down, but the records for each question leave it.</p>
      <p className="mt-3 flex gap-2 text-sm text-soft">
        <Icon size={15} className={`mt-1 shrink-0 ${!online.enabled ? "text-faint" : online.problem ? "text-warn" : "text-ok"}`} aria-hidden />
        <span>{online.enabled ? "On. You see what will be sent before each question, and nothing goes before you agree." : "Off. Nothing is sent."} {online.problem}</span>
      </p>
      <ul className="mt-3 max-w-[70ch] list-disc space-y-1 pl-5 text-sm text-soft">
        <li>Account names, device names, home network addresses, e-mail addresses and passwords in commands are replaced before sending.</li>
        <li>{online.name}&apos;s terms say it does not train AI on what you send. It can keep requests for up to 30 days to look into errors or misuse.</li>
        <li>Its free plan allows roughly 40 questions a day, and about one a minute.</li>
      </ul>
      {owner && !editing && (
        <div className="mt-4 flex flex-wrap gap-2">
          <Button kind={online.enabled ? "secondary" : "primary"} onClick={() => { on.reset(); off.reset(); setEditing(true); }}>{online.enabled ? "Change the key" : "Turn on online AI"}</Button>
          {online.enabled && <Button kind="danger" busy={off.isPending} onClick={() => off.mutate()}>Turn off and delete the key</Button>}
        </div>
      )}
      {editing && (
        <form onSubmit={submit} className="mt-4 max-w-lg space-y-4">
          <p className="text-sm text-soft">Create a free account and a key at <a href={online.key_url} target="_blank" rel="noreferrer" className="text-accent underline underline-offset-4">{new URL(online.key_url).host}</a>, then paste the key here. Keep it private, and show it to nobody.</p>
          <Field label={`${online.name} key`} name="key" type="password" autoComplete="off" required hint="It is tried once without sending any records, then stored encrypted on this computer." />
          <div className="flex flex-wrap gap-2">
            <Button kind="primary" type="submit" busy={on.isPending}>Save</Button>
            <Button kind="quiet" onClick={() => setEditing(false)}>Cancel</Button>
          </div>
        </form>
      )}
      <div className="mt-3"><ErrorNote error={on.error ?? off.error} /></div>
    </Panel>
  );
}

const Remote = ({ n }: { n: number }) => (
  <p className="mt-3 max-w-[70ch] text-sm text-soft">{n === 1 ? "One model in Ollama is" : `${n} models in Ollama are`} not used, because {n === 1 ? "it runs" : "they run"} on Ollama&apos;s servers and your records would leave this computer.</p>
);

/** Only two models were tried with these records and questions. Any other may be slow or wrong. */
function Untested({ analyst, model }: { analyst: Analyst; model: string }) {
  if ([analyst.suggested, analyst.smaller].includes(model)) return null;
  const there = analyst.models.some((m) => m.name === analyst.suggested);
  return (
    <div className="mt-3">
      <Note><span className="break-all font-mono">{model}</span> was not tested with SENTINEL X. It may be slow, or explain things wrongly. {there ? <>Choose <span className="font-mono">{analyst.suggested}</span> under Model instead.</> : "The tested model is a download of about 3.5 GB:"}</Note>
      {!there && <div className="mt-2"><Command text={`ollama pull ${analyst.suggested}`} /></div>}
    </div>
  );
}

const EXAMPLES = ["What needs my attention?", "What changed on my devices recently?", "What could not be checked?"];

function Ask({ analyst, busy }: { analyst: Analyst; busy: boolean }) {
  const form = useRef<HTMLFormElement>(null);
  const ask = useAsk(() => form.current?.reset());
  const model = choose(analyst, useChoice()), online = model === ONLINE;
  const submit = (e: FormEvent<HTMLFormElement>) => {
    e.preventDefault();
    ask.mutate({ subject: "question", question: String(new FormData(e.currentTarget).get("question")) });
  };
  return (
    <Panel title="Ask about your devices">
      <form ref={form} onSubmit={submit} className="flex max-w-2xl flex-wrap items-end gap-3">
        <div className="min-w-0 flex-1 basis-64"><Field label="Your question" name="question" required minLength={3} maxLength={500} autoComplete="off" /></div>
        <Button kind="primary" type="submit" disabled={busy} busy={ask.isPending}>Ask</Button>
      </form>
      <div className="mt-3 flex flex-wrap gap-2">
        {EXAMPLES.map((question) => <Button key={question} disabled={busy} busy={ask.isPending} onClick={() => ask.mutate({ subject: "question", question })}>{question}</Button>)}
      </div>
      <div className="mt-2"><ErrorNote error={ask.error} /></div>
      <p className="mt-3 max-w-[70ch] text-sm text-soft">
        To have one event or incident explained, choose “Explain with AI” in the <Link href="/m/threats" className="text-accent underline underline-offset-4">Threat Center</Link>.{" "}
        {online ? `Questions go to ${analyst.online.name} on the internet. You see exactly what will be sent first, and nothing goes before you agree.`
          : "The model runs on this computer and nothing is sent to the internet. It can take a few minutes and keeps the processor busy meanwhile."}
      </p>
      {analyst.models.length + Number(analyst.online.enabled) > 1 && (
        <label className="mt-3 flex flex-wrap items-center gap-2 text-sm text-soft">Model
          <select value={model} onChange={(e) => save(e.target.value)} className="min-h-10 max-w-full rounded-md border border-edge bg-base px-2 text-ink">
            {analyst.online.enabled && <option value={ONLINE}>{analyst.online.name}, online and fast</option>}
            {analyst.models.map((m) => <option key={m.name} value={m.name}>{m.name}, private, {bytes(m.size_bytes)}</option>)}
          </select>
        </label>
      )}
      {model && !online && <Untested analyst={analyst} model={model} />}
      {analyst.remote_models > 0 && <Remote n={analyst.remote_models} />}
      {ask.dialog}
    </Panel>
  );
}

// Five minutes, in seconds.
const SLOW = 300;

const Note = ({ children }: { children: ReactNode }) => (
  <p className="flex max-w-[70ch] gap-2 text-sm text-warn"><TriangleAlert size={16} className="mt-0.5 shrink-0" aria-hidden /><span>{children}</span></p>
);

function Records({ records, prefix }: { records: AnalystRecord[]; prefix: string }) {
  return (
    <ul className="mt-2">
      {records.map((r) => (
        <li key={r.id} id={`${prefix}${r.id}`} tabIndex={-1} className="grid gap-x-3 border-t border-line py-2 text-sm first:border-t-0 sm:grid-cols-[2.5rem_minmax(0,1fr)]">
          <span className="font-mono text-soft">{r.id}</span>
          <div className="min-w-0">
            <p className="break-words">{r.text}</p>
            <p className="text-faint">{recordSource(r)}.{r.odd && <span className="text-warn"> Contains words that read like an order to an AI.</span>}</p>
          </div>
        </li>
      ))}
    </ul>
  );
}

export function Answer({ a, owner, now, analyst }: { a: AnalystAnswer; owner: boolean; now: number; analyst: Analyst | undefined }) {
  const client = useQueryClient();
  const details = useRef<HTMLDetailsElement>(null);
  const act = useMutation({
    mutationFn: (what: "stop" | "delete") => (what === "stop" ? api(`/analyst/answers/${a.id}/stop`, "POST") : api(`/analyst/answers/${a.id}`, "DELETE")),
    onSuccess: () => client.invalidateQueries({ queryKey: ["analyst", "answers"] }),
  });
  const file = useMutation({ mutationFn: () => api<SavedFile>(`/analyst/answers/${a.id}/file`, "POST"), onSuccess: (f) => saveFile(f.name, f.content, "text/html") });
  const prefix = `answer-${a.id}-`;
  const show = (id: string) => {
    if (details.current) details.current.open = true;
    const record = document.getElementById(prefix + id);
    record?.scrollIntoView({ block: "center" });
    record?.focus({ preventScroll: true });
  };
  const cite = (ids: string[]) => ids.map((id) => (
    <button key={id} type="button" onClick={() => show(id)} aria-label={`Show record ${id}`} className="ml-1 rounded-sm border border-line px-1 font-mono text-xs text-accent hover:bg-raised">{id}</button>
  ));
  const seconds = (to: number) => Math.max(0, Math.round((to - Date.parse(a.asked_at)) / 1000));
  const r = a.result;
  const unknown = [...a.gaps, ...(r?.unknown ?? [])];
  return (
    <li className="border-t border-line px-4 py-5 first:border-t-0 sm:px-5">
      <h3 className="flex gap-2 font-medium"><BrainCircuit size={18} className="mt-0.5 shrink-0 text-intel" aria-hidden /><span className="min-w-0 break-words">{a.title}</span></h3>
      <p className="text-sm text-faint">
        {a.state === "done" ? "Written by AI" : "Asked"} <time dateTime={a.asked_at} title={dateTime(a.asked_at)}>{ago(a.asked_at, now).toLowerCase()}</time>, {a.sent_to ? `${a.model} at ${a.sent_to}` : `${a.model} on this computer`}{a.state === "done" && a.finished_at && `, took ${seconds(Date.parse(a.finished_at))} s`}.
      </p>
      {a.state === "running" && <p role="status" className="mt-3 text-soft">{a.writing ? "Writing the answer" : `Reading ${a.records.length} records`}… {duration(seconds(now)) === "0 min" ? `${seconds(now)} s` : duration(seconds(now))}</p>}
      {a.state === "running" && !a.sent_to && analyst && (
        <p className="mt-1 max-w-[70ch] text-sm text-soft">
          {seconds(now) >= SLOW && `${a.model} is slow on this computer. You can stop it and choose ${a.model === analyst.suggested ? `${analyst.smaller}, which is faster but makes more mistakes` : analyst.suggested}. `}
          It stops by itself after {analyst.minutes} minutes.
        </p>
      )}
      {a.state === "running" && owner && <div className="mt-3"><Button busy={act.isPending} onClick={() => act.mutate("stop")}>Stop</Button></div>}
      {a.state === "stopped" && <p className="mt-3 text-soft">You stopped this answer.</p>}
      {a.state === "failed" && <div className="mt-3"><Note>{a.problem}</Note></div>}
      {a.records.some((x) => x.odd) && <div className="mt-3"><Note>A name in these records reads like an order to an AI. Someone may have chosen it to mislead. Trust the records below, not this answer.</Note></div>}
      {r && (
        <div className="mt-3 max-w-[72ch] space-y-4">
          {r.summary && <p className="break-words">{r.summary.text}{cite(r.summary.evidence)}</p>}
          {r.statements.length > 0 && <ul className="list-disc space-y-2 pl-5">{r.statements.map((s) => <li key={s.text} className="break-words">{s.text}{cite(s.evidence)}</li>)}</ul>}
          {r.steps.length > 0 && (
            <div>
              <h4 className="font-medium">What you can do</h4>
              <ul className="mt-1 list-disc space-y-2 pl-5">{r.steps.map((s) => <li key={s.id}>{s.text}{cite(s.evidence)}{s.href && <Link href={s.href} className="ml-2 text-sm text-accent underline underline-offset-4">Open</Link>}</li>)}</ul>
            </div>
          )}
        </div>
      )}
      {r && unknown.length > 0 && (
        <div className="mt-4 max-w-[72ch]">
          <h4 className="flex items-center gap-2 font-medium"><CircleHelp size={16} className="text-faint" aria-hidden /> Not known</h4>
          <ul className="mt-1 list-disc space-y-1 pl-5 text-soft">{unknown.map((u) => <li key={u} className="break-words">{u}</li>)}</ul>
        </div>
      )}
      {r && r.dropped > 0 && <p className="mt-4 max-w-[72ch] text-sm text-soft">{r.dropped === 1 ? "One statement of the AI was" : `${r.dropped} statements of the AI were`} left out, because the records did not support {r.dropped === 1 ? "it" : "them"}.</p>}
      <details ref={details} className="mt-3">
        <summary className="min-h-8 w-fit text-sm text-accent">Records it was given ({a.records.length})</summary>
        <Records records={a.records} prefix={prefix} />
        {a.sent_to && <p className="mt-2 text-sm text-soft">{a.sent_to} got these with private names replaced.</p>}
        {a.left_out > 0 && <p className="mt-2 text-sm text-soft">{a.left_out} more did not fit and were not given to the AI.</p>}
      </details>
      {owner && (
        <div className="mt-2">
          {a.state !== "running" && <Button kind="quiet" className="-ml-3.5" busy={act.isPending} aria-label={`Delete the answer: ${a.title}`} onClick={() => act.mutate("delete")}>Delete</Button>}
          {a.state === "done" && <Button kind="quiet" busy={file.isPending} aria-label={`Save as a file: ${a.title}`} onClick={() => file.mutate()}>Save as a file</Button>}
          <ErrorNote error={act.error ?? file.error} />
        </div>
      )}
    </li>
  );
}

export function AnalystModule() {
  const me = useMe();
  const analyst = useAnalyst();
  const answers = useAnswers(20);
  const busy = answers.data?.some((a) => a.state === "running") ?? false;
  const now = useNow(busy ? 1_000 : 10_000);
  const owner = me.data?.role === "owner";
  return (
    <div className="space-y-5">
      {analyst.isPending ? <Loading label="Looking for Ollama" /> : !analyst.data ? <ErrorNote error={analyst.error} />
        : canAsk(analyst.data) && owner && <Ask analyst={analyst.data} busy={busy} />}
      {analyst.data && !canAsk(analyst.data) && <><Online online={analyst.data.online} owner={owner} /><Setup analyst={analyst.data} /></>}
      <Panel title="Answers" flush>
        <p className="border-b border-line px-4 py-3 text-sm text-soft sm:px-5"><span className="block max-w-[75ch]">These are an AI&apos;s conclusions, not facts, and they can be wrong. Statements that name something the records do not contain are left out. The AI cannot change anything, and does not decide how serious an event is.</span></p>
        {answers.isPending ? <Loading /> : !answers.data ? <div className="p-5"><ErrorNote error={answers.error} /></div>
          : answers.data.length === 0 ? <Empty title="No answers yet">Answers appear here with the records they are based on. They are kept for 30 days on this computer.</Empty>
          : <ul>{answers.data.map((a) => <Answer key={a.id} a={a} owner={owner} now={now} analyst={analyst.data} />)}</ul>}
      </Panel>
      {analyst.data && canAsk(analyst.data) && <Online online={analyst.data.online} owner={owner} />}
      {analyst.data?.online.enabled && analyst.data.state !== "ready" && <Setup analyst={analyst.data} />}
    </div>
  );
}

/** The newest answer in short, for the Command Center. The records behind it are one click away. */
export function AnalystPanel() {
  const me = useMe();
  const analyst = useAnalyst();
  const answers = useAnswers(1);
  const ask = useAsk(() => undefined);
  const now = useNow();
  const a = answers.data?.[0];
  const ready = analyst.data && canAsk(analyst.data);
  const error = analyst.data && answers.data ? null : analyst.error ?? answers.error;
  return (
    <Panel title="AI recommendations" action={<Link href="/m/analyst" className="text-sm text-accent hover:underline">AI Analyst</Link>}>
      {error ? <ErrorNote error={error} /> : !analyst.data || !answers.data ? <Loading /> : (
        <div className="space-y-3">
          {a && (
            <div>
              <h3 className="flex gap-2 font-medium"><BrainCircuit size={18} className="mt-0.5 shrink-0 text-intel" aria-hidden /><span className="min-w-0 break-words">{a.title}</span></h3>
              <p className="text-sm text-faint">{a.state === "done" ? "Written by AI" : "Asked"} <time dateTime={a.asked_at} title={dateTime(a.asked_at)}>{ago(a.asked_at, now).toLowerCase()}</time>. {a.state === "done" && "It can be wrong."}</p>
            </div>
          )}
          {a?.state === "running" && <p role="status" className="text-soft">{a.writing ? "Writing the answer" : `Reading ${a.records.length} records`}…</p>}
          {a?.state === "stopped" && <p className="text-soft">You stopped this answer.</p>}
          {a?.state === "failed" && <Note>{a.problem}</Note>}
          {a?.records.some((r) => r.odd) && <Note>A name in these records reads like an order to an AI. Trust the records, not this answer.</Note>}
          {a?.result?.summary && <p className="break-words">{a.result.summary.text}</p>}
          {a?.result && a.result.steps.length > 0 && (
            <ul aria-label="What you can do" className="list-disc space-y-1 pl-5 text-soft">
              {a.result.steps.map((s) => <li key={s.id}>{s.text}{s.href && <Link href={s.href} aria-label={`Open: ${s.text}`} className="ml-2 text-sm text-accent underline underline-offset-4">Open</Link>}</li>)}
            </ul>
          )}
          {a?.result && <Link href="/m/analyst" className="inline-block text-sm text-accent underline underline-offset-4">See the records behind it</Link>}
          {!a && ready && <p className="text-soft">Nothing asked yet. The AI reads your records and cannot change anything.</p>}
          {!ready && <p className="text-soft">{analyst.data.problem} Everything else works without it. <Link href="/m/analyst" className="text-accent underline underline-offset-4">Set it up</Link></p>}
          {ready && me.data?.role === "owner" && a?.state !== "running" && (
            <Button busy={ask.isPending} onClick={() => ask.mutate({ subject: "question", question: EXAMPLES[0]! })}>{EXAMPLES[0]}</Button>
          )}
          <ErrorNote error={ask.error} />
          {ask.dialog}
        </div>
      )}
    </Panel>
  );
}
