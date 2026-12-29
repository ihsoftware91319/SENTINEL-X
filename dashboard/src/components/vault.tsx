"use client";

import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { CheckCircle2, Download, FilePlus2, KeyRound, Lock, Trash2, TriangleAlert, X } from "lucide-react";
import { useEffect, useRef, useState, type DragEvent, type ReactNode } from "react";
import { api, ApiError, putIntoVault, type Vault, type VaultItem } from "@/lib/api";
import { bytes, dateTime } from "@/lib/facts";
import { useMe, useNow } from "@/lib/hooks";
import { Button, cx, Dialog, Empty, ErrorNote, Field, Loading } from "./ui";
import { VaultDoor } from "./vault-door";

const text = (form: HTMLFormElement, name: string) => String(new FormData(form).get(name));

const useVault = (enabled: boolean) => useQuery({ queryKey: ["vault"], queryFn: () => api<Vault>("/vault"), enabled, refetchInterval: 30_000 });

/** Shown once, because it is stored nowhere. Closing needs a word that it was written down. */
function RecoveryCode({ code, onDone }: { code: string; onDone: () => void }) {
  const [written, setWritten] = useState(false);
  return (
    <div>
      <h2 className="text-2xl leading-tight font-semibold">Write down your recovery code</h2>
      <p className="mt-3 max-w-[60ch] text-soft">It is the only way back in if you forget the vault password. It is shown once and stored nowhere. Write it on paper, and keep the paper away from this computer.</p>
      <p aria-label="Recovery code" className="mt-5 grid w-fit grid-cols-4 gap-x-5 gap-y-2 rounded-md bg-ink px-6 py-5 font-mono text-lg font-medium text-(--color-base) sm:text-xl">
        {code.split("-").map((part, i) => <span key={i}>{part}{i < 7 && <span className="sr-only">-</span>}</span>)}
      </p>
      <label className="mt-5 flex min-h-10 w-fit cursor-pointer items-center gap-3">
        <input type="checkbox" checked={written} onChange={(e) => setWritten(e.target.checked)} className="size-5 accent-(--color-accent)" />
        I wrote all eight groups on paper
      </label>
      <Button kind="primary" className="mt-3 min-h-12" disabled={!written} onClick={onDone}>Go to the vault</Button>
    </div>
  );
}

/** Two equal passwords, or the reason why not. */
function NewPassword({ label }: { label: string }) {
  return (
    <>
      <Field label={label} name="new" type="password" autoComplete="new-password" minLength={12} maxLength={256} required hint="At least 12 characters, and not the password you sign in with." />
      <Field label="Repeat it" name="again" type="password" autoComplete="new-password" required />
    </>
  );
}
const DIFFERENT = new ApiError(0, "different", "The two passwords are not the same.");

function Create({ onCode }: { onCode: (code: string) => void }) {
  const make = useMutation({
    mutationFn: async (form: HTMLFormElement) => {
      if (text(form, "new") !== text(form, "again")) throw DIFFERENT;
      return api<{ recovery_code: string }>("/vault", "POST", { password: text(form, "new") });
    },
    onSuccess: (r) => onCode(r.recovery_code),
  });
  return (
    <form onSubmit={(e) => { e.preventDefault(); make.mutate(e.currentTarget); }}>
      <h2 className="text-2xl leading-tight font-semibold">Make your vault</h2>
      <p className="mt-3 max-w-[60ch] text-soft">Files in it are encrypted on this computer, with their names. Nothing is uploaded to the internet. The vault has a password of its own, which nobody can reset, not even SENTINEL X.</p>
      <div className="mt-5 max-w-md space-y-4">
        <NewPassword label="Password for the vault" />
        <ErrorNote error={make.error} />
        <Button kind="primary" type="submit" className="min-h-12" busy={make.isPending}>Make the vault</Button>
      </div>
    </form>
  );
}

function Unlock({ onCode }: { onCode: (code: string) => void }) {
  const client = useQueryClient();
  const [lost, setLost] = useState(false), [aside, setAside] = useState(false);
  const open = useMutation({
    mutationFn: (form: HTMLFormElement) => api("/vault/unlock", "POST", { password: text(form, "secret") }),
    onSuccess: () => client.invalidateQueries({ queryKey: ["vault"] }),
  });
  if (lost) return <ChangePassword recovery onCode={onCode} onCancel={() => setLost(false)} more={
    <p className="text-sm text-soft">Lost the code too? Then nobody can open these files. You can <button type="button" className="text-accent underline underline-offset-4" onClick={() => setAside(true)}>start a new, empty vault</button>.{aside && <SetAside onClose={() => setAside(false)} />}</p>
  } />;
  return (
    <form onSubmit={(e) => { e.preventDefault(); open.mutate(e.currentTarget); }}>
      <h2 className="text-2xl leading-tight font-semibold">The vault is locked</h2>
      <div className="mt-5 max-w-md space-y-4">
        <Field label="Vault password" name="secret" type="password" autoComplete="off" required />
        <ErrorNote error={open.error} />
        <div className="flex flex-wrap gap-2">
          <Button kind="primary" type="submit" className="min-h-12" busy={open.isPending}><KeyRound size={17} aria-hidden /> Open</Button>
          <Button kind="quiet" className="min-h-12" onClick={() => setLost(true)}>I forgot the password</Button>
        </div>
      </div>
    </form>
  );
}

function ChangePassword({ recovery = false, onCode, onCancel, more }: { recovery?: boolean; onCode: (code: string) => void; onCancel: () => void; more?: ReactNode }) {
  const change = useMutation({
    mutationFn: async (form: HTMLFormElement) => {
      if (text(form, "new") !== text(form, "again")) throw DIFFERENT;
      return api<{ recovery_code: string }>("/vault/password", "POST", { secret: text(form, "secret"), recovery, new_password: text(form, "new") });
    },
    onSuccess: (r) => onCode(r.recovery_code),
  });
  return (
    <div>
    <form onSubmit={(e) => { e.preventDefault(); change.mutate(e.currentTarget); }}>
      <h2 className="text-2xl leading-tight font-semibold">{recovery ? "Open it with the recovery code" : "Change the vault password"}</h2>
      <p className="mt-3 max-w-[60ch] text-soft">You also get a new recovery code, and the old one stops working. Copies of the vault that you made before still open with the old ones.</p>
      <div className="mt-5 max-w-md space-y-4">
        {recovery ? <Field label="Recovery code" name="secret" autoComplete="off" spellCheck={false} required hint="Eight groups of four. Capital letters and lines do not matter." />
          : <Field label="Vault password now" name="secret" type="password" autoComplete="off" required />}
        <NewPassword label="New password for the vault" />
        <ErrorNote error={change.error} />
        <div className="flex flex-wrap gap-2">
          <Button kind="primary" type="submit" className="min-h-12" busy={change.isPending}>Set the new password</Button>
          <Button kind="quiet" className="min-h-12" onClick={onCancel}>Back</Button>
        </div>
      </div>
    </form>
    {more && <div className="mt-4">{more}</div>}
    </div>
  );
}

function SetAside({ onClose }: { onClose: () => void }) {
  const client = useQueryClient();
  const run = useMutation({
    mutationFn: (password: string) => api("/vault/set-aside", "POST", { password }),
    onSuccess: async () => { onClose(); await client.invalidateQueries({ queryKey: ["vault"] }); },
  });
  return (
    <Dialog title="Start a new vault?" onClose={onClose}>
      <form className="space-y-4" onSubmit={(e) => { e.preventDefault(); run.mutate(text(e.currentTarget, "password")); }}>
        <p className="text-soft">The old vault is not deleted. Its folder is renamed and stays on this computer, in case you find the password or the code.</p>
        <Field label="The password you sign in with" name="password" type="password" autoComplete="current-password" required />
        <ErrorNote error={run.error} />
        <Button kind="primary" type="submit" busy={run.isPending}>Set the old vault aside</Button>
      </form>
    </Dialog>
  );
}

interface Sending { id: number; name: string; part: number; state: "waiting" | "sending" | "done" | "failed"; problem?: string }

/** One file after the other, so that a slow disk is not asked for everything at once. */
function useSending(maxBytes: number) {
  const client = useQueryClient();
  const [list, setList] = useState<Sending[]>([]);
  const queue = useRef<{ id: number; file: File }[]>([]), busy = useRef(false), next = useRef(0), stop = useRef<AbortController | null>(null);
  const set = (id: number, change: Partial<Sending>) => setList((l) => l.map((s) => (s.id === id ? { ...s, ...change } : s)));
  const work = async () => {
    if (busy.current) return;
    busy.current = true;
    for (let job = queue.current.shift(); job; job = queue.current.shift()) {
      const { id, file } = job;
      stop.current = new AbortController();
      set(id, { state: "sending" });
      try {
        if (file.size > maxBytes) throw new ApiError(413, "too_large", `This file is larger than ${bytes(maxBytes)}.`);
        await putIntoVault(file, (part) => set(id, { part }), stop.current.signal);
        set(id, { state: "done", part: 1 });
      } catch (e) {
        set(id, { state: "failed", problem: e instanceof ApiError ? e.message : "Something went wrong." });
      }
      await client.invalidateQueries({ queryKey: ["vault"] });
    }
    busy.current = false;
  };
  const add = (files: Iterable<File>) => {
    const jobs = [...files].map((file) => ({ id: next.current++, file }));
    queue.current.push(...jobs);
    setList((l) => [...l.filter((s) => s.state !== "done"), ...jobs.map(({ id, file }) => ({ id, name: file.name, part: 0, state: "waiting" as const }))]);
    void work();
  };
  const cancel = () => {
    const waiting = new Set(queue.current.map((j) => j.id));
    queue.current = [];
    setList((l) => l.filter((s) => !waiting.has(s.id)));
    stop.current?.abort();
  };
  // Leaving the page ends the transfer. What is half sent does not stay in the vault.
  useEffect(() => () => { queue.current = []; stop.current?.abort(); }, []);
  const forget = () => { cancel(); setList([]); };
  return { list, add, cancel, forget, clear: () => setList((l) => l.filter((s) => s.state === "waiting" || s.state === "sending")) };
}

function Progress({ list, cancel, clear }: Pick<ReturnType<typeof useSending>, "list" | "cancel" | "clear">) {
  if (list.length === 0) return null;
  const running = list.some((s) => s.state === "waiting" || s.state === "sending"), stored = list.filter((s) => s.state === "done").length;
  return (
    <section aria-label="Files being encrypted" className="mt-8 px-4 sm:px-5">
      <ul>
        {list.map((s) => (
          <li key={s.id} className="border-t border-line py-3">
            <div className="flex items-center justify-between gap-4">
              <span className="min-w-0 truncate">{s.name}</span>
              <span className={cx("shrink-0 text-sm tabular-nums", s.state === "failed" ? "text-bad" : "text-soft")}>
                {s.state === "waiting" ? "Waiting" : s.state === "failed" ? "Not stored" : s.state === "done" ? "Stored, encrypted" : `${Math.floor(s.part * 100)}%`}
              </span>
            </div>
            {s.state === "sending" && <div aria-hidden className="mt-2 h-1.5 overflow-hidden rounded-full bg-raised"><div className="h-full origin-left bg-accent" style={{ transform: `scaleX(${s.part})` }} /></div>}
            {s.problem && <p className="mt-1 text-sm text-bad">{s.problem}</p>}
          </li>
        ))}
      </ul>
      <div className="mt-2 flex flex-wrap items-center gap-3">
        {running ? <Button onClick={cancel}><X size={16} aria-hidden /> Stop</Button> : <Button kind="quiet" onClick={clear}>Clear this list</Button>}
        <p role="status" className="max-w-[70ch] text-sm text-soft">{running ? "Keep this page open until they are stored." : stored > 0 && "The originals are still where they were, unencrypted. Open one from the vault first to see that it is fine, then delete the original yourself."}</p>
      </div>
    </section>
  );
}

function Remove({ item, onClose }: { item: VaultItem; onClose: () => void }) {
  const client = useQueryClient();
  const run = useMutation({
    mutationFn: () => api(`/vault/files/${item.id}`, "DELETE"),
    onSuccess: async () => { onClose(); await client.invalidateQueries({ queryKey: ["vault"] }); },
  });
  return (
    <Dialog title="Delete this file for good?" onClose={onClose}>
      <p className="break-words"><span className="font-medium">{item.name ?? "A damaged file"}</span> does not go to the recycle bin. Without another copy, it is lost.</p>
      <div className="mt-4 space-y-4">
        <ErrorNote error={run.error} />
        <div className="flex flex-wrap gap-2"><Button kind="danger" busy={run.isPending} onClick={() => run.mutate()}>Delete for good</Button><Button onClick={onClose}>Keep it</Button></div>
      </div>
    </Dialog>
  );
}

function Files({ items }: { items: VaultItem[] }) {
  const [removing, setRemoving] = useState<VaultItem | null>(null);
  if (items.length === 0) return <Empty title="Nothing in it yet">Passport scans, contracts, backup codes: whatever should not be readable if someone gets hold of this computer.</Empty>;
  return (
    <section className="mt-10 px-4 sm:px-5">
      <h2 className="text-xl font-semibold">In the vault</h2>
      <ul aria-label="Files in the vault" className="mt-3">
        {items.map((f) => (
          <li key={f.id} className="flex flex-wrap items-center gap-x-4 gap-y-2 border-t border-line py-3">
            <div className="min-w-0 flex-1 basis-56">
              <p className="font-medium break-words">{f.name ?? "A file whose name cannot be read"}</p>
              <p className="text-sm text-faint">{f.size !== null && `${bytes(f.size)}, `}{f.added_at && `stored ${dateTime(f.added_at)}`}</p>
              {f.damaged && <p className="mt-1 flex items-start gap-2 text-sm text-bad"><TriangleAlert size={15} className="mt-0.5 shrink-0" aria-hidden /> Damaged. It cannot be decrypted. Look for it in a copy of the vault.</p>}
            </div>
            {!f.damaged && (
              <a href={`/api/v1/vault/files/${f.id}`} download aria-label={`Download ${f.name}`} className="inline-flex min-h-10 items-center gap-2 rounded-full bg-raised px-5 transition-colors hover:bg-ink/20"><Download size={16} aria-hidden /> Download</a>
            )}
            <Button kind="quiet" className="px-3" aria-label={`Delete ${f.name ?? "damaged file"}`} onClick={() => setRemoving(f)}><Trash2 size={17} aria-hidden /></Button>
          </li>
        ))}
      </ul>
      <p className="mt-3 max-w-[70ch] text-sm text-faint">A download is an ordinary, readable copy. Delete it when you are done with it.</p>
      {removing && <Remove item={removing} onClose={() => setRemoving(null)} />}
    </section>
  );
}

function LocksIn({ at }: { at: string }) {
  const client = useQueryClient();
  const now = useNow(5_000), left = Date.parse(at) - now, over = left <= 0;
  useEffect(() => { if (over) void client.invalidateQueries({ queryKey: ["vault"] }); }, [over, client]);
  const minutes = Math.max(1, Math.round(left / 60_000));
  return <>{over ? "It is locking now." : `It locks by itself in ${minutes} ${minutes === 1 ? "minute" : "minutes"}, unless you use it.`}</>;
}

function Opened({ v, onChange }: { v: Vault; onChange: () => void }) {
  const client = useQueryClient();
  const lock = useMutation({ mutationFn: () => api("/vault/lock", "POST"), onSuccess: () => client.invalidateQueries({ queryKey: ["vault"] }) });
  return (
    <div>
      <h2 className="text-2xl leading-tight font-semibold">The vault is open</h2>
      <p className="mt-3 max-w-[60ch] text-soft">Drop files onto the open door, or press it. {v.locks_at && <LocksIn at={v.locks_at} />}</p>
      <div className="mt-5 flex flex-wrap gap-2">
        <Button kind="primary" className="min-h-12" busy={lock.isPending} onClick={() => lock.mutate()}><Lock size={17} aria-hidden /> Lock it now</Button>
        <Button className="min-h-12" onClick={onChange}>Change the password</Button>
      </div>
      <div className="mt-3"><ErrorNote error={lock.error} /></div>
    </div>
  );
}

function Notes({ folder }: { folder: string }) {
  return (
    <div className="mt-12 grid gap-x-14 gap-y-8 px-4 text-soft sm:px-5 lg:grid-cols-2">
      <div className="min-w-0">
        <h2 className="mb-2 text-lg font-medium text-ink">Keep a copy</h2>
        <p className="max-w-[62ch]">Encryption does not help against a broken disk or ransomware. Copy this folder to a USB drive now and then, also while the vault is locked. The copy is just as encrypted.</p>
        <code className="mt-3 block w-fit max-w-full rounded-md bg-panel px-4 py-3 font-mono text-sm break-all text-ink">{folder}</code>
        <p className="mt-3 max-w-[62ch]">A copy opens without this dashboard. In Git Bash, in the project folder, with the path of the copy and a name for a new folder:</p>
        <code className="mt-3 block w-fit max-w-full rounded-md bg-panel px-4 py-3 font-mono text-sm break-all text-ink">.venv/Scripts/sentinel-backend open-vault &quot;E:/vault&quot; my-files</code>
      </div>
      <div>
        <h2 className="mb-2 text-lg font-medium text-ink">What it protects against</h2>
        <ul className="max-w-[62ch] space-y-2">
          <li className="flex gap-3"><CheckCircle2 size={17} className="mt-1 shrink-0 text-ok" aria-hidden /> Someone who steals this computer, its disk or your USB drive, or who uses it while the vault is locked, sees neither the files nor their names.</li>
          <li className="flex gap-3"><CheckCircle2 size={17} className="mt-1 shrink-0 text-ok" aria-hidden /> A file that was changed or cut short is noticed and not handed out.</li>
          <li className="flex gap-3"><TriangleAlert size={17} className="mt-1 shrink-0 text-warn" aria-hidden /> Malware that runs while the vault is open, or that records your keyboard, can get in.</li>
          <li className="flex gap-3"><TriangleAlert size={17} className="mt-1 shrink-0 text-warn" aria-hidden /> Anyone can see how many files there are, and about how large. Deleted originals can sometimes be restored from the disk.</li>
        </ul>
      </div>
    </div>
  );
}

export function SecureVault() {
  const me = useMe(), client = useQueryClient();
  const vault = useVault(me.data?.role === "owner"), v = vault.data;
  const [code, setCode] = useState<string | null>(null), [changing, setChanging] = useState(false), [over, setOver] = useState(false);
  const input = useRef<HTMLInputElement>(null);
  const sending = useSending(v?.max_bytes ?? 0);
  // Its names must not stay on the screen of a locked vault.
  const locked = v?.state === "locked", { forget } = sending;
  useEffect(() => { if (locked) { forget(); setChanging(false); } }, [locked]);
  if (me.data && me.data.role !== "owner") return <Empty title="Only the owner can use the vault">Sign in with the owner account.</Empty>;
  if (!v) return vault.isPending ? <Loading /> : <div className="p-5"><ErrorNote error={vault.error} /></div>;
  const open = v.state === "open", size = v.items.reduce((n, f) => n + (f.size ?? 0), 0);
  const gotCode = (c: string) => { setCode(c); setChanging(false); void client.invalidateQueries({ queryKey: ["vault"] }); };
  const drag = (e: DragEvent, on: boolean) => { if (!open || !e.dataTransfer.types.includes("Files")) return; e.preventDefault(); setOver(on); };
  const drop = (e: DragEvent) => { drag(e, false); if (open) sending.add(e.dataTransfer.files); };
  return (
    <div>
      <div className="grid items-center gap-x-14 gap-y-8 px-4 sm:px-5 lg:grid-cols-[minmax(0,27rem)_minmax(0,1fr)]">
        <div onDragEnter={(e) => drag(e, true)} onDragOver={(e) => drag(e, true)} onDragLeave={(e) => drag(e, false)} onDrop={drop}>
          <VaultDoor open={open}>
            <button type="button" onClick={() => input.current?.click()} className={cx("flex size-full flex-col items-center justify-center gap-2 rounded-full text-accent-ink transition-colors hover:bg-ink/25", over && "bg-ink/40")}>
              <FilePlus2 size={40} aria-hidden />
              <span className="font-display text-lg font-semibold">{over ? "Let go" : "Add files"}</span>
              <span className="text-sm font-medium">{v.items.length === 0 ? "Empty" : `${v.items.length} ${v.items.length === 1 ? "file" : "files"}, ${bytes(size)}`}</span>
            </button>
          </VaultDoor>
          <input ref={input} type="file" multiple aria-label="Files for the vault" className="sr-only" tabIndex={-1} onChange={(e) => { sending.add(e.target.files ?? []); e.target.value = ""; }} />
        </div>
        {code ? <RecoveryCode code={code} onDone={() => setCode(null)} />
          : v.state === "none" ? <Create onCode={gotCode} />
          : !open ? <Unlock onCode={gotCode} />
          : changing ? <ChangePassword onCode={gotCode} onCancel={() => setChanging(false)} />
          : <Opened v={v} onChange={() => setChanging(true)} />}
      </div>
      {open && <Progress {...sending} />}
      {open && !code && <Files items={v.items} />}
      <Notes folder={v.folder} />
    </div>
  );
}
