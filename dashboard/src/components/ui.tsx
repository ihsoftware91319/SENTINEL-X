"use client";

import { Ban, CheckCircle2, CircleDashed, CircleHelp, Clock, Cpu, KeyRound, Lock, TriangleAlert, X, XCircle } from "lucide-react";
import { useEffect, useId, useRef, type ButtonHTMLAttributes, type InputHTMLAttributes, type ReactNode } from "react";
import { ApiError, type Capability, type Presence } from "@/lib/api";
import { CAPABILITY_TEXT, PRESENCE_TEXT } from "@/lib/facts";

export const cx = (...parts: (string | false | null | undefined)[]) => parts.filter(Boolean).join(" ");

const BUTTON = {
  primary: "bg-accent text-accent-ink hover:bg-accent-bright font-medium",
  secondary: "bg-raised text-ink hover:bg-ink/20",
  danger: "bg-bad/15 text-bad hover:bg-bad/25",
  quiet: "text-soft hover:text-ink hover:bg-ink/10",
};

export function Button({
  kind = "secondary", busy, className, children, ...rest
}: ButtonHTMLAttributes<HTMLButtonElement> & { kind?: keyof typeof BUTTON; busy?: boolean }) {
  return (
    <button
      type="button"
      {...rest}
      disabled={rest.disabled || busy}
      aria-busy={busy || undefined}
      className={cx(
        "inline-flex min-h-10 items-center justify-center gap-2 rounded-full px-5 text-[1rem]/5 transition-colors",
        "disabled:cursor-not-allowed disabled:opacity-55", BUTTON[kind], className,
      )}
    >
      {children}
    </button>
  );
}

export function Field({ label, hint, ...rest }: InputHTMLAttributes<HTMLInputElement> & { label: string; hint?: string }) {
  const id = useId();
  return (
    <div>
      <label htmlFor={id} className="mb-2 block text-sm font-medium">{label}</label>
      <input
        id={id}
        aria-describedby={hint ? `${id}-hint` : undefined}
        {...rest}
        className="block min-h-12 w-full rounded-md border border-edge bg-panel px-4 text-ink"
      />
      {hint && <p id={`${id}-hint`} className="mt-2 text-sm text-faint">{hint}</p>}
    </div>
  );
}

export function ErrorNote({ error }: { error: unknown }) {
  if (!error) return null;
  const text = error instanceof ApiError ? error.message : "Something went wrong. Reload the page and try again.";
  return (
    <p role="alert" className="flex items-start gap-2 text-sm text-bad">
      <TriangleAlert size={16} className="mt-1 shrink-0" aria-hidden /> {text}
    </p>
  );
}

export function Panel({ title, action, children, flush }: { title: string; action?: ReactNode; children: ReactNode; flush?: boolean }) {
  const id = useId();
  return (
    <section aria-labelledby={id} className="min-w-0 pt-4">
      <header className="flex min-h-12 flex-wrap items-center justify-between gap-x-4 gap-y-1 px-4 pb-2 sm:px-5">
        <h2 id={id} className="text-lg leading-snug font-medium">{title}</h2>
        {action}
      </header>
      <div className={flush ? "" : "px-4 py-2 sm:px-5"}>{children}</div>
    </section>
  );
}

export function Facts({ rows }: { rows: [string, ReactNode][] }) {
  return (
    <dl className="grid gap-x-8 sm:grid-cols-2">
      {rows.map(([k, v]) => (
        <div key={k} className="flex justify-between gap-6 border-b border-line py-2">
          <dt className="shrink-0 text-soft">{k}</dt><dd className="min-w-0 text-right break-words">{v}</dd>
        </div>
      ))}
    </dl>
  );
}

export function PageHeader({ title, children, action }: { title: string; children?: ReactNode; action?: ReactNode }) {
  return (
    <div className="mb-6 flex flex-wrap items-end justify-between gap-4 px-4 sm:px-5">
      <div className="min-w-0">
        <h1 className="text-3xl leading-tight font-semibold sm:text-5xl">{title}</h1>
        {children && <div className="mt-3 max-w-[60ch] text-lg text-ink">{children}</div>}
      </div>
      {action}
    </div>
  );
}

export function Empty({ title, children, action }: { title: string; children: ReactNode; action?: ReactNode }) {
  return (
    <div className="px-4 py-10 sm:px-5">
      <p className="font-medium">{title}</p>
      <p className="mt-1 max-w-[60ch] text-soft">{children}</p>
      {action && <div className="mt-4">{action}</div>}
    </div>
  );
}

export function Loading({ label = "Loading" }: { label?: string }) {
  return <p role="status" className="px-5 py-10 text-soft">{label}…</p>;
}

const PRESENCE: Record<Presence, [string, typeof Clock]> = {
  online: ["text-ok", CheckCircle2],
  delayed: ["text-warn", Clock],
  offline: ["text-faint", CircleDashed],
  never: ["text-faint", CircleDashed],
  revoked: ["text-bad", Ban],
};

export function PresenceLabel({ value }: { value: Presence }) {
  const [tone, Icon] = PRESENCE[value];
  return (
    <span className="inline-flex items-center gap-2 whitespace-nowrap text-sm">
      <Icon size={15} className={tone} aria-hidden /> {PRESENCE_TEXT[value]}
    </span>
  );
}

const CAPABILITY: Record<Capability, [string, typeof Clock]> = {
  AVAILABLE: ["text-ok", CheckCircle2],
  LIMITED: ["text-warn", TriangleAlert],
  UNAVAILABLE: ["text-faint", XCircle],
  PERMISSION_REQUIRED: ["text-warn", KeyRound],
  HARDWARE_REQUIRED: ["text-faint", Cpu],
  OS_RESTRICTED: ["text-faint", Lock],
  FUTURE_COMPATIBLE: ["text-accent", Clock],
  NOT_TESTED: ["text-faint", CircleHelp],
};

export function CapabilityLabel({ value }: { value: Capability }) {
  const [tone, Icon] = CAPABILITY[value];
  return (
    <span className="inline-flex items-center gap-2 whitespace-nowrap text-sm">
      <Icon size={15} className={tone} aria-hidden /> {CAPABILITY_TEXT[value]}
    </span>
  );
}

/** Native dialog: focus trapping, Escape and background inertness come from the browser. */
export function Dialog({ title, onClose, children }: { title: string; onClose: () => void; children: ReactNode }) {
  const ref = useRef<HTMLDialogElement>(null);
  const id = useId();
  useEffect(() => {
    const el = ref.current;
    if (el && !el.open) el.showModal();
  }, []);
  return (
    <dialog
      ref={ref}
      aria-labelledby={id}
      onClose={onClose}
      className="m-auto w-[min(34rem,calc(100vw-2rem))] rounded-lg bg-panel p-0 text-ink shadow-[0_24px_80px_rgb(0_0_0/0.45)]"
    >
      <header className="flex items-center justify-between gap-4 pt-4 pr-3 pl-6">
        <h2 id={id} className="text-lg font-medium">{title}</h2>
        <Button kind="quiet" aria-label="Close" className="px-3" onClick={() => ref.current?.close()}>
          <X size={18} aria-hidden />
        </Button>
      </header>
      <div className="p-6 pt-4">{children}</div>
    </dialog>
  );
}
