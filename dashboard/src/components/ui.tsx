"use client";

import { Ban, CheckCircle2, CircleDashed, CircleHelp, Clock, Cpu, KeyRound, Lock, TriangleAlert, X, XCircle } from "lucide-react";
import { useEffect, useId, useRef, type ButtonHTMLAttributes, type InputHTMLAttributes, type ReactNode } from "react";
import { ApiError, type Capability, type Presence } from "@/lib/api";
import { CAPABILITY_TEXT, PRESENCE_TEXT } from "@/lib/facts";

export const cx = (...parts: (string | false | null | undefined)[]) => parts.filter(Boolean).join(" ");

const BUTTON = {
  primary: "bg-accent text-accent-ink hover:bg-[#7cc8ee] font-medium",
  secondary: "border border-edge text-ink hover:bg-raised",
  danger: "border border-bad text-bad hover:bg-bad/10",
  quiet: "text-soft hover:text-ink hover:bg-raised",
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
        "inline-flex min-h-10 items-center justify-center gap-2 rounded-md px-3.5 text-sm transition-colors",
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
      <label htmlFor={id} className="mb-1.5 block text-sm font-medium">{label}</label>
      <input
        id={id}
        aria-describedby={hint ? `${id}-hint` : undefined}
        {...rest}
        className="block min-h-10 w-full rounded-md border border-edge bg-base px-3 text-ink"
      />
      {hint && <p id={`${id}-hint`} className="mt-1.5 text-sm text-faint">{hint}</p>}
    </div>
  );
}

export function ErrorNote({ error }: { error: unknown }) {
  if (!error) return null;
  const text = error instanceof ApiError ? error.message : "Something went wrong. Reload the page and try again.";
  return (
    <p role="alert" className="flex items-start gap-2 text-sm text-bad">
      <TriangleAlert size={16} className="mt-0.5 shrink-0" aria-hidden /> {text}
    </p>
  );
}

export function Panel({ title, action, children, flush }: { title: string; action?: ReactNode; children: ReactNode; flush?: boolean }) {
  const id = useId();
  return (
    <section aria-labelledby={id} className="min-w-0 rounded-lg border border-line bg-panel">
      <header className="flex min-h-12 flex-wrap items-center justify-between gap-x-4 gap-y-1 border-b border-line px-4 py-2 sm:px-5">
        <h2 id={id} className="font-medium">{title}</h2>
        {action}
      </header>
      <div className={flush ? "" : "p-4 sm:p-5"}>{children}</div>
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
    <div className="mb-6 flex flex-wrap items-end justify-between gap-4">
      <div className="min-w-0">
        <h1 className="text-2xl font-semibold tracking-tight">{title}</h1>
        {children && <div className="mt-1 max-w-[70ch] text-soft">{children}</div>}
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
    <span className="inline-flex items-center gap-1.5 whitespace-nowrap text-sm">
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
    <span className="inline-flex items-center gap-1.5 whitespace-nowrap text-sm">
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
      className="m-auto w-[min(34rem,calc(100vw-2rem))] rounded-lg border border-line bg-panel p-0 text-ink shadow-[0_16px_48px_rgb(0_0_0/0.5)]"
    >
      <header className="flex items-center justify-between gap-4 border-b border-line py-3 pr-3 pl-5">
        <h2 id={id} className="font-medium">{title}</h2>
        <Button kind="quiet" aria-label="Close" className="px-2.5" onClick={() => ref.current?.close()}>
          <X size={18} aria-hidden />
        </Button>
      </header>
      <div className="p-5">{children}</div>
    </dialog>
  );
}
