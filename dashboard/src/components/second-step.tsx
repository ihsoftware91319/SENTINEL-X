"use client";

import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { CheckCircle2, CircleDashed } from "lucide-react";
import { useMemo, useState, type FormEvent } from "react";
import { encode } from "uqr";
import { api, type SecondStep, type SecondStepStart } from "@/lib/api";
import { Button, Dialog, ErrorNote, Field, Loading, Panel } from "./ui";

/** Dark on light whatever the theme, because cameras expect it that way. */
function Square({ text }: { text: string }) {
  const { data, size } = useMemo(() => encode(text, { ecc: "M", border: 3 }), [text]);
  const path = data.flatMap((row, y) => row.map((on, x) => (on ? `M${x} ${y}h1v1h-1z` : ""))).join("");
  return <svg viewBox={`0 0 ${size} ${size}`} role="img" aria-label="Square code to scan with the authenticator app" className="size-52 rounded-md" shapeRendering="crispEdges"><rect width={size} height={size} fill="#fff" /><path d={path} fill="#000" /></svg>;
}

type Stage = { at: "password"; off: boolean } | { at: "scan"; start: SecondStepStart } | { at: "spare"; codes: string[] };

function Steps({ first, onClose }: { first: Stage; onClose: () => void }) {
  const client = useQueryClient();
  const [stage, setStage] = useState(first);
  const refresh = () => { void client.invalidateQueries({ queryKey: ["second-step"] }); void client.invalidateQueries({ queryKey: ["sessions"] }); };
  const password = useMutation({
    mutationFn: async ({ text, off }: { text: string; off: boolean }) => (off ? void (await api("/auth/second-step/off", "POST", { password: text })) : api<SecondStepStart>("/auth/second-step", "POST", { password: text })),
    onSuccess: (start) => { if (start) setStage({ at: "scan", start }); else { refresh(); onClose(); } },
  });
  const confirm = useMutation({
    mutationFn: (code: string) => api<{ spare_codes: string[] }>("/auth/second-step/confirm", "POST", { code }),
    onSuccess: (r) => { refresh(); setStage({ at: "spare", codes: r.spare_codes }); },
  });
  const typed = (e: FormEvent<HTMLFormElement>, name: string) => { e.preventDefault(); return String(new FormData(e.currentTarget).get(name)).trim(); };
  if (stage.at === "password") return (
    <Dialog title={stage.off ? "Turn the second step off?" : "Set up the second step"} onClose={onClose}>
      <form onSubmit={(e) => password.mutate({ text: typed(e, "password"), off: stage.off })} className="space-y-4">
        <p className="text-soft">{stage.off ? "Your password alone is then enough to sign in." : "You need an authenticator app on your phone, such as Google Authenticator or Aegis. It works without the internet."}</p>
        <Field label="Your password" name="password" type="password" required autoComplete="current-password" />
        <ErrorNote error={password.error} />
        <div className="flex flex-wrap gap-2"><Button kind="primary" type="submit" busy={password.isPending}>{stage.off ? "Turn it off" : "Continue"}</Button><Button kind="quiet" onClick={onClose}>Cancel</Button></div>
      </form>
    </Dialog>
  );
  if (stage.at === "scan") return (
    <Dialog title="Scan this with the app" onClose={onClose}>
      <form onSubmit={(e) => confirm.mutate(typed(e, "code"))} className="space-y-4">
        <Square text={stage.start.link} />
        <details><summary className="w-fit cursor-pointer text-sm text-accent">I cannot scan it</summary><p className="mt-2 text-sm text-soft">Choose “Enter a setup key” in the app and type this. The kind is “time based”.</p><p className="mt-1 font-mono text-sm break-all">{stage.start.secret.replace(/(.{4})/g, "$1 ")}</p></details>
        <Field label="The six digits the app shows now" name="code" inputMode="numeric" autoComplete="one-time-code" required minLength={6} maxLength={7} hint="Only this turns it on. Every other browser is then signed out." />
        <ErrorNote error={confirm.error} />
        <div className="flex flex-wrap gap-2"><Button kind="primary" type="submit" busy={confirm.isPending}>Turn on</Button><Button kind="quiet" onClick={onClose}>Cancel</Button></div>
      </form>
    </Dialog>
  );
  return (
    <Dialog title="Write these spare codes down" onClose={onClose}>
      <p className="text-soft">Each one signs you in once, for the day your phone is lost or broken. They are shown only now. Keep them on paper, not on this computer.</p>
      <ol aria-label="Spare codes" className="mt-4 grid grid-cols-2 gap-2 font-mono">{stage.codes.map((c) => <li key={c}>{c}</li>)}</ol>
      <div className="mt-5"><Button kind="primary" onClick={onClose}>I wrote them down</Button></div>
    </Dialog>
  );
}

export function SecondStepPanel() {
  const [first, setFirst] = useState<Stage | null>(null);
  const state = useQuery({ queryKey: ["second-step"], queryFn: () => api<SecondStep>("/auth/second-step") });
  const s = state.data;
  return (
    <Panel title="Second step at sign-in">
      {!s ? (state.error ? <ErrorNote error={state.error} /> : <Loading />) : (
        <>
          <p className="flex gap-2">{s.enabled ? <CheckCircle2 size={17} className="mt-1 shrink-0 text-ok" aria-hidden /> : <CircleDashed size={17} className="mt-1 shrink-0 text-faint" aria-hidden />}{s.enabled ? `On. ${s.spare_codes_left} of 8 spare codes are left.` : "Off. Your password alone is enough to sign in."}</p>
          <p className="mt-2 max-w-[70ch] text-soft">After the password, SENTINEL X then asks for six digits from an app on your phone. Somebody who learned your password still cannot get in.</p>
          <div className="mt-4 flex flex-wrap gap-2">
            <Button onClick={() => setFirst({ at: "password", off: false })}>{s.enabled ? "Set up a new phone or new codes" : "Turn on"}</Button>
            {s.enabled && <Button kind="danger" onClick={() => setFirst({ at: "password", off: true })}>Turn off</Button>}
          </div>
        </>
      )}
      {first && <Steps first={first} onClose={() => setFirst(null)} />}
    </Panel>
  );
}
