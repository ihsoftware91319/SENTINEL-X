"use client";

import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Shield } from "lucide-react";
import { useRouter } from "next/navigation";
import { useEffect, useState, type FormEvent } from "react";
import { Island } from "@/components/island";
import { api, ApiError, type Health, type User } from "@/lib/api";
import type { Place, Space } from "@/lib/space";
import type { Inset } from "@/lib/world";
import { Button, ErrorNote, Field, Loading } from "@/components/ui";

const EMPTY: Space = { bodies: [], hub: false, edge: 0, past: false }, NOWHERE: Place = {}, stay = () => undefined;
const INSET: Inset = { left: 480, right: 0, top: 20, bottom: 20 }, NARROW: Inset = { left: 0, right: 0, top: 0, bottom: 0 };

export default function Login() {
  const [wide, setWide] = useState(false);
  useEffect(() => setWide(window.innerWidth >= 1024), []);
  const router = useRouter();
  const client = useQueryClient();
  const health = useQuery({ queryKey: ["health"], queryFn: () => api<Health>("/health") });
  const [mismatch, setMismatch] = useState(false);
  const setup = health.data?.setup_required ?? false;
  const submit = useMutation({
    mutationFn: (body: Record<string, string>) => api<User>(setup ? "/auth/setup" : "/auth/login", "POST", body),
    onSuccess: (user) => {
      client.clear();
      client.setQueryData(["me"], user);
      router.replace("/");
    },
  });

  // The backend asks for it only after the right password. A wrong code keeps the question open.
  const refusal = submit.error instanceof ApiError ? submit.error.code : null;
  const [codeAsked, setCodeAsked] = useState(false);
  useEffect(() => { if (refusal === "code_needed" || refusal === "wrong_code") setCodeAsked(true); else if (refusal === "bad_credentials") setCodeAsked(false); }, [refusal]);

  const onSubmit = (e: FormEvent<HTMLFormElement>) => {
    e.preventDefault();
    const { repeat, ...body } = Object.fromEntries(new FormData(e.currentTarget)) as Record<string, string>;
    const differs = setup && repeat !== body.password;
    setMismatch(differs);
    if (!differs) submit.mutate(body);
  };

  return (
    <main className="relative min-h-dvh overflow-hidden">
      <div className="fixed inset-0"><Island space={EMPTY} place={NOWHERE} inset={wide ? INSET : NARROW} go={stay} /></div>
      <div className="shade-side relative flex min-h-dvh max-w-xl flex-col justify-center px-6 py-12 sm:pr-28 sm:pl-14">
      <p className="mb-8 flex items-center gap-2 font-display font-semibold"><Shield size={20} className="text-accent" aria-hidden /> SENTINEL X</p>
      {health.isPending ? <Loading label="Contacting the backend" /> : health.error ? (
        <div className="space-y-4"><ErrorNote error={health.error} /><Button onClick={() => void health.refetch()}>Try again</Button></div>
      ) : (
        <form onSubmit={onSubmit} className="space-y-5">
          <div>
            <h1 className="text-3xl leading-tight font-semibold">{setup ? "Create the owner account" : "Sign in"}</h1>
            {setup && <p className="mt-1 text-soft">The setup token is printed in the window where the backend is running.</p>}
          </div>
          {setup && <Field label="Setup token" name="setup_token" required autoComplete="off" spellCheck={false} />}
          <Field label="Username" name="username" required autoComplete="username" autoCapitalize="none" spellCheck={false}
            {...(setup ? { pattern: "[A-Za-z0-9_.\\-]{3,64}", title: "3 to 64 letters, digits, dots, dashes or underscores" } : {})} />
          <Field label="Password" name="password" type="password" required autoComplete={setup ? "new-password" : "current-password"}
            {...(setup ? { minLength: 12, hint: "At least 12 characters. There is no online recovery." } : {})} />
          {codeAsked && <Field label="Code from your authenticator app" name="code" autoFocus required minLength={6} maxLength={11} autoComplete="one-time-code" spellCheck={false} hint="Or one of your spare codes, if your phone is not here." />}
          {setup && <Field label="Repeat password" name="repeat" type="password" required autoComplete="new-password" />}
          {mismatch ? <p role="alert" className="text-sm text-bad">The passwords do not match.</p> : refusal !== "code_needed" && <ErrorNote error={submit.error} />}
          <Button kind="primary" type="submit" busy={submit.isPending} className="w-full">{setup ? "Create account" : "Sign in"}</Button>
        </form>
      )}
      </div>
    </main>
  );
}
