"use client";

import { useMutation } from "@tanstack/react-query";
import { CircleCheck, ShieldX } from "lucide-react";
import type { FormEvent } from "react";
import { timesLeaked } from "@/lib/leaks";
import { Button, ErrorNote, Field, Panel } from "./ui";

const LINK = "text-accent underline underline-offset-4";

export function LeakCheck() {
  const check = useMutation({ mutationFn: timesLeaked });
  const submit = (e: FormEvent<HTMLFormElement>) => {
    e.preventDefault();
    const form = e.currentTarget;
    check.mutate(String(new FormData(form).get("candidate")));
    form.reset();
  };
  return (
    <div className="space-y-5">
      <Panel title="Check a password">
        <form onSubmit={submit} className="max-w-lg space-y-4">
          <Field label="Password to check" name="candidate" type="password" autoComplete="off" required maxLength={256} hint="It is forgotten as soon as you press the button, and nothing about it is stored." />
          <Button kind="primary" type="submit" busy={check.isPending}>Check this password</Button>
        </form>
        <div className="mt-5 max-w-[65ch]" aria-live="polite">
          <ErrorNote error={check.error} />
          {check.data !== undefined && !check.isPending && (check.data > 0
            ? <div className="flex gap-3"><ShieldX size={20} className="mt-1 shrink-0 text-bad" aria-hidden /><div><p className="font-medium">This password has leaked, {check.data.toLocaleString()} {check.data === 1 ? "time" : "times"}.</p><p className="text-soft">Attackers try leaked passwords first. Change it everywhere you use it, and give each account its own. It does not say whose account it came from.</p></div></div>
            : <div className="flex gap-3"><CircleCheck size={20} className="mt-1 shrink-0 text-ok" aria-hidden /><div><p className="font-medium">This password is in no leak that Pwned Passwords knows.</p><p className="text-soft">That does not make it a strong password. A short or simple one can still be guessed.</p></div></div>)}
        </div>
      </Panel>
      <Panel title="What is sent, and what is not">
        <ul className="max-w-[70ch] list-disc space-y-2 pl-5 text-soft">
          <li>Your browser turns the password into a fingerprint of 40 characters. The password stays in this page.</li>
          <li>Only the first 5 characters go out, to the free service Pwned Passwords. It answers with every leaked fingerprint that begins like that, usually hundreds.</li>
          <li>Your browser looks for the full fingerprint in that list. The service cannot tell which password you meant or whether it was found.</li>
          <li>It does see that someone at your internet address asked. Nothing is sent until you press the button.</li>
        </ul>
      </Panel>
      <Panel title="Was my email address in a leak?">
        <p className="max-w-[70ch] text-soft">SENTINEL X cannot check that by itself, because the service behind it wants a paid key and would learn your address. You can ask it yourself for free at <a href="https://haveibeenpwned.com" target="_blank" rel="noreferrer" className={LINK}>haveibeenpwned.com</a>.</p>
      </Panel>
    </div>
  );
}
