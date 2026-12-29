"use client";

import { useQuery } from "@tanstack/react-query";
import { CheckCircle2, CircleDashed, TriangleAlert } from "lucide-react";
import Link from "next/link";
import { api, type Device, type IntelService } from "@/lib/api";
import { ago } from "@/lib/facts";
import { useNow } from "@/lib/hooks";
import { useAnalyst } from "./analyst";
import { ErrorNote, Loading, Panel } from "./ui";

interface Entry { name: string; about: string; sent: string; state: "on" | "off" | "trouble" | "asked"; text: string; href?: string; go?: string }

const ICON = { on: ["text-ok", CheckCircle2], off: ["text-faint", CircleDashed], trouble: ["text-warn", TriangleAlert], asked: ["text-faint", CircleDashed] } as const;

function List({ title, items }: { title: string; items: Entry[] }) {
  return (
    <Panel title={title} flush>
      <ul>
        {items.map((e) => {
          const [tone, Icon] = ICON[e.state];
          return (
            <li key={e.name} className="flex flex-wrap items-start justify-between gap-3 border-t border-line px-4 py-4 first:border-t-0 sm:px-5">
              <div className="min-w-0 flex-1 basis-64">
                <h3 className="font-medium">{e.name}</h3>
                <p className="max-w-[70ch] text-soft">{e.about}</p>
                <p className="max-w-[70ch] text-soft"><span className="text-ink">What it gets:</span> {e.sent}</p>
                <p className="mt-1 flex gap-2 text-sm"><Icon size={15} className={`mt-1 shrink-0 ${tone}`} aria-hidden /><span className="min-w-0 break-words">{e.text}</span></p>
              </div>
              {e.href && <Link href={e.href} className="inline-flex min-h-10 items-center text-accent underline underline-offset-4">{e.go}</Link>}
            </li>
          );
        })}
      </ul>
    </Panel>
  );
}

export function IntegrationsHub({ devices }: { devices: Device[] }) {
  const now = useNow(), analyst = useAnalyst();
  const intel = useQuery({ queryKey: ["intel"], queryFn: () => api<IntelService[]>("/intel"), refetchInterval: 60_000 });
  if (intel.isPending || analyst.isPending) return <Loading />;
  if (!intel.data || !analyst.data) return <ErrorNote error={intel.error ?? analyst.error} />;
  const a = analyst.data, online = a.online;
  const last = (at: string | null) => (at ? `Last answer ${ago(at, now).toLowerCase()}.` : "No answer yet.");
  const internet: Entry[] = [
    ...intel.data.map((s): Entry => ({
      name: s.name, about: s.about, sent: "One internet address at a time. Never which computer, program or account it is about.",
      state: !s.enabled ? "off" : s.problem ? "trouble" : "on",
      text: !s.enabled ? "Off. Nothing is sent." : s.problem ?? `On. ${last(s.last_ok_at)}`, href: "/m/threats", go: s.enabled ? "Change" : "Set up",
    })),
    {
      name: `${online.name} (AI on the internet)`, about: `Answers questions about your records with the model ${online.model}.`,
      sent: "Only what you saw and sent yourself, with private names replaced.",
      state: !online.enabled ? "off" : online.problem ? "trouble" : "on",
      text: !online.enabled ? "Off. Nothing is sent." : online.problem ?? `On. ${last(online.last_ok_at)}`, href: "/m/analyst", go: online.enabled ? "Change" : "Set up",
    },
    { name: "Pwned Passwords", about: "Knows passwords that were stolen from websites.", sent: "The first 5 of 40 characters of a fingerprint, never the password.", state: "asked", text: "Asked only when you press the button there.", href: "/leaks", go: "Open" },
  ];
  const defender = devices.filter((d) => d.platform === "windows").map((d) => ({ d, c: d.capabilities.find((c) => c.key.startsWith("defender")) })).filter((x) => x.c);
  const here: Entry[] = [
    { name: "Ollama (AI on this computer)", about: "Runs a language model without the internet.", sent: "Your records, inside this computer.", state: a.state === "ready" ? "on" : "off", text: a.state === "ready" ? `Ready with ${a.models.length} ${a.models.length === 1 ? "model" : "models"}.` : a.problem ?? "Not set up.", href: "/m/analyst", go: "Open" },
    ...defender.map(({ d, c }): Entry => ({ name: `Microsoft Defender on ${d.name}`, about: "SENTINEL X reads its state and its detections. It does not replace it.", sent: "Nothing.", state: c!.status === "AVAILABLE" ? "on" : "trouble", text: c!.detail || "Reported by the agent.", href: "/m/threats", go: "See detections" })),
    { name: "Zero Lifestyle Qube watch", about: "No public way for apps to read its data was found. Whether it is connected to the phone is all that could be known.", sent: "Nothing.", state: "off", text: "Not tested with a real watch.", href: "/m/wearable", go: "Details" },
  ];
  return (
    <div className="space-y-5">
      <List title="On the internet" items={internet} />
      <List title="On your own devices" items={here} />
      <p className="max-w-[75ch] px-4 text-sm text-faint sm:px-5">SENTINEL X connects to no other service. There is no account, no telemetry and no automatic update check.</p>
    </div>
  );
}
