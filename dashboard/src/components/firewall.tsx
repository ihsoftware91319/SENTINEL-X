"use client";

import { useState } from "react";
import type { ActionChange, Device } from "@/lib/api";
import { cannotManage } from "@/lib/facts";
import { useActions, useMe } from "@/lib/hooks";
import { ActionList, Ask } from "./actions";
import { List } from "./inventory";
import { Button, Empty, ErrorNote, Field, Loading, Panel } from "./ui";

const PROFILES = ["Domain", "Private", "Public"] as const;
const ABOUT: Record<(typeof PROFILES)[number], string> = {
  Domain: "Networks managed by an organisation", Private: "Networks you marked as private, such as home", Public: "All others, such as cafés",
};
const picked = (on: boolean) => (on ? "bg-accent! text-accent-ink!" : "");

function State({ device, owner }: { device: Device; owner: boolean }) {
  const profiles = device.capabilities.find((c) => c.key === "firewall.read");
  const known = (profiles?.data.profiles ?? {}) as Record<string, unknown>;
  const blocked = cannotManage(device);
  return (
    <Panel title={`Windows Firewall on ${device.name}`} flush>
      {Object.keys(known).length === 0
        ? <Empty title="Not checked yet">{profiles?.detail ?? "The agent reports the state of the firewall when it starts."}</Empty>
        : (
          <ul>
            {PROFILES.map((name) => (
              <li key={name} className="flex flex-wrap items-center justify-between gap-3 border-t border-line px-4 py-3 first:border-t-0 sm:px-5">
                <div><p className="font-medium">{name} networks</p><p className="text-sm text-soft">{ABOUT[name]}</p></div>
                <div className="flex flex-wrap items-center gap-3">
                  {known[name] === true ? "On" : known[name] === false ? <span className="font-medium text-bad">Off</span> : <span className="text-faint">Not measured</span>}
                  {owner && known[name] === false && blocked === null && <Ask device={device} change={{ kind: "firewall_on", profile: name }}>Turn on</Ask>}
                </div>
              </li>
            ))}
          </ul>
        )}
      {blocked && <p className="border-t border-line px-4 py-3 text-soft sm:px-5">{blocked}</p>}
    </Panel>
  );
}

function NewBlock({ device }: { device: Device }) {
  const [kind, setKind] = useState<"address" | "port" | "program">("address");
  const [value, setValue] = useState("");
  const [protocol, setProtocol] = useState<"tcp" | "udp">("tcp");
  const text = value.trim();
  const change: ActionChange | null = !text ? null
    : kind === "address" ? { kind: "block_address", address: text }
    : kind === "program" ? { kind: "block_program", path: text }
    : /^\d{1,5}$/.test(text) ? { kind: "block_port", port: Number(text), protocol } : null;
  const field = {
    address: { label: "Internet address", placeholder: "203.0.113.7", hint: "One address, not a website name. Addresses in your home network cannot be blocked." },
    port: { label: "Port number", placeholder: "3389", hint: "Other devices can then no longer connect to it. This computer can still use it." },
    program: { label: "Full path of the program", placeholder: "C:\\Games\\game.exe", hint: "In File Explorer, hold Shift, right-click the program and choose “Copy as path”." },
  }[kind];
  return (
    <Panel title="Block something">
      <div role="group" aria-label="What to block" className="mb-4 flex flex-wrap gap-2">
        {([["address", "An address"], ["port", "A port"], ["program", "A program"]] as const).map(([k, label]) => (
          <Button key={k} aria-pressed={k === kind} className={picked(k === kind)} onClick={() => { setKind(k); setValue(""); }}>{label}</Button>
        ))}
      </div>
      <div className="max-w-lg space-y-4">
        <Field {...field} value={value} onChange={(e) => setValue(e.target.value)} autoComplete="off" spellCheck={false} inputMode={kind === "port" ? "numeric" : undefined} />
        {kind === "port" && (
          <div role="group" aria-label="Protocol" className="flex flex-wrap gap-2">
            {(["tcp", "udp"] as const).map((p) => <Button key={p} aria-pressed={p === protocol} className={picked(p === protocol)} onClick={() => setProtocol(p)}>{p.toUpperCase()}</Button>)}
          </div>
        )}
        {/* A new key forgets the answer to the previous value. */}
        {change ? <Ask key={JSON.stringify(change)} device={device} change={change}>Review this block</Ask> : <Button disabled>Review this block</Button>}
      </div>
    </Panel>
  );
}

export function FirewallModule({ devices }: { devices: Device[] }) {
  const me = useMe();
  const actions = useActions();
  const computers = devices.filter((d) => d.platform !== "android");
  const [chosen, setChosen] = useState<string | null>(null);
  const device = computers.find((d) => d.id === chosen) ?? computers.find((d) => d.platform === "windows") ?? computers[0];
  if (!device) return <Panel title="No computer enrolled"><p className="text-soft">Enroll a Windows computer in Device Manager to see its firewall here.</p></Panel>;
  const owner = me.data?.role === "owner";
  const mine = <T extends { device_id: string }>(list: T[] = []) => list.filter((a) => a.device_id === device.id);
  const waiting = mine(actions.data?.waiting), blocks = mine(actions.data?.blocks);
  return (
    <div className="space-y-5">
      {computers.length > 1 && (
        <div role="group" aria-label="Computer" className="flex flex-wrap gap-2 px-4 sm:px-5">
          {computers.map((d) => <Button key={d.id} aria-pressed={d === device} className={picked(d === device)} onClick={() => setChosen(d.id)}>{d.name}</Button>)}
        </div>
      )}
      <State device={device} owner={owner} />
      {actions.isPending ? <Loading /> : <ErrorNote error={actions.error} />}
      {waiting.length > 0 && <Panel title="Waiting" flush><ActionList items={waiting} devices={devices} owner={owner} /></Panel>}
      <Panel title="Blocked by SENTINEL X" flush>
        {blocks.length > 0 ? <ActionList items={blocks} devices={devices} owner={owner} />
          : <Empty title="Nothing is blocked">Blocks you approve appear here, each with an Undo button.</Empty>}
      </Panel>
      {owner && cannotManage(device) === null && <NewBlock key={device.id} device={device} />}
      <Panel title={`All firewall rules on ${device.name}`} flush><List key={device.id} device={device} kind="firewall" /></Panel>
      <p className="max-w-[75ch] text-sm text-faint">SENTINEL X can add blocks, remove its own blocks and turn the firewall on. It cannot open a port, change a rule that something else made, or turn the firewall off. The list is read every 15 minutes and after each change.</p>
    </div>
  );
}
