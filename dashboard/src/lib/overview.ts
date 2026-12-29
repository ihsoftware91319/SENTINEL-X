import type { DiagnosticCheck, InventoryKind, Notice, SearchHit, SearchKind } from "./api";
import { placeHref } from "./space";

/** Search, notices and diagnostics in words, and where each result leads. */

export const GROUP: Record<SearchKind, string> = {
  found: "Findings", note: "Your notes", item: "On your devices now", changed: "Changes", connected: "Earlier connections", decided: "Decisions", log: "Audit log",
};

const LIST_PAGE: Partial<Record<InventoryKind, string>> = { connections: "/m/network", firewall: "/m/firewall", privacy: "/m/privacy", defender: "/m/threats", security_log: "/m/threats", names: "/names", neighbors: "/home", hardware: "/hardware" };

export function hitHref(h: Pick<SearchHit, "kind" | "id" | "list">): string {
  switch (h.kind) {
    case "found": return `/m/forensics?entry=event-${h.id}`;
    case "changed": return `/m/forensics?entry=change-${h.id}`;
    case "note": return "/m/threats";
    case "item": return (h.list && LIST_PAGE[h.list]) ?? "/m/windows";
    case "connected": return "/m/network";
    case "decided": return "/m/automation";
    case "log": return "/audit";
  }
}

export function noticeHref(n: Pick<Notice, "kind" | "device_id" | "event_id">): string {
  if (n.kind === "found" && n.device_id && n.event_id) return placeHref({ device: n.device_id, event: n.event_id });
  if (n.kind === "decision" || n.kind === "failed") return "/m/automation";
  if (n.kind === "silent" && n.device_id) return `/devices/view?id=${n.device_id}`;
  return n.kind === "arrived" ? "/home" : "/audit";
}

/** One sentence over all checks. What could not be checked is said, and is not counted as fine. */
export function verdict(checks: DiagnosticCheck[]): { state: DiagnosticCheck["state"]; text: string } {
  const n = (s: DiagnosticCheck["state"]) => checks.filter((c) => c.state === s).length;
  const bad = n("bad"), warn = n("warn"), unknown = n("unknown"), things = (x: number) => `${x} ${x === 1 ? "thing" : "things"}`;
  const rest = unknown ? ` ${things(unknown)} could not be judged.` : "";
  if (bad) return { state: "bad", text: `${things(bad)} ${bad === 1 ? "is" : "are"} broken.${warn ? ` ${things(warn)} ${warn === 1 ? "needs" : "need"} a look.` : ""}` };
  if (warn) return { state: "warn", text: `${things(warn)} ${warn === 1 ? "needs" : "need"} a look.${rest}` };
  return checks.length > unknown ? { state: "ok", text: `SENTINEL X itself works.${rest}` } : { state: "unknown", text: "Nothing could be checked." };
}
