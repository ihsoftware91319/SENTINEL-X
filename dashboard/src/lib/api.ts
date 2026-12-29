/** Types mirror backend/sentinel_backend/schemas.py. */

export type Capability =
  | "AVAILABLE" | "LIMITED" | "UNAVAILABLE" | "PERMISSION_REQUIRED"
  | "HARDWARE_REQUIRED" | "OS_RESTRICTED" | "FUTURE_COMPATIBLE" | "NOT_TESTED";
export type Evidence = "REAL_OBSERVATION" | "EXTERNAL_INTEL" | "INFERRED" | "DEMO";
export type Presence = "online" | "delayed" | "offline" | "never" | "revoked";

export interface User { id: string; username: string; role: "owner" | "viewer" }
export interface Health { status: "ok"; version: string; setup_required: boolean }

export interface Reading {
  received_at: string;
  evidence: Evidence;
  cpu_percent: number | null;
  memory_percent: number | null;
  memory_total_bytes: number | null;
  disk_percent: number | null;
  disk_total_bytes: number | null;
  battery_percent: number | null;
  battery_charging: boolean | null;
  net_sent_bytes: number | null;
  net_recv_bytes: number | null;
  uptime_seconds: number | null;
}

export interface DeviceCapability {
  key: string;
  status: Capability;
  evidence: Evidence;
  detail: string;
  data: Record<string, unknown>;
  checked_at: string;
}

export interface Device {
  id: string;
  name: string;
  platform: "android" | "windows" | "linux";
  status: "active" | "revoked";
  presence: Presence;
  report_interval_seconds: number;
  manufacturer: string | null;
  model: string | null;
  os_version: string | null;
  agent_version: string;
  key_fingerprint: string;
  key_storage: string;
  enrolled_at: string;
  last_seen_at: string | null;
  capabilities_at: string | null;
  revoked_at: string | null;
  latest: Reading | null;
  capabilities: DeviceCapability[];
}

export type InventoryKind = "processes" | "connections" | "services" | "startup" | "software" | "security_log" | "defender" | "firewall" | "privacy" | "names" | "neighbors" | "hardware";
/** Fields differ per kind and are listed in schemas.py. Null means the device could not read it. */
export type Item = { key: string } & Record<string, string | number | boolean | null>;
export interface Inventory {
  kind: InventoryKind; status: Capability; detail: string; checked_at: string; evidence: Evidence;
  collected_at: string | null; truncated: boolean; items: Item[];
}
export interface Change {
  id: number; kind: InventoryKind; since: string; at: string; evidence: Evidence;
  change: "added" | "removed" | "changed"; name: string; before: Item | null; after: Item | null;
}
export interface ChangePage { items: Change[]; next_before: number | null }

export interface ConnectionHistory {
  /** Times in which lists arrived. Outside of them nothing is known. */
  read: [from: string, to: string][];
  spans: { program: string | null; address: string; first_at: string; last_at: string }[];
  truncated: boolean;
}
/** The private lists, which are read only while they are on. */
export interface ListOptions { names: boolean; neighbors: boolean }
export interface Traffic {
  since: string; measured: boolean; restarts: number;
  /** Known to have moved while no report came, so not in which hour. */
  unplaced_received: number; unplaced_sent: number;
  hours: { at: string; received: number; sent: number }[];
}
export interface HomeDevice {
  id: number; network: string; mac: string; address: string; name: string | null; label: string | null;
  router: boolean; made_up: boolean; state: "first" | "new" | "known"; first_at: string; last_at: string;
}
export interface HistoryState { enabled: boolean; entries: number; oldest_at: string | null; kept_days: number }

export type ThreatLevel = "malicious" | "suspicious" | "unusual";
export type EventState = "open" | "expected" | "resolved";
export interface SecurityEvent {
  id: number; device_id: string; rule: string; level: ThreatLevel; evidence: Evidence;
  title: string; reason: string; action: string;
  facts: { label: string; value: string }[]; seen: string[];
  first_at: string; last_at: string; noticed_at: string; state: EventState; reviewed_at: string | null;
  incident_id: number | null; intel: IntelAnswer[]; offers: { title: string; change: ActionChange }[];
}
export interface IntelAnswer {
  service: string; address: string; verdict: "listed" | "mentioned" | "not_listed"; evidence: Evidence;
  summary: string; checked_at: string;
}
export interface IntelService {
  id: string; name: string; about: string; key_url: string; enabled: boolean; every_address: boolean;
  used_today: number; daily_limit: number; last_ok_at: string | null; problem: string | null; paused_until: string | null;
}
export interface IntelCheck { answers: IntelAnswer[]; problems: string[] }
export interface Incident {
  id: number; device_id: string; origin: "rule" | "owner"; opened_at: string; open: boolean; title: string; level: ThreatLevel;
  shared: string[]; events: SecurityEvent[]; notes: { id: number; at: string; author: string; text: string }[];
}
export interface IncidentPage { items: Incident[]; next_before: number | null }
export interface EventPage { items: SecurityEvent[]; next_before: number | null }
export interface Coverage {
  device_id: string; kind: InventoryKind;
  /** Null means the device never sent this list. */
  status: Capability | null; detail: string | null; collected_at: string | null;
}
export interface Detection {
  open: Record<ThreatLevel, number>;
  open_incidents: number;
  rules: { id: string; name: string; kinds: InventoryKind[] }[];
  coverage: Coverage[];
}

export type ActionChange =
  | { kind: "block_address"; address: string } | { kind: "block_port"; port: number; protocol: "tcp" | "udp" }
  | { kind: "block_program"; path: string } | { kind: "firewall_on"; profile: "Domain" | "Private" | "Public" }
  | { kind: "cut_internet" };
export interface Action {
  id: string; device_id: string; kind: ActionChange["kind"] | "unblock"; title: string; effects: string[];
  target: Record<string, string | number>; origin: "owner" | "policy"; reason: string | null;
  state: "waiting" | "approved" | "sent" | "done" | "failed" | "declined" | "undone" | "expired" | "unconfirmed";
  requested_at: string; expires_at: string; decided_at: string | null; decided_by: string | null; finished_at: string | null;
  result: string | null;
  /** Whether Windows still has the rules. Null when no list has arrived since. */
  present: boolean | null;
  can_undo: boolean;
}
export interface Actions { waiting: Action[]; blocks: Action[]; history: Action[] }
export interface SecondStep { enabled: boolean; spare_codes_left: number }
export interface SecondStepStart { secret: string; link: string }
export interface Policy { id: string; name: string; about: string; enabled: boolean; /** Makes changes without asking. */ automatic: boolean }

export type AnalystSubject = { subject: "question"; question: string } | { subject: "event" | "incident"; subject_id: number } | { /** The id is the number of days. */ subject: "report"; subject_id: 7 | 30 };
export interface Analyst {
  state: "ready" | "no_model" | "not_running"; problem: string | null; models: { name: string; size_bytes: number }[];
  default_model: string | null; remote_models: number; suggested: string; smaller: string;
  /** After this an answer is given up. */
  minutes: number;
  online: OnlineAI;
}
/** The AI on the internet. Its key never comes back. */
export interface OnlineAI { name: string; model: string; key_url: string; enabled: boolean; last_ok_at: string | null; problem: string | null }
/** What one question would send, with private names already replaced. */
export interface AnalystPreview {
  token: string; sent_to: string; model: string; title: string; records: AnalystRecord[]; question: string | null; replaced: number; left_out: number;
  /** The whole request, as it would be sent. */
  body: string;
}
export interface AnalystRecord {
  id: string; kind: "event" | "intel" | "device" | "change" | "item" | "incident" | "note" | "count" | "history"; text: string;
  /** Null for the owner's own note. */
  evidence: Evidence | null;
  device_id: string | null; at: string | null; level: ThreatLevel | null; odd: boolean;
}
interface Statement { text: string; evidence: string[] }
export interface AnalystAnswer {
  id: number; asked_at: string; asked_by: string; subject: "question" | "event" | "incident" | "report"; subject_id: number | null; title: string; model: string;
  /** The company the records were sent to. Null when the model ran on this computer. */
  sent_to: string | null;
  state: "running" | "done" | "failed" | "stopped"; writing: boolean; problem: string | null; records: AnalystRecord[]; gaps: string[]; left_out: number;
  result: { summary: Statement | null; statements: Statement[]; unknown: string[]; steps: (Statement & { id: string; href: string | null })[]; dropped: number } | null;
  finished_at: string | null;
}

export interface Feature {
  id: string;
  module: string;
  name: string;
  classification: "NOW" | "LIMITED" | "ADAPTER" | "VENDOR" | "NOT_POSSIBLE";
  state: "WORKING" | "PARTIAL" | "PLANNED";
  capability: { windows: string | null; android: string | null };
  note: string;
}
export interface Catalog {
  modules: { id: string; name: string; summary: string }[];
  features: Feature[];
}

export type TimelineKind = "found" | "changed" | "decided" | "system";
export interface TimelineEntry {
  /** The record it comes from, such as event-12 or audit-40. */
  id: string; kind: TimelineKind; at: string;
  /** For changes: it happened after this and no later than `at`. */
  since: string | null;
  /** For findings: seen again until then. */
  until: string | null;
  title: string; detail: string; device_id: string | null; level: ThreatLevel | null;
  /** Null for what SENTINEL X wrote about itself in its audit log. */
  evidence: Evidence | null; event_id: number | null; state: EventState | null;
}
export interface Timeline {
  start: string; end: string;
  /** Newest first. */
  entries: TimelineEntry[]; truncated: boolean;
  silences: { device_id: string; start: string; end: string }[];
  /** Before this, nobody knows whether a device was silent. */
  silences_from: string;
}
export type SearchKind = "found" | "note" | "item" | "changed" | "connected" | "decided" | "log";
export interface SearchHit {
  kind: SearchKind; /** Of the record it comes from. For a note, the incident. */ id: string; title: string; detail: string; at: string | null;
  device_id: string | null; level: ThreatLevel | null; evidence: Evidence | null; list: InventoryKind | null;
  /** How many records look the same. */
  count: number;
}
export interface SearchResult { groups: { kind: SearchKind; total: number; hits: SearchHit[] }[]; truncated: boolean }

export interface Notice {
  id: string; kind: "found" | "decision" | "failed" | "silent" | "sign_in" | "arrived"; at: string; title: string; detail: string;
  device_id: string | null; level: ThreatLevel | null; event_id: number | null; new: boolean;
}
export interface Notices { items: Notice[]; new: number; as_of: string }

export interface DiagnosticCheck { name: string; state: "ok" | "warn" | "bad" | "unknown"; text: string; advice: string }
export interface Diagnostics { at: string; server: DiagnosticCheck[]; devices: { device_id: string; checks: DiagnosticCheck[] }[] }

export interface SavedFile { name: string; content: string; sha256: string }
export interface FileCheck { known: boolean; kind: "report" | "evidence" | null; made_at: string | null; start: string | null; end: string | null; log_intact: boolean }

export interface VaultItem { id: string; /** Null when its description is damaged. */ name: string | null; size: number | null; added_at: string | null; damaged: boolean }
export interface Vault {
  state: "none" | "locked" | "open"; folder: string; max_bytes: number; items: VaultItem[];
  /** When it locks by itself, unless it is used before. */
  locks_at: string | null;
}

export interface AuditEntry {
  seq: number;
  at: string;
  actor_type: "user" | "device" | "system" | "anonymous";
  actor_label: string;
  action: string;
  outcome: "success" | "denied";
  target_id: string | null;
  detail: Record<string, unknown>;
  ip: string | null;
}
export interface AuditPage { items: AuditEntry[]; next_before: number | null }
export interface AuditVerification { ok: boolean; entries: number; broken_at: number | null; reason: string | null }

export interface Session {
  id: string; created_at: string; last_seen_at: string; expires_at: string;
  ip: string; user_agent: string; current: boolean;
}
export interface SystemInfo {
  version: string; listen: string; tls: boolean; tls_fingerprint: string | null; phone_address: string | null; phone_fingerprint: string | null; phone_problem: string | null; database: string; database_bytes: number | null;
  data_dir: string; heartbeat_interval_seconds: number; heartbeat_retention_days: number; change_retention_days: number; event_retention_days: number;
  session_idle_minutes: number; session_absolute_hours: number;
}
export interface IssuedCode { id: string; code: string; expires_at: string }
export interface CodeStatus { state: "waiting" | "used" | "expired"; device_id: string | null }

export class ApiError extends Error {
  constructor(readonly status: number, readonly code: string, message: string) {
    super(message);
  }
}

const UNREACHABLE = "Cannot reach the SENTINEL X backend. Check that it is running.";
const failure = (status: number, data: { error?: { code: string; message: string } } | null) =>
  new ApiError(status, data?.error?.code ?? "unknown", data?.error?.message ?? `The backend answered with status ${status}.`);

/** Sends one file to the vault. `fetch` cannot tell how far an upload is. */
export function putIntoVault(file: File, progress: (part: number) => void, signal: AbortSignal): Promise<VaultItem> {
  return new Promise((done, fail) => {
    const r = new XMLHttpRequest();
    r.open("POST", "/api/v1/vault/files");
    r.setRequestHeader("X-Sentinel-Request", "1");
    r.setRequestHeader("X-Sentinel-Name", encodeURIComponent(file.name.toWellFormed()));
    r.setRequestHeader("Content-Type", "application/octet-stream");
    r.responseType = "json";
    r.upload.onprogress = (e) => { if (e.lengthComputable) progress(e.loaded / e.total); };
    r.onload = () => (r.status === 201 ? done(r.response as VaultItem) : fail(failure(r.status, r.response)));
    // Also when the file cannot be read, for example because it is a folder.
    r.onerror = () => fail(new ApiError(0, "unreachable", "This could not be sent. A folder has to be zipped first. Otherwise check that SENTINEL X is running."));
    r.onabort = () => fail(new ApiError(0, "stopped", "Stopped."));
    signal.addEventListener("abort", () => r.abort());
    r.send(file);
  });
}

export async function api<T>(path: string, method = "GET", body?: unknown): Promise<T> {
  let response: Response;
  try {
    response = await fetch(`/api/v1${path}`, {
      method,
      credentials: "same-origin",
      headers: {
        "X-Sentinel-Request": "1",
        ...(body === undefined ? {} : { "Content-Type": "application/json" }),
      },
      body: body === undefined ? undefined : JSON.stringify(body),
    });
  } catch {
    throw new ApiError(0, "unreachable", UNREACHABLE);
  }
  if (response.status === 204) return undefined as T;
  const data = await response.json().catch(() => null);
  if (!response.ok) throw failure(response.status, data);
  return data as T;
}
