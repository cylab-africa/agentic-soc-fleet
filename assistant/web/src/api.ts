// Thin client for the backend's JSON API. Same origin; the session cookie is
// HttpOnly, so the page never sees a credential.

export class ApiError extends Error {
  constructor(public status: number, message: string) { super(message); }
}

async function request<T>(method: 'GET' | 'POST', path: string, body?: unknown): Promise<T> {
  const res = await fetch(path, {
    method,
    credentials: 'same-origin',
    headers: {
      Accept: 'application/json',
      // Required by the backend on POST: proves the request came from this page
      'X-Requested-With': 'soc-assistant',
      ...(body !== undefined ? { 'Content-Type': 'application/json' } : {}),
    },
    body: body !== undefined ? JSON.stringify(body) : undefined,
  });
  let data: unknown = null;
  try { data = await res.json(); } catch { /* empty body */ }
  if (!res.ok) {
    const msg = (data as { error?: string } | null)?.error || `Request failed (HTTP ${res.status}).`;
    if (res.status === 401 && path !== '/api/login') window.dispatchEvent(new Event('soc:signed-out'));
    throw new ApiError(res.status, msg);
  }
  return data as T;
}

export const get = <T,>(path: string) => request<T>('GET', path);
export const post = <T,>(path: string, body?: unknown) => request<T>('POST', path, body ?? {});

export interface Me { username: string; full_name: string; expires: string; idle_minutes: number; kibana_url: string;
  // The second sign-in step still owed, or 'ok'
  mfa: 'ok' | 'verify' | 'enroll'; totp: { enabled: boolean; enrolled: boolean };
  // The installed build, e.g. "v0.3-4abaaf2 (built 2026-12-14 09:41 UTC)"
  version?: string | null }
export interface MfaAdmin { enabled: boolean; changed_by: string | null; changed_at: string | null;
  users: { username: string; enrolled_at: string | null; last_used: string | null }[] }

export interface FleetNode {
  node_uid: string; hostname: string; ips: string[]; macs: string[];
  enrolled_as?: string; names?: string[];
  host_id?: string | null; host_id_reported?: string | null; host_id_shared?: boolean;
  registered_at: string | null; last_seen: string | null;
  queued: number; waiting: number; in_progress: number; oldest_queued: string | null;
  exec_status?: ExecStatus | null;
  // The version of the code the node runs (its latest poll); null before v0.3.0
  version?: NodeVersion | null;
}
export interface LedgerRow { seq: number; ts: string; event: string; node_uid: string | null; task_id: string | null; data: string | null }
export interface FleetNetwork {
  networks: { cidr: string; rules: boolean | null }[];
  ports: string[];
  ufw_installed: boolean; ufw_enabled: boolean | null;
  checked_at: string | null;
  other_rules: string[]; open_to_anyone: string[];
  change_with: string;
}
export interface Fleet {
  nodes: FleetNode[];
  network?: FleetNetwork;
  expired: { id: string; hostname: string | null; enqueued_at: string; expires_at: string; expired_at: string }[];
  case_tasks: { task_id: string; case_id: string; node: string; rules: string; severity: string; alerts: number;
                last_dispatched_at: string; expiry_reported: number }[];
  ledger: { ok: boolean; entries: number; broken_seq: number | null; recent: LedgerRow[] };
}

export interface User { username?: string | null; full_name?: string | null }
export interface CaseSummary {
  id: string; title: string; status: string; severity: string; tags: string[];
  created_at: string; updated_at: string | null; closed_at: string | null;
  created_by: User | null; closed_by: User | null; totalAlerts: number; totalComment: number;
}
export interface CaseDetail {
  case: CaseSummary & { description: string; settings?: { syncAlerts?: boolean } };
  comments: { id: string; comment: string; created_at: string; created_by: User | null }[];
  alerts: { id: string; index: string; attached_at: string }[] | null;
  fleet_tasks: { task_id: string; node: string; severity: string; rules: string[] }[];
  directive_node: { node_uid: string; name: string } | null;
  remediation_on?: boolean;     // false: read-only mode, or remediation not set up
  kibana_url: string;
}

export interface ReportSummary { task_id: string; node_id: string; status: string; received: string; preview: string; case_id: string | null }
export interface OpenedCase { case_id: string; case_url: string; opened_by: string; opened_at: string; severity: string;
  node: string; verdict: string }
export interface Report { task_id: string; node_id: string; status: string; received: string; findings: string;
  case: { case_id: string; case_url: string; node: string; rules: string[]; severity: string } | null;
  opened_case: OpenedCase | null; can_open_case: boolean }
export interface ReportCaseDraft { title: string; description: string; tags: string[]; severity: string;
  default_severity: string; node: string; verdict: string; confidence: string }

export type SiemDoc = Record<string, unknown> & { _id: string };

export interface AnalystDecision { case_id: string; host: string; title: string; url: string; opened_at: string;
  closed_at: string; closed_by: string | null; ai_verdict: string | null; comments: { author: string; at: string; text: string }[] }
export interface MemoryIndex { current: string; days: string[]; analyst_decisions: AnalystDecision[] }

export type RunJob = 'triage' | 'investigate' | 'both' | 'report' | 'case' | 'now';
export interface RunStep { script: string; exit_code: number | null; started_at: string | null; finished_at: string | null }
export interface RunStatus {
  id: string; job: RunJob; requested_by: string; requested_at: string;
  state: 'queued' | 'running' | 'finished' | 'failed' | 'skipped' | 'refused';
  started_at: string | null; finished_at: string | null; steps: RunStep[]; note: string | null;
  report_id?: string | null; report_host?: string | null;
}
export interface RunIndex { enabled: boolean; reason: string | null; can_run: boolean; required: string; busy: boolean; runs: RunStatus[] }
export interface RunLog { run: RunStatus; log: string; offset: number; truncated: boolean }

export interface ChatQuery { id: string; name: string; args: Record<string, unknown>; rows: number; error?: string | null; text: string }
export interface ChatTurn { question: string; answer: string; evidence: string[]; queries: ChatQuery[]; follow_up: string[]; at: string }
export interface ChatState { enabled: boolean; reason: string | null; history: ChatTurn[]; running: { id: string; question: string } | null }
export type ChatEvent =
  | { type: 'step'; n: number; of: number }
  | { type: 'tool'; id: string; name: string; args: Record<string, unknown>; rows: number; error: string | null }
  | { type: 'answer'; text: string; evidence: string[]; queries: ChatQuery[]; follow_up: string[] }
  | { type: 'error'; message: string };
export interface ChatPoll { events: ChatEvent[]; next: number; done: boolean; question: string }
export type ChatFocus = { kind: 'case' | 'investigations' | 'correlations'; id: string };

export interface SettingItem {
  key: string; category: string; type: 'int' | 'bool' | 'choice' | 'url' | 'path' | 'string' | 'list' | 'secret';
  default: string | null; default_note: string | null; description: string; choices: string[] | null;
  min: number | null; required: boolean | null; managed: boolean; source: 'env' | 'default';
  set_as: string | null; value: string | null; is_set?: boolean;
}
export interface SettingsView {
  enabled: boolean; reason: string | null; categories: { id: string; title: string }[]; settings: SettingItem[];
  other: { key: string; value: string | null; is_set: boolean | null }[];
  snapshot_at: string | null; modified: string | null; env_file: string | null; error: string | null;
  stale: boolean; can_edit: boolean; admin_requirement: string;
}

export interface NoteScope { hosts: string[]; networks: string[]; sources?: string[]; alerts: string[]; expires_at: string | null;
  unmatched_networks?: string[] }
export interface AnalystNote extends NoteScope { id: string; text: string; scope: string; state: 'active' | 'removed' | 'replaced' | 'merged';
  created_by: string; created_at: string; edited_by?: string; changed_by?: string; changed_at?: string; active: boolean;
  source?: { case_id: string; title: string | null }; merged_from?: string[];
  applied: number | null; last_applied: string | null; review: boolean }
export interface NoteProposal extends NoteScope { key: string; text: string; by_model: boolean; updates?: string; case_id: string; title: string; url: string | null;
  host: string; closed_by: string | null; closed_at: string; comments: { author: string; at: string; text: string }[];
  scope_repaired?: string[] }
export interface NoteMerge extends NoteScope { id: string; ids: string[]; text: string; reason: string }
export interface NotesView { enabled: boolean; reason: string | null; stale: boolean; notes: AnalystNote[]; proposals: NoteProposal[];
  merges: NoteMerge[]; review_days: number; can_add: boolean; is_admin: boolean; me: string }
export interface QueueEntry { host: string; state: 'queued' | 'running' | 'done' | 'failed' | 'expired' | 'skipped'; requested_by: string | null;
  urgent: boolean; queued_at: string | null; not_before: string | null; started_at: string | null; finished_at: string | null;
  attempts: number; note: string | null; report_ids: string[]; position?: number; score?: number; ready?: boolean }
export interface QueueView { entries: QueueEntry[]; recent?: QueueEntry[]; updated?: string; max_per_hour?: number; missing?: boolean }
export interface DirectivePreview { ok: true; node: string; node_uid: string; last_seen: string | null; task_id_example: string; ttl_hours: number; case_id: string | null; directive: string }
export interface DirectiveResult { ok: true; task_id: string; node: string; expires_at: string; depth: number; case_id: string | null }

export interface NodeVersion { version: string; built: string | null; source?: 'poll' | 'install' }
export interface ExecStatus { live?: boolean; contained?: boolean; contained_since?: string | null; confirmed?: boolean;
                              auto_released_at?: string | null; released_at?: string | null; updated_at?: string | null;
                              policy_version?: number; platform?: string; actions?: string[];
                              exec_mode?: 'orchestrator' | 'dry-run' }
export interface RemediationArg { name: string; type: string; choices: string[] | null; label: string; optional?: boolean }
export interface RemediationAction { op: string; describe: string; args: RemediationArg[]; category?: string | null; mitre?: string | null;
                                     undo?: string | null; platforms?: string[]; preview?: Record<string, string[]>; is_undo?: boolean }
export interface RemediationNode { node_uid: string; hostname: string; enrolled_as: string; last_seen: string | null; exec_status: ExecStatus | null;
                                   actions?: string[]; platform?: string | null; policy_version?: number | null;
                                   effective_live?: boolean | null; version?: NodeVersion | null }
export interface RemediationFleet { enabled?: boolean; live: boolean; changed_by: string | null; changed_at: string | null }
export interface RemediationSettings extends RemediationFleet {
  available: boolean; reason: string | null; enabled: boolean; nodes_pinned: number; nodes_older: number;
}
export interface RemediationRecord {
  id: string; node_uid: string; hostname: string; op: string; args: Record<string, string | number | boolean>; reason: string;
  case_id: string | null; requested_by: string; requested_at: string;
  state: 'approving' | 'refused' | 'queued' | 'delivered' | 'done' | 'expired' | 'unknown';
  error: string | null; queued_at: string | null; expires_at: string | null; delivered_at: string | null;
  result: { code: number; verdict: string; outcome: string; message: string } | null; result_at: string | null;
}
export interface RemediationView {
  enabled: boolean; reason: string | null; can_remediate: boolean; role: string; contain_allow: string;
  actions: RemediationAction[]; nodes: RemediationNode[]; history: RemediationRecord[]; fleet: RemediationFleet;
}
export interface RemediationUndoes { id: string; op: string; args: Record<string, string | number | boolean>; requested_by: string | null; requested_at: string | null }
export interface RemediationPreview {
  node_uid: string; hostname: string; op: string; describe: string; args: Record<string, string | number | boolean>; reason: string;
  case_id: string | null; live: boolean | null; contained: boolean | null; last_seen: string | null; warnings: string[];
  contain_allow: string | null; undo?: string | null; dry_run?: boolean; undoes?: RemediationUndoes | null; platform?: string | null; commands?: string[];
}
export interface RemediationResult extends RemediationPreview { id: string; state: RemediationRecord['state']; error: string | null; expires_at: string | null }
