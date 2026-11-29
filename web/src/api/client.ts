/**
 * Typed API client. Same-origin only: the session cookie is HttpOnly and sent by the browser,
 * so no session token ever touches JavaScript. The CSRF token is held in memory only (never
 * in localStorage/sessionStorage) and attached to state-changing requests.
 */

export class ApiError extends Error {
  constructor(
    readonly status: number,
    readonly detail: string,
    readonly requestId: string | null,
    readonly retryAfter: number | null = null,
    /** Parsed error body, when the server sent one. */
    readonly data: unknown = null,
  ) {
    super(detail);
    this.name = "ApiError";
  }
}

const DEFAULT_TIMEOUT_MS = 10_000;

let csrfToken: string | null = null;
let onUnauthenticated: (() => void) | null = null;

export function setCsrfToken(token: string | null): void {
  csrfToken = token;
}

/** Called when any request returns 401 (session expired or revoked). */
export function setUnauthenticatedHandler(handler: (() => void) | null): void {
  onUnauthenticated = handler;
}

type Method = "GET" | "POST" | "PATCH" | "DELETE";

function describe(body: unknown, status: number): string {
  if (body && typeof body === "object" && "detail" in body) {
    const detail = (body as { detail: unknown }).detail;
    if (typeof detail === "string") return detail;
    if (Array.isArray(detail)) return "Some fields are invalid. Check the form and try again.";
    if (detail && typeof detail === "object" && "message" in detail) {
      const message = (detail as { message: unknown }).message;
      if (typeof message === "string") return message;
    }
  }
  return `Request failed (${status})`;
}

async function request<T>(
  method: Method,
  path: `/api/${string}`,
  body?: unknown,
  options: {
    signal?: AbortSignal;
    allowStatus?: number[];
    skipAuthHandler?: boolean;
  } = {},
): Promise<T> {
  const timeout = AbortSignal.timeout(DEFAULT_TIMEOUT_MS);
  const headers: Record<string, string> = { Accept: "application/json" };
  if (body !== undefined) headers["Content-Type"] = "application/json";
  if (method !== "GET" && csrfToken) headers["X-CSRF-Token"] = csrfToken;

  const resp = await fetch(path, {
    method,
    credentials: "same-origin",
    headers,
    ...(body !== undefined ? { body: JSON.stringify(body) } : {}),
    signal: options.signal ? AbortSignal.any([options.signal, timeout]) : timeout,
  });

  if (resp.status === 204) return undefined as T;
  const data: unknown = await resp.json().catch(() => null);
  if (resp.ok || options.allowStatus?.includes(resp.status)) return data as T;

  if (resp.status === 401 && !options.skipAuthHandler) onUnauthenticated?.();
  const retry = resp.headers.get("retry-after");
  throw new ApiError(
    resp.status,
    describe(data, resp.status),
    resp.headers.get("x-request-id"),
    retry ? Number(retry) : null,
    data,
  );
}

export const api = {
  get: <T>(path: `/api/${string}`, signal?: AbortSignal) =>
    request<T>("GET", path, undefined, signal ? { signal } : {}),
  post: <T>(path: `/api/${string}`, body?: unknown) => request<T>("POST", path, body),
  patch: <T>(path: `/api/${string}`, body: unknown) => request<T>("PATCH", path, body),
  delete: (path: `/api/${string}`) => request<undefined>("DELETE", path),
  raw: request,
};

/** Kept for the readiness probe, which returns a typed body with 503. */
export function apiGet<T>(path: `/api/${string}`, signal?: AbortSignal): Promise<T> {
  return request<T>("GET", path, undefined, {
    allowStatus: [503],
    skipAuthHandler: true,
    ...(signal ? { signal } : {}),
  });
}

// --- API types (mirror app/schemas.py) ---------------------------------------------------

export type TenantRole = "viewer" | "operator" | "approver" | "admin";

export interface User {
  id: string;
  email: string;
  display_name: string;
}

export interface SessionInfo {
  user: User;
  csrf_token: string;
  expires_at: string;
}

export interface Tenant {
  id: string;
  name: string;
  slug: string;
  is_demo: boolean;
  created_at: string;
  my_role: TenantRole;
  my_permissions: string[];
}

export interface Member {
  user_id: string;
  email: string;
  display_name: string;
  role: TenantRole;
  added_at: string;
}

export interface AuditEvent {
  id: string;
  occurred_at: string;
  actor_type: "user" | "agent" | "system";
  actor_id: string | null;
  action: string;
  outcome: "success" | "denied" | "failure";
  resource_type: string | null;
  resource_id: string | null;
  correlation_id: string | null;
  details: Record<string, unknown>;
}

export type AgentStatus = "active" | "suspended" | "revoked";
export type AgentEnvironment = "development" | "staging" | "production";

export interface Credential {
  id: string;
  key_id: string;
  label: string;
  created_at: string;
  expires_at: string;
  revoked_at: string | null;
  last_used_at: string | null;
  state: "active" | "expired" | "revoked";
}

export interface Agent {
  id: string;
  tenant_id: string;
  name: string;
  description: string;
  environment: AgentEnvironment;
  labels: string[];
  granted_scopes: string[];
  status: AgentStatus;
  status_reason: string | null;
  status_changed_at: string | null;
  owner_user_id: string | null;
  owner_display_name: string | null;
  created_at: string;
  active_credentials: number;
}

export interface AgentDetail extends Agent {
  credentials: Credential[];
}

export interface CredentialMinted {
  credential: Credential;
  key: string;
}

export interface Impact {
  action: "agent.suspend" | "agent.revoke" | "credential.revoke";
  agent_id: string;
  agent_name: string;
  credentials_affected: string[];
  pending_approvals_cancelled: number;
  reversible: boolean;
  confirm_with: string;
  applied: boolean;
}

export type RiskTier = "low" | "medium" | "high" | "critical";
export const RISK_TIERS: RiskTier[] = ["low", "medium", "high", "critical"];

export interface ToolVersion {
  id: string;
  version: number;
  adapter: string;
  action: string;
  resource_type: string;
  resource_arg: string | null;
  description: string;
  input_schema: Record<string, unknown>;
  schema_sha256: string;
  risk_tier: RiskTier;
  required_scopes: string[];
  timeout_ms: number;
  rate_limit_per_min: number;
  change_note: string;
  created_at: string;
}

export interface Tool {
  id: string;
  tenant_id: string;
  name: string;
  enabled: boolean;
  created_at: string;
  current: ToolVersion;
}

export interface ToolDetail extends Tool {
  versions: ToolVersion[];
}

export interface Adapter {
  key: string;
  label: string;
  description: string;
  action: string;
  resource_type: string;
  resource_arg: string | null;
  min_risk: RiskTier;
  base_scope: string;
  max_timeout_ms: number;
  default_schema: Record<string, unknown>;
}

/** Problems listed by the server when a tool definition is rejected (422). */
export function toolProblems(data: unknown): string[] {
  if (data && typeof data === "object" && "detail" in data) {
    const detail = (data as { detail: unknown }).detail;
    if (detail && typeof detail === "object" && "problems" in detail) {
      const problems = (detail as { problems: unknown }).problems;
      if (Array.isArray(problems)) return problems.map(String);
    }
  }
  return [];
}

export interface PolicyVersion {
  id: string;
  version: number;
  status: "draft" | "active" | "retired";
  document: { rules: Record<string, unknown>[] };
  sha256: string;
  note: string;
  created_at: string;
  activated_at: string | null;
}

export interface SimulatedDecision {
  effect: "allow" | "deny" | "require_approval";
  reasons: string[];
  matched_rules: string[];
}

export interface SimulationRow {
  agent: string;
  tool: string;
  active: SimulatedDecision | null;
  draft: SimulatedDecision;
  changed: boolean;
}

export type ApprovalState =
  "pending" | "approved" | "denied" | "consumed" | "cancelled" | "expired";

export interface Approval {
  id: string;
  agent_id: string;
  agent_name: string;
  agent_owner_user_id: string | null;
  tool_name: string;
  tool_version: number;
  risk_tier: RiskTier;
  resource_type: string;
  resource_ref: string;
  reason_code: string;
  params_sha256: string;
  params: Record<string, unknown> | null;
  status: ApprovalState;
  requested_at: string;
  expires_at: string;
  decided_by: string | null;
  decided_at: string | null;
  decision_note: string;
  consumed_at: string | null;
  policy_version_id: string | null;
  correlation_id: string | null;
}

export interface ActivityEvent {
  id: string;
  occurred_at: string;
  action: string;
  actor_type: "user" | "agent" | "system";
  actor_id: string | null;
  agent_name: string | null;
  tool: string | null;
  decision: "allow" | "deny" | "require_approval" | null;
  reason_code: string | null;
  outcome: "success" | "denied" | "failure";
  resource_type: string | null;
  resource_id: string | null;
  policy_version_id: string | null;
  bundle_version: string | null;
  approval_id: string | null;
  correlation_id: string | null;
  latency_ms: number | null;
  matched_rules: string[];
}

export interface OverviewMetrics {
  window_start: string;
  generated_at: string;
  active_agents: number;
  suspended_agents: number;
  allowed_24h: number;
  denied_24h: number;
  approval_required_24h: number;
  policy_violations_24h: number;
  pending_approvals: number;
  executions_24h: number;
}

export interface LabStep {
  tool: string;
  arguments: Record<string, unknown>;
  status?: number;
  statuses?: number[];
  decision?: string;
  reason?: string;
  correlation_id?: string | null;
}

export interface LabResult {
  position: number;
  scenario_id: string;
  title: string;
  threat: string;
  outcome: "passed" | "failed" | "skipped";
  expected: { decisions: Record<string, unknown>; executions: Record<string, number> };
  actual: { decisions: Record<string, unknown>; executions: Record<string, number> };
  evidence: { steps: LabStep[] };
  note: string;
}

export interface LabRun {
  id: string;
  started_at: string;
  finished_at: string | null;
  status: string;
  total: number;
  passed: number;
  failed: number;
  skipped: number;
}

export interface LabRunDetail extends LabRun {
  results: LabResult[];
}

export interface Readiness {
  status: "ready" | "unavailable";
  checks: Record<string, "ok" | "fail">;
}

export function formatTimestamp(iso: string): string {
  // dateStyle/timeStyle cannot be combined with timeZoneName (throws), so list fields.
  return new Date(iso).toLocaleString(undefined, {
    year: "numeric",
    month: "short",
    day: "numeric",
    hour: "2-digit",
    minute: "2-digit",
    second: "2-digit",
    timeZoneName: "short",
  });
}
