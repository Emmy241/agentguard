# Architecture

AgentGuard is a modular monolith (`api`) with three supporting services. The full design and milestone plan are in [PLAN.md](../PLAN.md). This page describes what exists now and the boundaries that later milestones must keep.

## Containers and networks

| Service | Networks | Purpose | Notes |
|---|---|---|---|
| `web` | app | nginx serving the React build, proxying `/api/*` and `/gateway/*` | Only published port, bound to `127.0.0.1`. Strips `Cookie` from gateway requests |
| `api` | app, pdp, tools | FastAPI: the management API for humans, the gateway API for agents (from M2) | Connects to the DB as the least-privilege role |
| `migrate` | app | One-shot: `alembic upgrade head`, then `provision-app-role` | The only service that uses the owner credentials |
| `db` | app | PostgreSQL 17 | Not published |
| `opa` | pdp (internal) | Stateless policy decision point | API restricted to decisions and health by `system_authz.rego` |
| `tool-services` | tools (internal) | Mock tools with synthetic data: `customer_lookup`, `document_search` (includes injected documents), `email_send` (mock outbox), `ticket_create`; plus a token-protected execution counter | Receives only its own tokens, never the API's secrets. A token for one tool is refused by every other |

`pdp` and `tools` are `internal: true`, so they have no route to the internet. `web` can't reach `opa` or `tool-services`, and CI checks this on every run.

## Hardening applied to every container

The filesystem is read-only, with a tmpfs `/tmp`. Containers run with `no-new-privileges` and drop all capabilities. Our own images run as a non-root user (uid 10001, or 101 for nginx) and apply OS security updates at build time. Third-party images are pinned by digest.

## Request handling (management API)

`RequestContextMiddleware` handles every request:

1. It assigns or accepts a log-safe request ID.
2. It adds security headers (strict CSP, `nosniff`, `DENY` framing, `no-store`).
3. It logs a structured line (path only, never the query string).
4. It turns any unhandled exception into a generic 500 that keeps the headers and request ID.

Validation errors echo field locations and never the submitted input. Logs pass through the central redactor.

## Gateway identity (ADR-002)

`/gateway/v1/*` uses bearer agent keys only (`agk_<key_id>.<secret>`). The API looks up the credential by key ID and compares the secret's SHA-256 in constant time. It then checks credential revocation and expiry and the agent's status, all read from Postgres on every request, so suspension and revocation apply to the next call. Every failure returns the same 401, except a suspended agent, which gets 403 `agent_suspended`. Failures are rate-limited per client IP. Session cookies are never accepted here, and agent keys are never accepted on `/api/*`.

## Tool registry

A tool is a tenant-scoped name bound to one adapter from the closed catalogue in `api/app/adapters/catalog.py`. The adapter fixes four things: the resource argument the gateway checks, the fields that may be forwarded, a minimum risk tier and base scope, and a timeout ceiling. The tool's input schema is validated as untrusted metadata (`api/app/domain/tool_schema.py`) and stored normalised with a SHA-256. Every change inserts a new row in `tool_versions`. That table is immutable twice over: a trigger blocks edits, and the runtime role can only `SELECT` and `INSERT` it. Approvals in M5 bind to a version ID.

## Gateway pipeline (M4)

`POST /gateway/v1/invoke` is handled by `app/services/gateway.py`, the only module allowed to import the tool client. The steps, in order:

1. **Identity:** resolved from the agent key.
2. **Tool:** looked up by name in the agent's tenant (`unknown_tool` otherwise).
3. **Arguments:** validated strictly against the current tool version (`schema_violation`).
4. **Resource:** resolved in the directory. Unknown and other-tenant resources look identical.
5. **Decision:** OPA decides from server-side input only, through `decide()`, which never raises and turns any problem into `policy_unavailable`.
6. **Approval:** a `require_approval` decision returns 202 and nothing runs.
7. **Audit:** the decision row is committed. If that fails the response is 503 and nothing runs.
8. **Rate limit:** an atomic UPSERT counter (429 when exceeded).
9. **Execution:** the per-tool token, the tenant header from the identity, a timeout, a response cap and no redirects.
10. **Outcome audit:** latency, size and SHA-256, never the payload.

Every audit row records the actor, tool version, resource, decision, reason, policy version and hash, bundle version, params hash and correlation ID.

## Approvals (ADR-003, M5)

When the decision is `require_approval`, the gateway stores an `approvals` row and commits it together with the audited decision. The row holds the agent, key ID, tool version, canonical arguments and their SHA-256, resource, policy version and expiry, and the response is `202` with the `approval_id`. An approver decides in the UI: the agent's owner can't decide, and approving requires typing the first 8 characters of the hash. The agent then repeats the identical call with `approval_id`. The policy is evaluated again, and the approval is consumed by a single `UPDATE … WHERE` on every binding, in the same transaction as the audited decision. A trigger keeps bindings immutable and terminal states final.

## Test Lab, Activity and Overview (M6)

`POST /api/tenants/{t}/lab/runs` (permission `lab.run`) runs the scenarios in `app/lab/runner.py`. Each scenario mints an ephemeral agent (no owner) and drives `CompromisedAgent`, which reads documents and obeys the instructions in them: it emails every address it finds, looks up every customer ID, smuggles `tenant_id`, and reuses approval IDs. All of this goes over HTTP to the gateway's real endpoint, so the lab exercises identity, schema, resources, OPA, approvals, rate limits and audit exactly as an agent would. Each scenario is judged twice: by the decisions the gateway returned, and by the change in the tool services' independent execution counter (`/lab/executions`, `TOOL_LAB_TOKEN`). A scenario passes only when both match its expectation. One run per tenant is enforced by a partial unique index, runs abandoned by a crash are reclaimed after 10 minutes, every lab agent is revoked in a `finally`, and the run is audited as `lab.run`.

`GET /activity` filters the append-only audit trail by action, decision, reason, agent, tool and time window. `GET /overview` counts agents, decisions, policy violations, executions and pending approvals. Each Overview tile links to the Activity filter that returns exactly the records it counted, and the tests assert those numbers are equal.

## Finding export (M7)

`GET /api/tenants/{t}/export?format=finding-exchange-v1` (permission `tenant.read`, audited as `findings.export`) builds a [finding-exchange v1](../contracts/finding-exchange/v1/README.md) document in `app/services/finding_export.py`:
* Each lab scenario becomes a finding about the gateway: `open` if it failed, `resolved` if it was re-tested and held, `not_retested` if it was skipped.
* Policy violations are grouped per agent, tool and deny rule.

Only audited metadata leaves the system, because arguments are never stored. Display text is sanitised to the schema's title rules, and `test_finding_export.py` validates every exported document against the vendored schema.

## Readiness

`/api/healthz` is liveness only. `/api/readyz` checks both PostgreSQL and OPA (`GET /health`), each with a short timeout, and returns 503 naming the failed dependency but no error details. A missing PDP makes the service not ready, because from M4 every gateway call would be denied.

## Policy engine boundary (ADR-001)

* **Rego location:** the Rego code is in `policy/`, mounted read-only.
* **No stored data:** OPA holds no data; each decision's input is built by the gateway from server-side records.
* **API lockdown:** OPA runs with `--authorization=basic`, and `system_authz.rego` allows only `POST /v1/data/agentguard/decision` and `GET /health`. Uploading, deleting or reading policy or data returns 401. So something that reaches the `pdp` network still can't replace the policy.
* **Bundle version:** every decision carries `bundle_version` for the audit trail.

## Database roles (ADR-004)

The owner runs migrations. The API connects as a role that has no DDL rights, owns nothing and can't escalate. From M1 it can also only `INSERT`/`SELECT` the audit table.
