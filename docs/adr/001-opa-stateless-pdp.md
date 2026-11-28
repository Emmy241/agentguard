# ADR-001: OPA as a stateless, locked-down, fail-closed policy decision point

Status: Accepted (M0); implemented (M4): fail-closed `decide()`, invariants and rules in Rego, a reference evaluator and a 66-case differential corpus. Date: 2026-11-28.

## Context
The spec requires deny-by-default decisions made outside the LLM, and the service must **fail closed** when the policy service fails. An in-process evaluator is simpler, but it never really "fails", so the fail-closed claim would rest on simulated errors. OPA's REST API can also change policy and data at runtime, which would itself be a bypass path.

## Decision
* **OPA is a separate container** on an internal network that only the API joins. It is required, and **there is no fallback engine**: falling back during an outage would weaken fail-closed.
* **It's stateless.** The Rego code is versioned in `policy/`, mounted read-only and loaded at start. OPA holds no data. Each decision's `input` carries everything needed (agent, tenant, tool version, resource attributes, validated arguments, and the tenant's active rules), built only from server-side records.
* **Its API is locked down.** OPA runs with `--authorization=basic`, and `system_authz.rego` allows only `POST /v1/data/agentguard/decision` and `GET /health`. Policy upload or delete, data writes and ad-hoc queries all get 401.
* **The gateway fails closed** (M4). The client has a 500 ms timeout, ignores proxy variables and doesn't follow redirects. A timeout, connection error, non-200 response, missing `result`, non-string effect or unknown effect each mean **deny**, and the denial is audited.
* **Decisions are traceable.** Each decision returns `bundle_version`. The audit trail records it with the tenant policy version and hash.
* **A Python reference evaluator** of the same semantics exists only as a test oracle (M4). A shared decision corpus runs against both engines, and any divergence fails CI.

## Consequences
* An outage is a real network failure, testable by stopping the container (CI does this from M0).
* There's one more container to run and pin. Rego gets its own CI job (`opa fmt`, `check --strict`, `test`).
* Rules travel in every decision's input. That's fine at MVP scale (tens of rules), and a bundle server would be the next step.
