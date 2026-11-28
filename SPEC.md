# AgentGuard — AI Agent Identity & Security Gateway

## Product objective
A security gateway for tool-using AI agents. It enforces agent identity, scoped permissions, policy decisions, human approvals and auditable tool execution outside the LLM.

## Target users
Security engineers, application/cloud engineers and technology/cyber risk practitioners.

## Technology baseline
FastAPI, Python 3.12+, PostgreSQL, React, TypeScript, Docker Compose, OPA (optional policy decision point), pytest, Playwright, GitHub Actions.

## Functional scope
- Agent registry with unique identity, owner, tenant, environment, status and credential rotation/revocation.
- Tool registry with JSON input schema, risk tier, permission scopes, resource types, timeout and rate limits.
- Deny-by-default policy evaluation over agent, tenant, tool, action, resource and context.
- Approval workflow for high-risk actions, bound to exact parameters, resource and expiry.
- Execution gateway that only invokes registered tools using server-side scoped credentials.
- Audit history for allow/deny/approval decisions, policy version, actor, resource and correlation ID.
- Local adversarial lab: prompt injection in retrieved content, unregistered tool call, cross-tenant access, revoked identity, approval replay and changed parameters.

## Architecture
React control plane -> FastAPI management/gateway API -> authentication and identity resolver -> policy decision point -> approval service when required -> registered tool adapter -> audit event store. PostgreSQL stores agents, tools, policies, approvals and audit metadata. Use local mock tools (synthetic customer lookup, mock email, mock document retrieval). No arbitrary shell or arbitrary URL tool.

## Threat model
Assets: agent credentials, tenant data, tool credentials, policies, approvals and audit trail. Threats: prompt injection, confused deputy, tool misuse, cross-tenant access, credential theft, approval replay, policy bypass and malicious tool metadata. Controls: external authorization, least privilege, tenant scoping, approval binding, revocation, schema validation, timeouts, audit and fail-closed policy evaluation.

## UI/UX specification
Navigation: Overview, Agents, Tools, Policies, Approvals, Activity, Test Lab, Settings. Overview shows active agents, denied calls, pending approvals and policy violations. Agent detail shows identity, scopes, status and activity. Tool detail shows schema and risk tier. Approval view shows exact action parameters and expiry. Test Lab shows scenario, expected decision, actual decision and evidence. Use clear allow/deny/approval states and confirm suspend/revoke actions.

## Acceptance criteria
- [ ] Unknown or revoked agents are denied.
- [ ] Unknown tools are denied.
- [ ] No tool executes without a successful server-side policy decision.
- [ ] Cross-tenant resource requests are denied regardless of model-provided arguments.
- [ ] High-risk actions require approval bound to exact parameters and expiry.
- [ ] Changed parameters, expired approvals and replayed approvals are rejected.
- [ ] Policy service failure fails closed.
- [ ] Suspension/revocation blocks subsequent calls.
- [ ] Tool schema, timeout and rate limits are enforced.
- [ ] Audit records include actor, tool, resource, decision, policy version and correlation ID without secrets.
- [ ] Tests prove prompt instructions cannot override server-side policy.
- [ ] Local Docker Compose demo runs from a clean clone.

## Non-functional requirements
- Docker Compose local deployment, environment-based configuration and database migrations.
- Server-side authorization, deny-by-default, input validation and safe error handling.
- Structured logs and audit events that do not contain secrets or sensitive payloads.
- Unit, integration, negative authorization and security regression tests.
- CI: lint, type-check, tests, secret scanning, SAST, dependency scanning and container scanning.
- Health/readiness checks, `.env.example`, seeded synthetic data and reproducible demo instructions.
- Document assumptions, coverage, limitations and security decisions.

## Explicit exclusions
Do not turn the MVP into a broad commercial platform. Do not claim certification, exhaustive vulnerability detection, customer adoption or production deployment. Do not connect to real third-party targets or cloud accounts without explicit configuration and authorisation.
