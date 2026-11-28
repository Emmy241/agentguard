# Threat model

Version 0.1 (M0). It is updated each milestone, and every threat ends up either **Implemented** with a named test or listed in [limitations.md](limitations.md).

## Scope and trust boundaries

1. **Browser → web/api:** human operators and approvers, using cookie sessions from M1.
2. **Agent → gateway:** agent processes with bearer keys, from M2. The agent **and the model behind it are untrusted**: arguments, retrieved content and claimed context may all be attacker-controlled.
3. **api → opa:** the policy decision point. A response that's missing, late or malformed counts as a deny.
4. **api → tool-services:** downstream tools. The gateway calls them with server-side, per-tool credentials, and tool output is untrusted data.
5. **api → db:** the runtime role with least privilege.
6. **Operator → configuration:** `.env` and compose files. Trusted, but validated at startup.

## Assets

Agent credentials, tenant data, tool credentials, policies (Rego and tenant rules), approvals, the audit trail, and user sessions.

## Threats and controls

Status shows when each control lands. ✅ means implemented and tested.

| ID | Threat | Control | Status |
|---|---|---|---|
| T1 | Prompt injection makes the agent request harmful actions | Policy runs outside the model, using server-side attributes. Lab agent assumed compromised; property tests | M4–M6 |
| T2 | Confused deputy: the agent uses the gateway's authority for another tenant | Tenant taken from the credential only; resource directory checked; tool services re-check the tenant | M3–M4 |
| T3 | Tool misuse or an unregistered tool (shell, URL fetch) | Closed adapter catalogue, no URL fields, tenant-scoped registry, deny by default | M3–M4 |
| T4 | Cross-tenant access through model-supplied arguments | Strict schemas (`additionalProperties: false`); identical denial for missing and other-tenant resources | M4 |
| T5 | Agent credential theft or replay | High-entropy keys stored as hashes, shown once; rotation and immediate revocation; failed-key rate limit | M2 |
| T6 | Approval replay or changed parameters | Binding to the JCS parameter hash, tool version, agent and resource; expiry; atomic single use | M5 |
| T7 | Policy bypass: a tool runs without a decision | Single gateway path to adapters (import-linter); audit committed before execution | M4 |
| T8 | **Policy engine failure treated as allow** | Fail closed on any error, timeout, non-200 response or malformed result. Readiness reports the PDP. | Readiness ✅ (M0: `test_readyz_503_when_policy_engine_down`, `test_readyz_fails_closed_when_opa_unreachable`, CI stops `opa`); gateway M4 |
| T9 | **Runtime policy tampering through OPA's REST API** | OPA holds no data; `system_authz.rego` allows only decision and health calls; policy mounted read-only | ✅ M0 (`agentguard_test.rego`, CI "OPA API is locked down") |
| T10 | Malicious tool metadata (ReDoS, schema bombs, remote `$ref`) | Schema subset validator with size, depth and pattern limits | M3 |
| T11 | Audit tampering | Append-only triggers plus a runtime role limited to INSERT/SELECT on audit | Role ✅ M0 (`test_db_roles.py`); audit table M1 |
| T12 | **Database privilege escalation from a compromised API** | Separate owner and runtime roles; runtime role has no DDL, owns nothing, NOINHERIT, no CREATE on the schema | ✅ M0 (`test_runtime_role_cannot_change_schema_or_escalate`, CI least-privilege step) |
| T13 | **Secrets leak through logs or errors** | Central redactor; config errors name variables, never values; generic 500s; readiness hides error details | ✅ M0 (`test_redaction.py`, `test_config.py`, `test_middleware.py`, CI log grep) |
| T14 | **Lateral movement or exfiltration between containers** | `pdp` and `tools` are internal networks; `web` can't reach `opa` or `tool-services`; tool services get no `.env` | ✅ M0 (CI "Network isolation") |
| T15 | Session attacks, CSRF, XSS on the control plane | HttpOnly SameSite=Strict cookies, HMAC CSRF, Origin allowlist, CSP, no `dangerouslySetInnerHTML` | CSP ✅ M0; sessions M1 |
| T16 | Excessive tool calls | Per-(agent, tool) rate limits, per-tool timeouts, response size caps | M4 |
| T17 | **Supply-chain compromise of CI or images** | Actions pinned to SHAs, images to digests, lockfiles, Dependabot, OSV and Trivy | ✅ M0 (CI) |

## Assumptions

* The host running Docker, and the operator who edits `.env`, are trusted.
* There is no TLS on localhost. Production use would need TLS termination and `AGENTGUARD_SESSION_COOKIE_SECURE=true`, which is enforced when `APP_ENV=production`.
* Tool services are mocks. Real tool integrations would need their own threat review.
