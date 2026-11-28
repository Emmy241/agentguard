# Threat model

Version 0.4 (M3). It is updated each milestone, and every threat ends up either **Implemented** with a named test or listed in [limitations.md](limitations.md).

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
| T2 | Confused deputy: the agent uses the gateway's authority for another tenant | Tenant taken from the credential only (M2). Synthetic resource directory with globally unique external IDs, so ownership is never ambiguous. Tool services need a per-tool token (a token for one tool is refused by every other) and scope every lookup to the gateway-supplied tenant | Tool services and directory ✅ M3 (tool-services tests, CI live check); gateway resolution M4 |
| T3 | Tool misuse or an unregistered tool (shell, URL fetch) | Closed adapter catalogue (4 adapters, no shell/fetch/code); no URL or endpoint field anywhere in a tool; tenant-scoped registry; the adapter, not the metadata, fixes the resource argument, risk floor, base scope and timeout ceiling; deny-by-default enforcement in M4 | Registry ✅ M3 (`test_tools.py`, mutation-tested); enforcement M4 |
| T4 | Cross-tenant access through model-supplied arguments | Strict schemas (`additionalProperties: false`); identical denial for missing and other-tenant resources | M4 |
| T5 | Agent credential theft or replay | 256-bit secrets stored as SHA-256 only and shown once; strict key format; overlap rotation; revocation and suspension checked on every call, with no caching; identical 401 for every failure; failed attempts rate-limited per IP; keys redacted from logs; nginx strips cookies from gateway requests | ✅ M2 (`test_gateway_identity.py`, `test_agent_keys.py`, `test_agents.py`; identity checks mutation-tested; CI log scan for agent keys) |
| T6 | Approval replay or changed parameters | Binding to the JCS parameter hash, tool version, agent and resource; expiry; atomic single use | M5 |
| T7 | Policy bypass: a tool runs without a decision | Single gateway path to adapters (import-linter); audit committed before execution | M4 |
| T8 | **Policy engine failure treated as allow** | Fail closed on any error, timeout, non-200 response or malformed result. Readiness reports the PDP. | Readiness ✅ (M0: `test_readyz_503_when_policy_engine_down`, `test_readyz_fails_closed_when_opa_unreachable`, CI stops `opa`); gateway M4 |
| T9 | **Runtime policy tampering through OPA's REST API** | OPA holds no data; `system_authz.rego` allows only decision and health calls; policy mounted read-only | ✅ M0 (`agentguard_test.rego`, CI "OPA API is locked down") |
| T10 | Malicious tool metadata (ReDoS, schema bombs, remote `$ref`) | Closed-world schema subset: `additionalProperties: false` required; flat fields the adapter forwards only; mandatory `maxLength`; limits may only tighten; no `$ref` or unknown keywords; 32 KB and depth-8 caps; regexes of at most 100 characters with no nested quantifiers, backreferences or lookaround. Versions are immutable (trigger plus runtime role), schemas hashed | ✅ M3 (`test_tool_schema.py` corpus of 31 attacks, `test_tools.py`, `test_db_roles.py`, Playwright) |
| T11 | Audit tampering | Append-only triggers plus a runtime role limited to INSERT/SELECT on audit | ✅ M1 (`test_audit.py::test_audit_table_is_append_only_even_for_owner`, `test_db_roles.py::test_runtime_role_cannot_tamper_with_audit`, CI least-privilege step) |
| T12 | **Database privilege escalation from a compromised API** | Separate owner and runtime roles; runtime role has no DDL, owns nothing, NOINHERIT, no CREATE on the schema | ✅ M0 (`test_runtime_role_cannot_change_schema_or_escalate`, CI least-privilege step) |
| T13 | **Secrets leak through logs or errors** | Central redactor; config errors name variables, never values; generic 500s; readiness hides error details | ✅ M0 (`test_redaction.py`, `test_config.py`, `test_middleware.py`, CI log grep) |
| T14 | **Lateral movement or exfiltration between containers** | `pdp` and `tools` are internal networks; `web` can't reach `opa` or `tool-services`; tool services get no `.env` | ✅ M0 (CI "Network isolation") |
| T15 | Session attacks, CSRF, XSS on the control plane | HttpOnly SameSite=Strict cookies (Path=/api), session token stored hashed, rotation on login, idle and absolute expiry, HMAC CSRF bound to the session, Origin allowlist, Argon2id, login rate limit per account and per IP, CSP, no `dangerouslySetInnerHTML` | ✅ M1 (`test_auth.py`, `test_security_primitives.py`, Playwright) |
| T16 | Excessive tool calls | Per-(agent, tool) rate limits, per-tool timeouts, response size caps | M4 |
| T20 | **Destructive agent actions by mistake or without trace** | Suspend, revoke and credential revoke need a dry run showing their impact, then an exact typed confirmation that the server checks again, plus a reason recorded in the audit trail; revocation is permanent and closes every credential | ✅ M2 (`test_agents.py`, web tests, Playwright journey) |
| T18 | **Cross-tenant access by humans** | Tenant resolved from server-side membership only; non-members get 404 identical to a missing tenant; permissions per role, checked on every route; no API route creates tenants | ✅ M1 (`test_authz_matrix.py`: 6 routes × 7 caller types, no existence oracle, no mutation on denial, every route covered; guard mutation-tested) |
| T19 | **Privilege escalation through the UI or request bodies** | Request models forbid unknown fields; role changes admin-only; last admin cannot be demoted or removed (row-locked); operator and approver are separate capability sets | ✅ M1 (`test_tenants.py`, `test_security_primitives.py`) |
| T17 | **Supply-chain compromise of CI or images** | Actions pinned to SHAs, images to digests, lockfiles, Dependabot, OSV and Trivy | ✅ M0 (CI) |

## Assumptions

* The host running Docker, and the operator who edits `.env`, are trusted.
* There is no TLS on localhost. Production use would need TLS termination and `AGENTGUARD_SESSION_COOKIE_SECURE=true`, which is enforced when `APP_ENV=production`.
* Tool services are mocks. Real tool integrations would need their own threat review.
