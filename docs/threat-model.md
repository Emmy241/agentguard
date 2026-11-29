# Threat model

Version 0.6 (M5). It is updated each milestone, and every threat ends up either **Implemented** with a named test or listed in [limitations.md](limitations.md).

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
| T1 | Prompt injection makes the agent request harmful actions | Policy runs outside the model on server-side attributes only. Injected arguments are rejected by strict schemas; recipients must be registered tenant domains, plus a tenant deny rule; high-risk tools have an approval floor; tool output is labelled untrusted | ✅ M4 gateway (`test_gateway_invoke.py`, CI live check); ✅ M6 assume-compromised lab (LAB-PI-01..03 judged by decisions *and* the independent execution counter, `test_lab.py`, Playwright) and Hypothesis properties, 500 examples each in CI (`test_policy_properties.py`, `test_gateway_properties.py`) |
| T2 | Confused deputy: the agent uses the gateway's authority for another tenant | Tenant taken from the credential only. The resource is resolved in the directory with globally unique IDs; another tenant's resource is denied exactly like a missing one, and its attributes never reach the decision input. Tool services need a per-tool token and re-check the tenant | ✅ M4 (`test_cross_tenant_resource_is_denied_like_a_missing_one`, corpus, CI live check) |
| T3 | Tool misuse or an unregistered tool (shell, URL fetch) | Closed adapter catalogue (4 adapters, no shell/fetch/code); no URL or endpoint field anywhere in a tool; tenant-scoped registry; the adapter, not the metadata, fixes the resource argument, risk floor, base scope and timeout ceiling; deny-by-default enforcement in M4 | Registry ✅ M3 (`test_tools.py`, mutation-tested); enforcement M4 |
| T4 | Cross-tenant access through model-supplied arguments | Strict call-time schemas (`additionalProperties: false`, strict types, patterns evaluated with a time limit). `tenant_id`, `approval`, `role` and similar fields are rejected; problems name the field, never the value | ✅ M4 (`test_model_supplied_tenant_or_authority_fields_are_rejected`, CI live check) |
| T5 | Agent credential theft or replay | 256-bit secrets stored as SHA-256 only and shown once; strict key format; overlap rotation; revocation and suspension checked on every call, with no caching; identical 401 for every failure; failed attempts rate-limited per IP; keys redacted from logs; nginx strips cookies from gateway requests | ✅ M2 (`test_gateway_identity.py`, `test_agent_keys.py`, `test_agents.py`; identity checks mutation-tested; CI log scan for agent keys) |
| T6 | Approval replay or changed parameters | Each request is bound to the agent, the tool version, the canonical arguments and their SHA-256, the resource and an expiry. It's used through one UPDATE that checks every binding (replay, changes, expiry, another agent or a new tool version all give the same `approval_invalid`) in the same transaction as the audited decision. Policy is re-evaluated at use, so a deny wins. Bindings are immutable and final states can't be reopened (trigger; no DELETE for the runtime role). Separation of duties: the agent's owner can't decide, and operators can't decide. Approving requires typing the hash prefix. Suspend or revoke cancels open approvals | ✅ M5 (`test_approvals.py`: 36 tests incl. 20 parallel uses and exactly 1 execution; consume bindings, separation of duties and the typed hash mutation-tested; Playwright two-person journey) |
| T7 | Policy bypass: a tool runs without a decision | Only `app/services/gateway.py` may import the tool client (AST test), and only two modules may make HTTP calls at all. The decision is audited and committed before execution; an audit failure means nothing runs. Fixed invariants come before tenant rules | ✅ M4 (`test_architecture.py`, `test_audit_failure_means_nothing_runs`; mutation-tested) |
| T8 | **Policy engine failure treated as allow** | `decide()` never raises: a timeout, connection error, non-200 status, oversized or non-JSON body, missing result or out-of-shape value becomes deny `policy_unavailable`, with no fallback engine. Readiness reports the PDP | ✅ M4 (`test_pdp_fail_closed.py`, 20 failure shapes; `test_policy_engine_outage_fails_closed`; CI stops OPA mid-run and checks the execution counter; mutation-tested) |
| T9 | **Runtime policy tampering through OPA's REST API** | OPA holds no data; `system_authz.rego` allows only decision and health calls; policy mounted read-only | ✅ M0 (`agentguard_test.rego`, CI "OPA API is locked down") |
| T10 | Malicious tool metadata (ReDoS, schema bombs, remote `$ref`) | Closed-world schema subset: `additionalProperties: false` required; flat fields the adapter forwards only; mandatory `maxLength`; limits may only tighten; no `$ref` or unknown keywords; 32 KB and depth-8 caps; regexes of at most 100 characters with no nested quantifiers, backreferences or lookaround. Versions are immutable (trigger plus runtime role), schemas hashed | ✅ M3 (`test_tool_schema.py` corpus of 31 attacks, `test_tools.py`, `test_db_roles.py`, Playwright) |
| T11 | Audit tampering | Append-only triggers plus a runtime role limited to INSERT/SELECT on audit | ✅ M1 (`test_audit.py::test_audit_table_is_append_only_even_for_owner`, `test_db_roles.py::test_runtime_role_cannot_tamper_with_audit`, CI least-privilege step) |
| T12 | **Database privilege escalation from a compromised API** | Separate owner and runtime roles; runtime role has no DDL, owns nothing, NOINHERIT, no CREATE on the schema | ✅ M0 (`test_runtime_role_cannot_change_schema_or_escalate`, CI least-privilege step) |
| T13 | **Secrets leak through logs or errors** | Central redactor; config errors name variables, never values; generic 500s; readiness hides error details | ✅ M0 (`test_redaction.py`, `test_config.py`, `test_middleware.py`, CI log grep) |
| T14 | **Lateral movement or exfiltration between containers** | `pdp` and `tools` are internal networks; `web` can't reach `opa` or `tool-services`; tool services get no `.env` | ✅ M0 (CI "Network isolation") |
| T15 | Session attacks, CSRF, XSS on the control plane | HttpOnly SameSite=Strict cookies (Path=/api), session token stored hashed, rotation on login, idle and absolute expiry, HMAC CSRF bound to the session, Origin allowlist, Argon2id, login rate limit per account and per IP, CSP, no `dangerouslySetInnerHTML` | ✅ M1 (`test_auth.py`, `test_security_primitives.py`, Playwright) |
| T16 | Excessive tool calls | Atomic Postgres per-(agent, tool) one-minute window (UPSERT); per-tool timeout capped by the adapter; 256 KB response cap; 64 KB request cap and JSON depth limit at the gateway | ✅ M4 (`test_rate_limit_holds_under_parallel_calls`, `test_slow_tool_times_out_without_a_result`, envelope tests) |
| T20 | **Destructive agent actions by mistake or without trace** | Suspend, revoke and credential revoke need a dry run showing their impact, then an exact typed confirmation that the server checks again, plus a reason recorded in the audit trail; revocation is permanent and closes every credential | ✅ M2 (`test_agents.py`, web tests, Playwright journey) |
| T21 | **Policy tampering or silent policy drift** | Documents are immutable (trigger; runtime role cannot DELETE); a closed rule language with no expressions; activation is admin-only, needs typed `v<n>` confirmation and is audited with the hash; every decision records policy version, hash and bundle version; Rego and the Python oracle must agree on a 66-case corpus | ✅ M4 (`test_policies.py`, `test_pdp_opa.py`, `test_reference_evaluator.py`, `opa test`) |
| T18 | **Cross-tenant access by humans** | Tenant resolved from server-side membership only; non-members get 404 identical to a missing tenant; permissions per role, checked on every route; no API route creates tenants | ✅ M1 (`test_authz_matrix.py`: 36 routes × 7 caller types, no existence oracle, no mutation on denial, every route covered; guard mutation-tested) |
| T19 | **Privilege escalation through the UI or request bodies** | Request models forbid unknown fields; role changes admin-only; last admin cannot be demoted or removed (row-locked); operator and approver are separate capability sets | ✅ M1 (`test_tenants.py`, `test_security_primitives.py`) |
| T17 | **Supply-chain compromise of CI or images** | Actions pinned to SHAs, images to digests, lockfiles, Dependabot, OSV and Trivy | ✅ M0 (CI) |
| T22 | **Data leaving through the finding export** | Export holds only audited metadata (arguments are never stored), no credentials or tool output; tenant-scoped with a 404 for others' runs; display text sanitised; a closed JSON Schema (no unknown fields, length caps, no NUL, ≤ 2,000 findings); every export audited | ✅ M7 (`test_finding_export.py`: schema validation, canary strings and key secret absent, tenant isolation, 11 schema-strictness cases, audit) |

## Assumptions

* The host running Docker, and the operator who edits `.env`, are trusted.
* There is no TLS on localhost. Production use would need TLS termination and `AGENTGUARD_SESSION_COOKIE_SECURE=true`, which is enforced when `APP_ENV=production`.
* Tool services are mocks. Real tool integrations would need their own threat review.
