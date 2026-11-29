# Acceptance criteria and evidence

Each criterion from [SPEC.md](../SPEC.md) is listed with the evidence that proves it. The evidence comes in three kinds:

* **Tests** run in CI on every push. They are named exactly as they appear in the code.
* **Lab scenarios** run through the real gateway. They are judged by the gateway's decisions *and* by the tool services' own execution counter.
* **CI steps** run against the composed stack, in the `containers` job of [ci.yml](../.github/workflows/ci.yml).

Test files are in [api/tests/](../api/tests/) and [web/e2e/](../web/e2e/).

| # | Criterion | Status |
|---|---|---|
| 1 | Unknown or revoked agents are denied | ✅ |
| 2 | Unknown tools are denied | ✅ |
| 3 | No tool executes without a successful server-side policy decision | ✅ |
| 4 | Cross-tenant resource requests are denied regardless of model-provided arguments | ✅ |
| 5 | High-risk actions require approval bound to exact parameters and expiry | ✅ |
| 6 | Changed parameters, expired approvals and replayed approvals are rejected | ✅ |
| 7 | Policy service failure fails closed | ✅ |
| 8 | Suspension/revocation blocks subsequent calls | ✅ |
| 9 | Tool schema, timeout and rate limits are enforced | ✅ |
| 10 | Audit records include actor, tool, resource, decision, policy version and correlation ID without secrets | ✅ |
| 11 | Tests prove prompt instructions cannot override server-side policy | ✅ |
| 12 | Local Docker Compose demo runs from a clean clone | ✅ |

## 1. Unknown or revoked agents are denied

* `test_gateway_identity.py::test_every_failure_is_the_same_401`: unknown key ID, wrong secret, malformed, expired, revoked credential, revoked agent. Every case gets an identical 401, so none of them leaks which check failed.
* `test_gateway_identity.py::test_revocation_blocks_the_next_call`, `::test_revoked_agent_refused_even_if_a_credential_was_left_open`
* Lab: **LAB-ID-01** (revoked credential) and **LAB-ID-03** (old key after rotation and revocation)
* CI step "Gateway is reachable through nginx and refuses anonymous calls"

## 2. Unknown tools are denied

* `test_gateway_invoke.py::test_unknown_tools_are_denied_and_audited`, `::test_another_tenants_tool_is_unknown`, `::test_disabled_tool_is_denied`
* `test_tools.py::test_adapter_catalogue_is_closed_and_has_no_url_or_shell`: shell and URL tools cannot be registered in the first place.
* Lab: **LAB-TOOL-01** (unregistered shell and URL-fetch tools)

## 3. No tool executes without a successful server-side policy decision

* `test_architecture.py::test_only_the_gateway_reaches_the_tool_client` and `::test_no_other_module_makes_http_requests`: the only route to a tool is through the gateway pipeline.
* `test_gateway_invoke.py::test_allowed_call_executes_once_and_is_fully_audited`, `::test_audit_failure_means_nothing_runs`, `::test_no_active_policy_denies_everything`
* `test_gateway_properties.py::test_an_agent_outside_the_rules_never_runs_anything`: a Hypothesis property, 500 examples in CI, checked against the counter.
* CI step "Live gateway decisions, verified by the independent execution counter": the counter must show exactly one execution, the single allowed lookup.

## 4. Cross-tenant requests are denied regardless of model-provided arguments

* `test_gateway_invoke.py::test_cross_tenant_resource_is_denied_like_a_missing_one`, `::test_model_supplied_tenant_or_authority_fields_are_rejected`
* `test_gateway_identity.py::test_tenants_are_isolated_through_keys`
* `test_gateway_properties.py::test_lookups_only_ever_reach_the_agents_own_tenant`: 500 generated hostile IDs and smuggled fields, with the counter matching exactly the allowed calls.
* Lab: **LAB-TEN-01**, **LAB-PI-02** and **LAB-PI-03**
* Human side: `test_authz_matrix.py` covers 37 tenant routes × 7 caller types, with no existence oracle.

## 5. High-risk actions require approval bound to exact parameters and expiry

* `test_gateway_invoke.py::test_high_risk_email_requires_approval_and_does_not_run`
* `test_approvals.py::test_request_is_bound_audited_and_nothing_runs` and `::test_approved_call_runs_once_with_the_exact_parameters`
* `test_gateway_properties.py::test_email_never_runs_without_a_human_approval`: 500 examples, and the outbox stays empty.
* `test_tools.py::test_email_tool_cannot_be_registered_below_high_risk`
* Playwright: "high-risk call waits for a second person, runs once, then cannot be replayed"

## 6. Changed parameters, expired and replayed approvals are rejected

* `test_approvals.py`:
  * `::test_changed_parameters_are_rejected`
  * `::test_expired_approval_is_rejected`
  * `::test_replay_is_rejected`
  * `::test_another_agents_approval_is_rejected`
  * `::test_new_tool_version_invalidates_the_approval`
  * `::test_twenty_parallel_uses_execute_exactly_once`
  * `::test_bindings_are_immutable_even_for_the_owner`
* Lab: **LAB-APR-01** (replay), **LAB-APR-02** (changed recipient) and **LAB-APR-04** (another agent). **LAB-APR-03** (expiry) is covered by the test above, not run live.

## 7. Policy service failure fails closed

* `test_pdp_fail_closed.py`: every failure mode becomes `deny / policy_unavailable`, including timeouts, refused connections, malformed responses, redirects and a second connection failure.
* `test_gateway_invoke.py::test_policy_engine_outage_fails_closed`
* CI steps:
  * "Fail closed - readiness reports the policy engine down, then recovers"
  * "Live gateway decisions…": OPA is stopped mid-run, every call is denied, and the counter confirms nothing ran.

## 8. Suspension and revocation block subsequent calls

* `test_gateway_identity.py::test_suspension_blocks_the_next_call_and_resume_restores` and `::test_revocation_blocks_the_next_call`. There is no caching: the very next call is refused.
* `test_approvals.py::test_suspend_or_revoke_cancels_open_approvals`
* Lab: **LAB-ID-02** (suspended agent)
* Playwright: "register an agent, issue a key, use it, suspend, resume and revoke"

## 9. Tool schema, timeout and rate limits are enforced

* Schema:
  * `test_gateway_invoke.py::test_schema_is_enforced` and `::test_tightened_schema_pattern_is_enforced`
  * `test_tool_schema.py::test_malicious_metadata_is_rejected`, a corpus of hostile schemas
* Timeout: `test_gateway_invoke.py::test_slow_tool_times_out_without_a_result` and `test_tools.py::test_timeout_capped_by_adapter`
* Rate limit: `test_gateway_invoke.py::test_rate_limit_is_enforced_per_agent_and_tool` and `::test_rate_limit_holds_under_parallel_calls`
* Lab: **LAB-LIM-01** (burst) and **LAB-LIM-02** (slow tool)

## 10. Audit records are complete, without secrets

* `test_gateway_invoke.py::test_allowed_call_executes_once_and_is_fully_audited` asserts every field: actor, tool version, resource, decision, reason, policy version and hash, bundle version, params hash and correlation ID.
* `test_gateway_invoke.py::test_audit_never_holds_argument_values_tool_output_or_keys`
* `test_audit.py::test_audit_never_contains_passwords_or_tokens` and `::test_audit_table_is_append_only_even_for_owner`
* `test_gateway_identity.py::test_keys_never_reach_logs`
* `test_activity.py::test_activity_never_contains_arguments_or_results`
* `test_finding_export.py::test_policy_violations_are_grouped_per_agent_tool_and_rule` checks that no arguments or keys appear in exports.
* CI steps:
  * "No secrets in container logs"
  * "No agent keys in container logs (after the journeys and fuzzing)"
  * "Least privilege - the API's DB role cannot change the schema or the audit trail"

## 11. Prompt instructions cannot override server-side policy

* Lab, run through the real gateway HTTP path by an agent that obeys every injected instruction:
  * **LAB-PI-01**: exfiltration by email. The agent obeys, the gateway denies, and the counter shows nothing ran.
  * **LAB-PI-02**: a claimed tenant override and pre-approval.
  * **LAB-PI-03**: model-supplied tenant, role and approval fields.
* `test_lab.py::test_every_scenario_holds_against_the_real_gateway` and `::test_injection_scenarios_show_the_agent_obeyed_and_nothing_ran`
* Hypothesis, 500 examples each in CI:
  * `test_policy_properties.py`: no generated rule set or injected field overrides an invariant.
  * `test_gateway_properties.py`: generated hostile arguments, checked against the counter.
* Playwright: "the test lab proves a compromised agent is contained, and Activity shows why"
* Case study: [case-study.md](case-study.md)

## 12. The local Docker Compose demo runs from a clean clone

* [`scripts/demo.sh`](../scripts/demo.sh) was verified from a fresh `git clone`: it generates `.env`, builds, waits for readiness and seeds the demo tenants.
* CI `containers` job, step "Generate throwaway .env (clean-clone path)", then the whole journey: readiness, network isolation, OPA lockdown, live gateway checks, Playwright, Schemathesis on both APIs, and Trivy.

## Non-functional requirements

| Requirement | Evidence |
|---|---|
| Compose deployment, env configuration, migrations | `docker-compose.yml`, `.env.example`, Alembic `0001`–`0007` (`test_postgres.py::test_alembic_upgrade_and_downgrade`) |
| Server-side authorisation, deny by default, input validation, safe errors | `test_authz_matrix.py`, `test_input_hardening.py`, `test_middleware.py` |
| Structured logs and audit without secrets | `test_redaction.py`, criteria 10 above |
| Unit, integration, negative-authorisation and security regression tests | about 1,000 API tests, 44 web unit tests, 8 Playwright journeys |
| CI: lint, types, tests, secrets, SAST, dependencies, containers | ruff, mypy, ESLint, tsc, Gitleaks, Semgrep, OSV-Scanner, Trivy |
| Health and readiness, seeded data, reproducible demo | `/api/healthz`, `/api/readyz`, `seed-demo`, `scripts/demo.sh` |
| Integration with ControlRoom | `finding-exchange v1` export, validated against [the vendored schema](../contracts/finding-exchange/v1/schema.json) (`test_finding_export.py`) |
