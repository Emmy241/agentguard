# Limitations

Updated every milestone. At M7:

* **The finding export is a snapshot.** It holds the latest finished lab run (or a chosen one) and the policy violations from a window of 1 to 2,160 hours, capped at 2,000 findings, with truncation stated in the file. Lab agents are excluded from violations. Severities are technical, not business risk.
* **The finding-exchange schema is drafted here, not in ControlRoom.** ControlRoom owns the contract but isn't built yet, so this repository holds the first copy. ControlRoom adopts it unchanged, and both repositories validate against identical copies.
* **`scripts/demo.sh` needs bash, Python 3 and curl.** On Windows, run it from Git Bash or WSL. It never overwrites an existing `.env`.

At M6:

* **The lab needs the seeded demo setup.** It requires the demo tools (`customer.lookup`, `document.search`, `email.send`) enabled and an active policy, and otherwise refuses with `409`. Lab agents are real, revoked agents in the tenant's agent list, kept for the audit trail.
* **The execution counter is per tenant.** Real traffic from the same tenant during a run would show up in the deltas and fail a scenario (a false alarm, never a false pass). Only one run per tenant can be in progress.
* **LAB-APR-03 (expired approval) isn't run live**, because it would mean waiting out the TTL. `test_approvals.py::test_expired_approval_is_rejected` covers it with a controlled clock. Scenarios that approve are skipped when the runner can't decide approvals.
* **The lab is deterministic, not an LLM.** The compromised agent is a scripted worst case that obeys everything it reads. It shows that the gateway contains an agent like that, not how any particular model behaves.
* **Activity returns at most 500 events per query, and the window is at most 90 days.** There's no pagination yet.

* **Approvers see the exact arguments.** Members who can decide approvals see them, because the decision must be informed. Other members see only the hash. The audit trail never stores argument values.
* **Approvals expire after 15 minutes by default** (`AGENTGUARD_APPROVAL_TTL_MINUTES`, 1–60). There are no notifications: approvers watch the queue.
* **A timed-out call may still complete downstream.** The gateway stops waiting and returns no result, but the tool may finish anyway. The tests observe this, and it would need idempotency keys in a real deployment.
* **OPA loads the Rego policy at startup.** After changing `policy/*.rego`, restart it with `docker compose restart opa`. Tenant rules travel in each decision's input and take effect on activation without a restart.
* **Email recipients must be registered domains.** The recipient's domain is the resource, so a domain missing from the tenant's resource directory is denied (`resource_not_accessible`) before tenant rules are considered.
* **Rate-limit windows are fixed one-minute buckets** and old rows aren't pruned yet. Bursts across a minute boundary can reach twice the limit.
* **Simulation uses the arguments you supply.** It shows the decisions for those calls, not for every possible call.
* **Tool schemas are deliberately narrow.** Only flat string and integer arguments are supported, with no nested objects or arrays. This keeps validation closed-world.
* **Regex safety is a static check.** Patterns with known catastrophic-backtracking shapes are rejected at registration. M4 also evaluates patterns with a time limit, because a static check can't catch every case.
* **The resource directory is synthetic and seeded.** In a real deployment it would be fed from the systems of record.
* **Scopes are necessary, not sufficient.** A tool's required scopes must all be granted to the agent, and a tenant rule must still allow the call.
* **Gateway authentication failures are logged, not audited.** The structured log records the reason and key ID, and every decision after authentication is audited. The failure rate limit is in memory, per process.
* **`last_used_at` is updated at most once a minute per credential.** It shows recency, not a count of calls.
* **Suspend and revoke cancel the agent's open approvals.** The dry run reports how many will be cancelled.
* **Tenants are created by the operator CLI only.** Users can't create tenants or sign themselves up.
* **The login rate limiter is in memory, per API process.** It resets on restart, and it assumes a single uvicorn worker, which is how the compose stack runs.
* **Adding a member reveals whether an email has an account.** A tenant admin who adds an unknown email gets "No active user with that email". Admins are trusted to that extent, and the response is the same for unknown and deactivated accounts.
* **No self-service password reset.** Operators re-create accounts through the CLI.
* **Local deployment only.** There is no TLS, and it's meant for a single host. It isn't designed or tested for internet exposure or high availability.
* **Synthetic data only.** There's no connection to real LLMs, tools or third-party services (ADR-005).
* **OPA is pinned by digest at 1.23.3**, in both `docker-compose.yml` and the CI workflow. 1.23.0 bundles Go libraries with HIGH-severity CVEs. Both pins must be updated together, because Dependabot only changes the compose file. The policy tests and the CI lockdown checks cover it.
* **Not a certification.** AgentGuard demonstrates controls. It makes no compliance, adoption or effectiveness claims beyond what its tests show.
