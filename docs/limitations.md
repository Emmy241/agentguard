# Limitations

Updated every milestone. At M5:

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
* **OPA 1.23.0** was adopted two days after release because it fixes a HIGH-severity CVE (CVE-2026-78661, `golang.org/x/net/html`) present in 1.22.4. It's pinned by digest and covered by the policy tests and the CI lockdown checks.
* **Not a certification.** AgentGuard demonstrates controls. It makes no compliance, adoption or effectiveness claims beyond what its tests show.
