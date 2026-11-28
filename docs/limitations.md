# Limitations

Updated every milestone. At M2:

* **The gateway only identifies agents so far.** `GET /gateway/v1/whoami` resolves a key to its agent and tenant. Tool calls, policy decisions and approvals arrive in M3–M5, and the navigation shows those sections as "Planned".
* **Agent scopes are declarations, not permissions.** Until M4 nothing is allowed by them, and from M4 every call still needs a policy decision.
* **Gateway authentication failures are logged, not audited.** The structured log records the reason and key ID. Audit entries for gateway decisions arrive with the decision pipeline in M4. The failure rate limit is in memory, per process.
* **`last_used_at` is updated at most once a minute per credential.** It shows recency, not a count of calls.
* **Impact reports list pending approvals as 0** until approvals exist (M5).
* **Tenants are created by the operator CLI only.** Users can't create tenants or sign themselves up.
* **The login rate limiter is in memory, per API process.** It resets on restart, and it assumes a single uvicorn worker, which is how the compose stack runs.
* **Adding a member reveals whether an email has an account.** A tenant admin who adds an unknown email gets "No active user with that email". Admins are trusted to that extent, and the response is the same for unknown and deactivated accounts.
* **No self-service password reset.** Operators re-create accounts through the CLI.
* **The policy is deny-by-default only.** The Rego policy currently returns `deny` for every input. Invariants and tenant rules arrive in M4.
* **Local deployment only.** There is no TLS, and it's meant for a single host. It isn't designed or tested for internet exposure or high availability.
* **Synthetic data only.** There's no connection to real LLMs, tools or third-party services (ADR-005).
* **OPA 1.23.0** was adopted two days after release because it fixes a HIGH-severity CVE (CVE-2026-78661, `golang.org/x/net/html`) present in 1.22.4. It's pinned by digest and covered by the policy tests and the CI lockdown checks.
* **Not a certification.** AgentGuard demonstrates controls. It makes no compliance, adoption or effectiveness claims beyond what its tests show.
