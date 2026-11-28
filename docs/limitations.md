# Limitations

Updated every milestone. At M3:

* **Tools are registered but not yet callable through the gateway.** The registry, versions and mock tool services exist, but invocation, policy decisions and approvals arrive in M4–M5. Until then, disabling a tool or changing its risk tier has no runtime effect.
* **Tool schemas are deliberately narrow.** Only flat string and integer arguments are supported, with no nested objects or arrays. This keeps validation closed-world.
* **Regex safety is a static check.** Patterns with known catastrophic-backtracking shapes are rejected at registration. M4 also evaluates patterns with a time limit, because a static check can't catch every case.
* **The resource directory is synthetic and seeded.** In a real deployment it would be fed from the systems of record.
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
