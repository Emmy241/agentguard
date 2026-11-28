# Limitations

Updated every milestone. At M0:

* **No functionality beyond the foundation yet.** There are no accounts, agents, tools, policies or gateway calls. The navigation shows those sections as "Planned" with their milestone rather than pretending they exist.
* **The policy is deny-by-default only.** The Rego policy currently returns `deny` for every input. Invariants and tenant rules arrive in M4.
* **Local deployment only.** There is no TLS, and it's meant for a single host. It isn't designed or tested for internet exposure or high availability.
* **Synthetic data only.** There's no connection to real LLMs, tools or third-party services (ADR-005).
* **OPA 1.23.0** was adopted two days after release because it fixes a HIGH-severity CVE (CVE-2026-78661, `golang.org/x/net/html`) present in 1.22.4. It's pinned by digest and covered by the policy tests and the CI lockdown checks.
* **Not a certification.** AgentGuard demonstrates controls. It makes no compliance, adoption or effectiveness claims beyond what its tests show.
