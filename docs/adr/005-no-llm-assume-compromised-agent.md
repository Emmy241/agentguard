# ADR-005: No LLM in the MVP; the lab uses an assume-compromised agent

Status: Accepted (M0). Date: 2026-11-28.

## Context
The spec requires tests proving that prompt instructions can't override server-side policy. Using a real LLM would make results non-deterministic, need API keys in CI, and tie the security claim to how well one model resists injection. That claim isn't what AgentGuard makes.

## Decision
* **No model provider is integrated.** The Test Lab drives the gateway with a deterministic **assume-compromised agent**: a scripted agent that obeys every instruction found in retrieved content or crafted arguments. This is the worst-case model, which makes it the right adversary for a gateway.
* **Property tests:** Hypothesis-based tests (M6) generate adversarial arguments and injected document text. They assert that a call whose server-side attributes give *deny* never returns *allow* and never increments the tool-services execution counter.
* **A real LLM adapter** is optional and out of MVP scope. If one is added later, it uses the same gateway path and gets no extra privileges.

## Consequences
* The lab is reproducible in CI and needs no secrets.
* The evidence speaks to the gateway's guarantees, not to any model's robustness. Limitations state this clearly.
