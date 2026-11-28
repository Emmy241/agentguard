# ADR-002: Opaque, hashed agent keys checked on every call

Status: Accepted (M0); implemented in M2. Date: 2026-11-28.

## Context
Agents need a credential to call the gateway. Revocation and suspension must take effect on the very next call. Stolen credentials should be easy to rotate and revoke, and impossible to recover from the database.

## Decision
* **Key format:** `agk_<key_id>.<secret>`. `key_id` is 16 random hex characters used for lookup. `secret` is 32 random bytes in base64url (256 bits). The key is shown **once** when it's created.
* **Storage:** we store `sha256(secret)`, compared with `hmac.compare_digest`. The secret is high-entropy, so a slow password hash adds nothing.
* **Lifecycle:**
  * an agent can have several credentials, so rotation can overlap;
  * each credential has an expiry (default 90 days) and can be revoked on its own;
  * `last_used_at` is tracked;
  * agent status (`active`, `suspended` or `revoked`) applies to all of its credentials.
* **No caching.** The credential, the agent and its status are read from Postgres on every gateway call, so revocation takes effect on the next request.
* **Uniform failure:** an unknown key, a wrong secret, an expired key and a revoked key all return the same `401 unauthenticated`. A suspended agent gets `403 agent_suspended`, because it has proven its identity. Failed attempts are rate-limited per client IP.
* **Separation from sessions:** agent keys are refused on `/api/*` and cookie sessions are refused on `/gateway/*`.

## Consequences
* There's one indexed lookup per call, which is acceptable at this scale.
* A database leak doesn't reveal usable keys.
* Lost keys can't be recovered; the only option is to rotate.
