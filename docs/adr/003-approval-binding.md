# ADR-003: Approvals bound to exact parameters, consumed once

Status: Accepted (M0); implemented (M5). Approving also requires typing the first 8 characters of the parameter hash, which proves the approver looked at these exact arguments. Date: 2026-11-28.

## Context
High-risk actions need human approval, and that approval must not be reusable for a different action. Changed parameters, expired approvals and replayed approvals must all be rejected.

## Decision
* **The agent retries.** When the PDP returns `require_approval`, the gateway records a request and returns `202 approval_required` with an `approval_id`. After a human approves it, the agent sends the **same** call again with that `approval_id`. (The alternative, where the gateway stores and executes the call itself, would make "changed parameters" untestable.)
* **Binding:** the request stores:
  * tenant and agent;
  * **tool version ID**;
  * resource reference;
  * policy version;
  * `params_canonical` (RFC 8785 JCS) and its SHA-256;
  * `expires_at` (default 15 minutes, maximum 60).
* **Consumption** happens in one statement: `UPDATE … SET status='consumed' WHERE id=? AND status='approved' AND expires_at > now() AND agent_id=? AND tool_version_id=? AND params_sha256=? AND resource_ref=? RETURNING id`. Zero rows means `approval_invalid`. That single check covers replay, changed parameters, expiry, a different agent, a changed tool version and cancellation, and it's safe under concurrency.
* **Re-evaluation:** policy is evaluated again when the approval is used. If the current policy denies, the call is denied.
* **Separation of duties:** only the `approver` role can decide, and the agent's owner can't approve their own agent's requests.
* **Revocation:** suspending or revoking the agent cancels its open approvals.

## Consequences
* The approval UI must show the exact canonical parameters, the hash prefix and the expiry with timezone.
* Approvals hold parameter values so the approver can see them. The audit trail stores only the hash.
