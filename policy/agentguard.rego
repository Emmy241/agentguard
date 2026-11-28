# AgentGuard decision policy (ADR-001).
#
# OPA is stateless: everything a decision needs arrives in `input`, built by the gateway from
# server-side records only. Nothing is ever pushed into OPA at runtime (see system_authz.rego).
#
# M0 ships the deny-by-default base. M4 adds the fixed invariants (active agent, tool in the
# agent's tenant, tenant match, scopes, high-risk approval floor) and tenant rule evaluation.
package agentguard

import rego.v1

# Recorded on every decision so audit rows can name the exact policy code that ran.
bundle_version := "0.1.0"

default decision := {
	"effect": "deny",
	"reasons": ["default_deny"],
	"bundle_version": "0.1.0",
}
