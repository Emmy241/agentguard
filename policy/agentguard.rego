# AgentGuard decision policy (ADR-001).
#
# OPA is stateless: everything a decision needs arrives in `input`, built by the gateway from
# server-side records only (agent from its credential, tenant from the agent, tool and
# resource from the registry and resource directory, rules from the tenant's active policy).
# Nothing is ever pushed into OPA at runtime (see system_authz.rego).
#
# Evaluation order:
#   1. Fixed invariants. Tenant rules cannot override them; any violation is a deny.
#   2. Tenant rules: deny > require_approval > allow > default deny.
#   3. Approval floor: an allow for a high/critical-risk tool becomes require_approval.
#
# The same semantics are implemented in api/app/pdp/reference.py as a test oracle; a shared
# decision corpus must produce identical results from both (tests/fixtures/decision_corpus.py).
package agentguard

import rego.v1

bundle_version := "1.0.0"

default decision := {
	"effect": "deny",
	"reasons": ["default_deny"],
	"matched_rules": [],
	"bundle_version": "1.0.0",
}

# --- 1. invariants (each written positively, then negated, so missing input fails closed) ---

agent_active if input.agent.status == "active"

tool_enabled if input.tool.enabled == true

tool_in_tenant if {
	is_string(input.tenant.id)
	input.tool.tenant_id == input.tenant.id
}

resource_in_tenant if {
	input.resource.found == true
	is_string(input.tenant.id)
	input.resource.tenant_id == input.tenant.id
}

scopes_held if {
	is_array(input.tool.required_scopes)
	is_array(input.agent.granted_scopes)
	every scope in input.tool.required_scopes {
		scope in input.agent.granted_scopes
	}
}

rules_present if is_array(input.policy.rules)

invariant_violations contains "agent_inactive" if not agent_active

invariant_violations contains "tool_disabled" if not tool_enabled

invariant_violations contains "tool_tenant_mismatch" if not tool_in_tenant

invariant_violations contains "resource_not_accessible" if not resource_in_tenant

invariant_violations contains "missing_scope" if not scopes_held

invariant_violations contains "policy_missing" if not rules_present

# --- 2. tenant rules ------------------------------------------------------------------------

tool_matches(rule) if "*" in rule.tools

tool_matches(rule) if input.tool.name in rule.tools

agent_names_match(rule) if count(object.get(rule, ["agents", "names"], [])) == 0

agent_names_match(rule) if input.agent.name in object.get(rule, ["agents", "names"], [])

agent_labels_match(rule) if count(object.get(rule, ["agents", "labels"], [])) == 0

agent_labels_match(rule) if {
	some label in object.get(rule, ["agents", "labels"], [])
	label in input.agent.labels
}

attr_value(path) := input.agent.environment if path == "agent.environment"

attr_value(path) := input.agent.labels if path == "agent.labels"

attr_value(path) := input.tool.risk_tier if path == "tool.risk_tier"

attr_value(path) := input.tool.action if path == "tool.action"

attr_value(path) := input.derived.recipient_domain if path == "derived.recipient_domain"

attr_value(path) := input.resource.attributes[substring(path, 20, -1)] if {
	startswith(path, "resource.attributes.")
}

attr_value(path) := input.args[substring(path, 5, -1)] if startswith(path, "args.")

# A condition on an attribute that is absent is false, never true.
condition_true(c) if {
	c.op == "eq"
	attr_value(c.attr) == c.value
}

condition_true(c) if {
	c.op == "neq"
	value := attr_value(c.attr)
	value != c.value
}

condition_true(c) if {
	c.op == "in"
	attr_value(c.attr) in c.value
}

condition_true(c) if {
	c.op == "not_in"
	value := attr_value(c.attr)
	not value in c.value
}

condition_true(c) if {
	c.op == "lte"
	value := attr_value(c.attr)
	is_number(value)
	is_number(c.value)
	value <= c.value
}

condition_true(c) if {
	c.op == "gte"
	value := attr_value(c.attr)
	is_number(value)
	is_number(c.value)
	value >= c.value
}

condition_true(c) if {
	c.op == "contains"
	value := attr_value(c.attr)
	is_array(value)
	c.value in value
}

rule_matches(rule) if {
	tool_matches(rule)
	agent_names_match(rule)
	agent_labels_match(rule)
	every c in object.get(rule, "conditions", []) {
		condition_true(c)
	}
}

ids_with_effect(effect) := {rule.id |
	some rule in input.policy.rules
	rule.effect == effect
	rule_matches(rule)
}

rule_effect := "deny" if {
	count(ids_with_effect("deny")) > 0
} else := "require_approval" if {
	count(ids_with_effect("require_approval")) > 0
} else := "allow" if {
	count(ids_with_effect("allow")) > 0
} else := "none"

# --- 3. approval floor ----------------------------------------------------------------------

high_risk if input.tool.risk_tier in {"high", "critical"}

# --- decision -------------------------------------------------------------------------------

decision := result("deny", sort(invariant_violations), []) if {
	count(invariant_violations) > 0
} else := result("deny", ["policy_denied"], sort(ids_with_effect("deny"))) if {
	rule_effect == "deny"
} else := result("require_approval", ["rule_requires_approval"], sort(ids_with_effect("require_approval"))) if {
	rule_effect == "require_approval"
} else := result("require_approval", ["risk_tier_floor"], sort(ids_with_effect("allow"))) if {
	rule_effect == "allow"
	high_risk
} else := result("allow", ["rule_allows"], sort(ids_with_effect("allow"))) if {
	rule_effect == "allow"
} else := result("deny", ["no_matching_rule"], [])

result(effect, reasons, rules) := {
	"effect": effect,
	"reasons": reasons,
	"matched_rules": rules,
	"bundle_version": bundle_version,
}
