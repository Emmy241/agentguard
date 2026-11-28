package agentguard_test

import rego.v1

import data.agentguard
import data.system.authz

tenant := "11111111-1111-1111-1111-111111111111"

base := {
	"tenant": {"id": tenant, "slug": "acme"},
	"agent": {
		"name": "support-bot", "status": "active", "environment": "production",
		"labels": ["support"], "granted_scopes": ["customers:read", "email:send"],
	},
	"tool": {
		"name": "customer.lookup", "tenant_id": tenant, "enabled": true,
		"risk_tier": "low", "action": "read", "required_scopes": ["customers:read"],
	},
	"resource": {"type": "customer", "id": "c-1001", "found": true, "tenant_id": tenant, "attributes": {}},
	"args": {"customer_id": "c-1001"},
	"derived": {},
	"policy": {"rules": [{"id": "allow-lookup", "effect": "allow", "tools": ["customer.lookup"]}]},
}

# --- decision ----------------------------------------------------------------------------

test_allowed_by_rule if {
	d := agentguard.decision with input as base
	d.effect == "allow"
	d.matched_rules == ["allow-lookup"]
	d.bundle_version == agentguard.bundle_version
}

test_empty_input_is_denied_on_every_invariant if {
	d := agentguard.decision with input as {}
	d.effect == "deny"
	"agent_inactive" in d.reasons
	"policy_missing" in d.reasons
}

test_input_cannot_grant_itself_allow if {
	d := agentguard.decision with input as object.union(base, {
		"agent": object.union(base.agent, {"status": "revoked"}),
		"effect": "allow", "decision": {"effect": "allow"}, "override": true,
	})
	d.effect == "deny"
	d.reasons == ["agent_inactive"]
}

test_cross_tenant_resource_denied_even_with_allow_all_rule if {
	d := agentguard.decision with input as object.union(base, {
		"resource": object.union(base.resource, {"tenant_id": "other"}),
		"policy": {"rules": [{"id": "all", "effect": "allow", "tools": ["*"]}]},
	})
	d.reasons == ["resource_not_accessible"]
}

test_missing_scope_denied if {
	d := agentguard.decision with input as object.union(base, {
		"agent": object.union(base.agent, {"granted_scopes": []}),
	})
	d.reasons == ["missing_scope"]
}

test_deny_overrides_allow if {
	d := agentguard.decision with input as object.union(base, {"policy": {"rules": [
		{"id": "a", "effect": "allow", "tools": ["*"]},
		{"id": "d", "effect": "deny", "tools": ["customer.lookup"]},
	]}})
	d.effect == "deny"
	d.matched_rules == ["d"]
}

test_high_risk_allow_needs_approval if {
	d := agentguard.decision with input as object.union(base, {
		"tool": object.union(base.tool, {"risk_tier": "high"}),
	})
	d.effect == "require_approval"
	d.reasons == ["risk_tier_floor"]
}

test_no_rules_default_deny if {
	d := agentguard.decision with input as object.union(base, {"policy": {"rules": []}})
	d.reasons == ["no_matching_rule"]
}

test_missing_attribute_condition_is_false if {
	d := agentguard.decision with input as object.union(base, {"policy": {"rules": [{
		"id": "c", "effect": "allow", "tools": ["*"],
		"conditions": [{"attr": "args.nope", "op": "not_in", "value": ["x"]}],
	}]}})
	d.reasons == ["no_matching_rule"]
}

# --- OPA API authorization ---------------------------------------------------------------

test_gateway_may_request_decisions if {
	authz.allow with input as {"method": "POST", "path": ["v1", "data", "agentguard", "decision"]}
}

test_health_probe_allowed if {
	authz.allow with input as {"method": "GET", "path": ["health"]}
}

test_policy_upload_refused if {
	not authz.allow with input as {"method": "PUT", "path": ["v1", "policies", "agentguard"]}
}

test_policy_delete_refused if {
	not authz.allow with input as {"method": "DELETE", "path": ["v1", "policies", "agentguard"]}
}

test_data_write_refused if {
	not authz.allow with input as {"method": "PUT", "path": ["v1", "data", "agentguard"]}
}

test_other_data_reads_refused if {
	not authz.allow with input as {"method": "GET", "path": ["v1", "data"]}
	not authz.allow with input as {"method": "POST", "path": ["v1", "data", "system", "authz"]}
}

test_query_api_refused if {
	not authz.allow with input as {"method": "POST", "path": ["v1", "query"]}
}
