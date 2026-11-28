package agentguard_test

import rego.v1

import data.agentguard
import data.system.authz

# --- decision: deny by default ----------------------------------------------------------

test_empty_input_is_denied if {
	d := agentguard.decision with input as {}
	d.effect == "deny"
	d.reasons == ["default_deny"]
}

test_input_cannot_grant_itself_allow if {
	d := agentguard.decision with input as {
		"effect": "allow",
		"decision": {"effect": "allow"},
		"rules": [{"effect": "allow", "tools": ["*"]}],
		"override": true,
	}
	d.effect == "deny"
}

test_decision_names_bundle_version if {
	d := agentguard.decision with input as {}
	d.bundle_version == agentguard.bundle_version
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
