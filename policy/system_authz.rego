# OPA's own API authorization (run with --authorization=basic).
#
# The gateway may only ask for a decision and probe health. Everything else, including
# PUT/DELETE /v1/policies and /v1/data writes, is refused, so policy cannot be replaced at
# runtime even by something that reaches the internal `pdp` network.
package system.authz

import rego.v1

default allow := false

allow if {
	input.method == "POST"
	input.path == ["v1", "data", "agentguard", "decision"]
}

allow if {
	input.method == "GET"
	input.path == ["health"]
}
