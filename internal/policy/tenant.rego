# Layer 3: tenant, RBAC and ABAC allow-list. Default deny.
package airlock.tenant

import rego.v1

default decision := {"decision": "deny", "reason": "outside_read_allowlist", "obligations": {}}

decision := {"decision": "allow", "reason": "read_allowlist", "obligations": {}} if {
	input.subject != ""
	input.agent != ""
	input.access == "read"
	input.tool in data.airlock.allowedTools
	environment_allowed
}

# Namespace limits of scope: namespace tools are per principal
# (allowedNamespaces) and enforced by the environment layer.

# Principals limited to some environments may not act on others.
environment_allowed if count(object.get(input, "allowedEnvs", [])) == 0

environment_allowed if lower(input.env) in {lower(e) | some e in input.allowedEnvs}


decision := {"decision": "allow", "reason": "approved_write", "obligations": {}} if {
	write_allowed
	not approval_required
}

decision := {"decision": "require_approval", "reason": "approval_required", "obligations": {}} if {
	write_allowed
	approval_required
}

write_allowed if {
	input.subject != ""
	input.agent != ""
	input.access == "write"
	input.tool in data.airlock.allowedTools
	input.impact != ""
	environment_allowed
}

approval_required if input.approval == true
approval_required if lower(input.env) in {"production", "prod"}
