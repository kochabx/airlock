# Layer 3: tenant, RBAC and ABAC allow-list. Default deny.
package airlock.read

import rego.v1

default result := {"decision": "deny", "reason": "outside_read_allowlist", "obligations": {}}

result := {"decision": "allow", "reason": "read_allowlist", "obligations": {}} if {
	input.subject != ""
	input.agent != ""
	input.risk == "read"
	input.tool in data.airlock.allowedTools
	read_scope_allowed
	environment_allowed
}

# A read tool that is allowed, but not for this namespace, gets a specific
# reason so the caller can correct the namespace instead of guessing.
result := {"decision": "deny", "reason": "namespace_not_allowed", "obligations": {}} if {
	input.subject != ""
	input.agent != ""
	input.risk == "read"
	input.tool in data.airlock.allowedTools
	not read_scope_allowed
}

# Principals limited to some environments may not act on others.
environment_allowed if count(object.get(input, "allowedEnvs", [])) == 0

environment_allowed if lower(input.env) in {lower(e) | some e in input.allowedEnvs}


read_scope_allowed if {
 input.scope == "upstream"
}

read_scope_allowed if {
 is_string(input.args.namespace)
 input.args.namespace in data.airlock.namespaces
}


result := {"decision": "allow", "reason": "approved_write", "obligations": {}} if {
 write_allowed
 not approval_required
}

result := {"decision": "require_approval", "reason": "approval_required", "obligations": {}} if {
 write_allowed
 approval_required
}

write_allowed if {
 input.subject != ""
 input.agent != ""
 input.risk == "write"
 input.tool in data.airlock.allowedTools
 input.impact != ""
 environment_allowed
}

approval_required if input.approval == true
approval_required if lower(input.env) in {"production", "prod"}
