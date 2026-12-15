# Layer 3: tenant, RBAC and ABAC allow-list. Default deny.
package airlock.tenant

import rego.v1

default decision := {"decision": "deny", "reasons": ["not_authorized"], "obligations": {}}

decision := {"decision": "deny", "reasons": sort([r | some r in deny_reasons]), "obligations": {}} if {
	count(deny_reasons) > 0
}

decision := {"decision": "allow", "reasons": ["read_allowlist"], "obligations": {}} if {
	count(deny_reasons) == 0
	object.get(input, "access", "") == "read"
}

decision := {"decision": "allow", "reasons": ["approved_write"], "obligations": {}} if {
	count(deny_reasons) == 0
	object.get(input, "access", "") == "write"
	not approval_required
}

decision := {"decision": "require_approval", "reasons": ["approval_required"], "obligations": {}} if {
	count(deny_reasons) == 0
	object.get(input, "access", "") == "write"
	approval_required
}

deny_reasons contains "missing_principal" if {
	object.get(input, "subject", "") == ""
}

deny_reasons contains "missing_principal" if {
	object.get(input, "agent", "") == ""
}

deny_reasons contains "tool_not_allowed" if {
	not object.get(input, "tool", "") in data.airlock.allowedTools
}

deny_reasons contains "invalid_access" if {
	not object.get(input, "access", "") in {"read", "write"}
}

deny_reasons contains "missing_impact" if {
	object.get(input, "access", "") == "write"
	object.get(input, "impact", "") == ""
}

deny_reasons contains "env_not_allowed" if {
	not environment_allowed
}

# Principals limited to some environments may not act on others.
allowed_envs := object.get(input, "allowedEnvs", [])

environment_allowed if count(allowed_envs) == 0

environment_allowed if "*" in allowed_envs

environment_allowed if lower(object.get(input, "env", "")) in {lower(e) | some e in allowed_envs}

# Generic resource scope isolation: a principal limited on input.scope
# (via allowedScopes[input.scope]) may use a scoped tool only on those
# targets. For "namespace", the target is the union of the canonicalized K8s
# namespace and any manifest namespaces, falling back to args[scope_arg].
# A call naming no target is refused when limited.
deny_reasons contains "scope_not_allowed" if {
	scope_limited
	some v in target_scope_values
	not v in allowed_scope_values
}

deny_reasons contains "scope_not_allowed" if {
	scope_limited
	count(target_scope_values) == 0
}

allowed_scope_values := object.get(object.get(input, "allowedScopes", {}), input.scope, [])

scope_limited if {
	is_string(input.scope)
	input.scope != ""
	input.scope != "upstream"
	count(allowed_scope_values) > 0
	not "*" in allowed_scope_values
}

scope_arg := arg if {
	arg := input.scopeArg
	is_string(arg)
	arg != ""
} else := input.scope

canonical_namespaces contains ns if {
	input.scope == "namespace"
	ns := input.facts.k8s.namespace
	is_string(ns)
	ns != ""
}

canonical_namespaces contains ns if {
	input.scope == "namespace"
	some ns in object.get(object.get(input.facts, "k8s_manifest", {}), "namespaces", [])
	is_string(ns)
	ns != ""
}

arg_scope_values contains val if {
	val := object.get(object.get(input, "args", {}), scope_arg, "")
	is_string(val)
	val != ""
}

arg_scope_values contains val if {
	vals := object.get(object.get(input, "args", {}), scope_arg, [])
	is_array(vals)
	some val in vals
	is_string(val)
	val != ""
}

target_scope_values := canonical_namespaces if {
	count(canonical_namespaces) > 0
} else := arg_scope_values

approval_required if input.approval == true
approval_required if lower(object.get(input, "env", "")) in {"production", "prod"}
