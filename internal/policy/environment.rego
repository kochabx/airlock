# Layer 2: environment and asset policy (change windows, critical assets,
# monitoring query budgets). Settings come from data.settings.environment in
# a policy bundle or directory.
package airlock.environment

import rego.v1

default decision := {"decision": "allow", "reasons": [], "obligations": {}}

decision := {"decision": "deny", "reasons": sort([r | some r in deny_reasons]), "obligations": {}} if count(deny_reasons) > 0

decision := {
	"decision": "require_approval",
	"reasons": ["critical_asset_quorum"],
	"obligations": {"approvalQuorum": quorum},
} if {
	count(deny_reasons) == 0
	writes
	input.facts.asset.criticality == "P0"
}

default settings := {}

settings := data.settings.environment

quorum := object.get(settings, "criticalQuorum", 2)

env := lower(input.env)

now_ns := time.parse_rfc3339_ns(input.time)

writes if input.access == "write"

deny_reasons contains "change_freeze" if {
	writes
	some freeze in object.get(settings, "freezes", [])
	lowered(freeze.environments, env)
	now_ns >= time.parse_rfc3339_ns(freeze.start)
	now_ns < time.parse_rfc3339_ns(freeze.end)
}

deny_reasons contains "night_write_block" if {
	writes
	night
}

# Generic resource scope isolation: a principal limited on input.scope
# (via allowedScopes[input.scope]) may use a scoped tool only on those
# targets. For "namespace", the target comes from the canonicalized K8s call,
# then the manifest, then args[scope_arg]; for other scopes, from args[scope_arg].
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

target_scope_values := {ns} if {
	input.scope == "namespace"
	ns := input.facts.k8s.namespace
	is_string(ns)
	ns != ""
} else := {ns | some ns in input.facts.k8s_manifest.namespaces} if {
	input.scope == "namespace"
	count(object.get(object.get(input.facts, "k8s_manifest", {}), "namespaces", [])) > 0
} else := {val} if {
	val := object.get(object.get(input, "args", {}), scope_arg, "")
	is_string(val)
	val != ""
} else := set()

# The night window runs from startHour to endHour. It wraps midnight when
# startHour > endHour (22 -> 6); otherwise it is the same-day span
# [startHour, endHour) (1 -> 5). Equal hours mean no window.
night if {
	block := settings.nightWriteBlock
	lowered(block.environments, env)
	block.startHour > block.endHour
	hour := night_hour(block)
	hour >= block.startHour
}

night if {
	block := settings.nightWriteBlock
	lowered(block.environments, env)
	block.startHour > block.endHour
	hour := night_hour(block)
	hour < block.endHour
}

night if {
	block := settings.nightWriteBlock
	lowered(block.environments, env)
	block.startHour < block.endHour
	hour := night_hour(block)
	hour >= block.startHour
	hour < block.endHour
}

night_hour(block) := hour if {
	[hour, _, _] := time.clock([now_ns, object.get(block, "timezone", "UTC")])
}

# lowered reports whether value is in list, ignoring case.
lowered(list, value) if {
	some item in list
	lower(item) == value
}

# Monitoring query budgets (PromQL / LogQL facts from the canonicalizer).
query := input.facts.query

deny_reasons contains "query_range_too_large" if {
	query.maxRangeSeconds > object.get(settings, "maxQueryRangeSeconds", 604800)
}

deny_reasons contains "query_subquery_too_deep" if {
	query.subqueryDepth > object.get(settings, "maxSubqueryDepth", 1)
}

# Without a namespace/service style label a query spans every workload;
# that is fine for a short window, not for a long scan.
deny_reasons contains "query_missing_scope_labels" if {
	not query.hasRequiredLabels
	query.maxRangeSeconds > object.get(settings, "unscopedQueryMaxRangeSeconds", 3600)
}
