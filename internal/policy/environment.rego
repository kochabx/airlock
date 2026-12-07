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

# Namespace isolation: a principal limited to some namespaces (oidc.groups
# or identities[].namespaces) may use a namespace-scoped tool only on those.
# The target comes from the canonicalized K8s call, then the manifest, then
# the namespace argument; a call naming no namespace is refused.
deny_reasons contains "namespace_not_allowed" if {
	input.scope == "namespace"
	namespace_limited
	some ns in target_namespaces
	not ns in input.allowedNamespaces
}

deny_reasons contains "namespace_not_allowed" if {
	input.scope == "namespace"
	namespace_limited
	count(target_namespaces) == 0
}

namespace_limited if {
	count(object.get(input, "allowedNamespaces", [])) > 0
	not "*" in input.allowedNamespaces
}

target_namespaces := {ns} if {
	ns := input.facts.k8s.namespace
	is_string(ns)
	ns != ""
} else := {ns | some ns in input.facts.k8s_manifest.namespaces} if {
	count(object.get(object.get(input.facts, "k8s_manifest", {}), "namespaces", [])) > 0
} else := {ns} if {
	ns := input.args.namespace
	is_string(ns)
	ns != ""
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
