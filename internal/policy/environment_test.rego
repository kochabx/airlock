package airlock.environment

import rego.v1

freeze := {"freezes": [{"environments": ["prod"], "start": "2026-12-01T00:00:00Z", "end": "2026-12-08T00:00:00Z"}]}

test_freeze_blocks_writes if {
	decision.decision == "deny" with input as {"env": "prod", "access": "write", "time": "2026-12-03T10:00:00Z"} with data.settings.environment as freeze
}

test_freeze_allows_reads if {
	decision.decision == "allow" with input as {"env": "prod", "access": "read", "time": "2026-12-03T10:00:00Z"} with data.settings.environment as freeze
}

test_night_block if {
	decision.decision == "deny" with input as {"env": "prod", "access": "write", "time": "2026-12-03T23:30:00Z"} with data.settings.environment as {"nightWriteBlock": {"environments": ["prod"], "startHour": 22, "endHour": 6}}
}

test_daytime_write_allowed if {
	decision.decision == "allow" with input as {"env": "prod", "access": "write", "time": "2026-12-03T12:00:00Z"} with data.settings.environment as {"nightWriteBlock": {"environments": ["prod"], "startHour": 22, "endHour": 6}}
}

test_p0_quorum if {
	decision.obligations.approvalQuorum == 2 with input as {"env": "prod", "access": "write", "time": "2026-12-03T12:00:00Z", "facts": {"asset": {"criticality": "P0"}}}
}

test_query_range_too_large if {
	"query_range_too_large" in decision.reasons with input as {"env": "prod", "access": "read", "time": "2026-12-03T12:00:00Z", "facts": {"query": {"maxRangeSeconds": 2592000, "hasRequiredLabels": true, "subqueryDepth": 0}}}
}

test_query_range_setting if {
	decision.decision == "allow" with input as {"env": "prod", "access": "read", "time": "2026-12-03T12:00:00Z", "facts": {"query": {"maxRangeSeconds": 2592000, "hasRequiredLabels": true, "subqueryDepth": 0}}} with data.settings.environment as {"maxQueryRangeSeconds": 2592000}
}

test_query_subquery_too_deep if {
	"query_subquery_too_deep" in decision.reasons with input as {"env": "prod", "access": "read", "time": "2026-12-03T12:00:00Z", "facts": {"query": {"maxRangeSeconds": 3600, "hasRequiredLabels": true, "subqueryDepth": 2}}}
}

test_unscoped_long_query_denied if {
	"query_missing_scope_labels" in decision.reasons with input as {"env": "prod", "access": "read", "time": "2026-12-03T12:00:00Z", "facts": {"query": {"maxRangeSeconds": 86400, "hasRequiredLabels": false, "subqueryDepth": 0}}}
}

test_unscoped_short_query_allowed if {
	decision.decision == "allow" with input as {"env": "prod", "access": "read", "time": "2026-12-03T12:00:00Z", "facts": {"query": {"maxRangeSeconds": 300, "hasRequiredLabels": false, "subqueryDepth": 0}}}
}

ns_call(allowed, extra) := object.union({"env": "dev", "access": "read", "scope": "namespace", "time": "2026-12-03T12:00:00Z", "allowedScopes": {"namespace": allowed}}, extra)

test_namespace_isolation_blocks_other_namespace if {
	"scope_not_allowed" in decision.reasons with input as ns_call(["team-a"], {"args": {"namespace": "team-b"}})
}

test_namespace_isolation_allows_own_namespace if {
	decision.decision == "allow" with input as ns_call(["team-a", "team-c"], {"args": {"namespace": "team-a"}})
}

test_namespace_isolation_prefers_canonical_target if {
	# The canonicalized K8s target wins over a misleading argument.
	"scope_not_allowed" in decision.reasons with input as ns_call(["team-a"], {"args": {"namespace": "team-a"}, "facts": {"k8s": {"namespace": "kube-system"}}})
}

test_namespace_isolation_checks_every_manifest_namespace if {
	"scope_not_allowed" in decision.reasons with input as ns_call(["team-a"], {"facts": {"k8s_manifest": {"namespaces": ["team-a", "team-b"]}}})
	decision.decision == "allow" with input as ns_call(["team-a"], {"facts": {"k8s_manifest": {"namespaces": ["team-a"]}}})
}

test_namespace_isolation_requires_a_target if {
	"scope_not_allowed" in decision.reasons with input as ns_call(["team-a"], {})
}

test_namespace_isolation_wildcard_and_unlimited if {
	decision.decision == "allow" with input as ns_call(["*"], {"args": {"namespace": "anything"}})
	decision.decision == "allow" with input as ns_call([], {"args": {"namespace": "anything"}})
}

test_namespace_isolation_ignores_upstream_scope if {
	decision.decision == "allow" with input as object.union(ns_call(["team-a"], {}), {"scope": "upstream"})
}

test_generic_scope_isolation if {
	db_call := {"env": "dev", "access": "read", "scope": "database", "scopeArg": "dbname", "time": "2026-12-03T12:00:00Z", "allowedScopes": {"database": ["analytics"]}}
	decision.decision == "allow" with input as object.union(db_call, {"args": {"dbname": "analytics"}})
	"scope_not_allowed" in decision.reasons with input as object.union(db_call, {"args": {"dbname": "billing"}})
	"scope_not_allowed" in decision.reasons with input as db_call
}

# A same-day window (1 -> 5) blocks only inside it, not all day.
test_same_day_night_window if {
	block := {"nightWriteBlock": {"environments": ["prod"], "startHour": 1, "endHour": 5}}
	decision.decision == "deny" with input as {"env": "prod", "access": "write", "time": "2026-12-03T03:00:00Z"} with data.settings.environment as block
	decision.decision == "allow" with input as {"env": "prod", "access": "write", "time": "2026-12-03T12:00:00Z"} with data.settings.environment as block
	decision.decision == "allow" with input as {"env": "prod", "access": "write", "time": "2026-12-03T00:30:00Z"} with data.settings.environment as block
}

# Environment names in settings match case-insensitively.
test_mixed_case_settings if {
	decision.decision == "deny" with input as {"env": "PROD", "access": "write", "time": "2026-12-03T10:00:00Z"} with data.settings.environment as {"freezes": [{"environments": ["Prod"], "start": "2026-12-01T00:00:00Z", "end": "2026-12-08T00:00:00Z"}]}
	decision.decision == "deny" with input as {"env": "prod", "access": "write", "time": "2026-12-03T23:30:00Z"} with data.settings.environment as {"nightWriteBlock": {"environments": ["PROD"], "startHour": 22, "endHour": 6}}
}
