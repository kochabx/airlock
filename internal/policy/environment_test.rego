package airlock.environment

import rego.v1

freeze := {"freezes": [{"environments": ["prod"], "start": "2026-12-01T00:00:00Z", "end": "2026-12-08T00:00:00Z"}]}

test_freeze_blocks_writes if {
	decision.decision == "deny" with input as {"env": "prod", "risk": "write", "time": "2026-12-03T10:00:00Z"} with data.settings.environment as freeze
}

test_freeze_allows_reads if {
	decision.decision == "allow" with input as {"env": "prod", "risk": "read", "time": "2026-12-03T10:00:00Z"} with data.settings.environment as freeze
}

test_night_block if {
	decision.decision == "deny" with input as {"env": "prod", "risk": "write", "time": "2026-12-03T23:30:00Z"} with data.settings.environment as {"nightWriteBlock": {"environments": ["prod"], "startHour": 22, "endHour": 6}}
}

test_daytime_write_allowed if {
	decision.decision == "allow" with input as {"env": "prod", "risk": "write", "time": "2026-12-03T12:00:00Z"} with data.settings.environment as {"nightWriteBlock": {"environments": ["prod"], "startHour": 22, "endHour": 6}}
}

test_p0_quorum if {
	decision.obligations.approvalQuorum == 2 with input as {"env": "prod", "risk": "write", "time": "2026-12-03T12:00:00Z", "facts": {"asset": {"criticality": "P0"}}}
}

test_query_range_too_large if {
	"query_range_too_large" in decision.reasons with input as {"env": "prod", "risk": "read", "time": "2026-12-03T12:00:00Z", "facts": {"query": {"maxRangeSeconds": 2592000, "hasRequiredLabels": true, "subqueryDepth": 0}}}
}

test_query_range_setting if {
	decision.decision == "allow" with input as {"env": "prod", "risk": "read", "time": "2026-12-03T12:00:00Z", "facts": {"query": {"maxRangeSeconds": 2592000, "hasRequiredLabels": true, "subqueryDepth": 0}}} with data.settings.environment as {"maxQueryRangeSeconds": 2592000}
}

test_query_subquery_too_deep if {
	"query_subquery_too_deep" in decision.reasons with input as {"env": "prod", "risk": "read", "time": "2026-12-03T12:00:00Z", "facts": {"query": {"maxRangeSeconds": 3600, "hasRequiredLabels": true, "subqueryDepth": 2}}}
}

test_unscoped_long_query_denied if {
	"query_missing_scope_labels" in decision.reasons with input as {"env": "prod", "risk": "read", "time": "2026-12-03T12:00:00Z", "facts": {"query": {"maxRangeSeconds": 86400, "hasRequiredLabels": false, "subqueryDepth": 0}}}
}

test_unscoped_short_query_allowed if {
	decision.decision == "allow" with input as {"env": "prod", "risk": "read", "time": "2026-12-03T12:00:00Z", "facts": {"query": {"maxRangeSeconds": 300, "hasRequiredLabels": false, "subqueryDepth": 0}}}
}
