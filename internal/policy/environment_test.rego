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
