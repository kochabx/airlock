package airlock.tenant

import rego.v1

test_allow if {
	decision.decision == "allow" with input as {"subject": "observer", "agent": "agent", "access": "read", "tool": "k8s.list_pods", "args": {"namespace": "orders"}} with data.airlock.allowedTools as ["k8s.list_pods"]
}

# A read tool needs no namespace: Grafana, SQL and other upstreams have none.
test_allow_without_namespace if {
	decision.decision == "allow" with input as {"subject": "observer", "agent": "agent", "access": "read", "tool": "grafana.list_datasources", "scope": "upstream", "args": {}} with data.airlock.allowedTools as ["grafana.list_datasources"]
}

test_default_deny_reports_specific_reasons if {
	decision.decision == "deny" with input as {} with data.airlock.allowedTools as []
	"missing_principal" in decision.reasons with input as {} with data.airlock.allowedTools as []
	"tool_not_allowed" in decision.reasons with input as {} with data.airlock.allowedTools as []
	"invalid_access" in decision.reasons with input as {} with data.airlock.allowedTools as []
}

test_tool_not_allowed_reason if {
	"tool_not_allowed" in decision.reasons with input as {"subject": "observer", "agent": "agent", "access": "read", "tool": "k8s.delete_pod"} with data.airlock.allowedTools as ["k8s.list_pods"]
}

test_production_approval if {
	decision.decision == "require_approval" with input as {"subject": "runner", "agent": "agent", "access": "write", "tool": "awx.deploy", "impact": "deploy", "env": "production"} with data.airlock.allowedTools as ["awx.deploy"]
}

test_write_requires_impact if {
	decision.decision == "deny" with input as {"subject": "runner", "agent": "agent", "access": "write", "tool": "awx.deploy", "env": "staging"} with data.airlock.allowedTools as ["awx.deploy"]
	"missing_impact" in decision.reasons with input as {"subject": "runner", "agent": "agent", "access": "write", "tool": "awx.deploy", "env": "staging"} with data.airlock.allowedTools as ["awx.deploy"]
}

test_environment_restriction if {
	"env_not_allowed" in decision.reasons with input as {"subject": "observer", "agent": "agent", "access": "read", "tool": "k8s.list_pods", "scope": "upstream", "env": "prod", "allowedEnvs": ["staging"]} with data.airlock.allowedTools as ["k8s.list_pods"]
	decision.decision == "allow" with input as {"subject": "observer", "agent": "agent", "access": "read", "tool": "k8s.list_pods", "scope": "upstream", "env": "prod", "allowedEnvs": ["*"]} with data.airlock.allowedTools as ["k8s.list_pods"]
}

ns_call(allowed, extra) := object.union({
	"subject": "observer",
	"agent": "agent",
	"tool": "k8s.list_pods",
	"env": "dev",
	"access": "read",
	"scope": "namespace",
	"allowedScopes": {"namespace": allowed},
}, extra)

test_namespace_isolation_blocks_other_namespace if {
	"scope_not_allowed" in decision.reasons with input as ns_call(["team-a"], {"args": {"namespace": "team-b"}}) with data.airlock.allowedTools as ["k8s.list_pods"]
}

test_namespace_isolation_allows_own_namespace if {
	decision.decision == "allow" with input as ns_call(["team-a", "team-c"], {"args": {"namespace": "team-a"}}) with data.airlock.allowedTools as ["k8s.list_pods"]
}

test_namespace_isolation_prefers_canonical_target if {
	# The canonicalized K8s target wins over a misleading argument.
	"scope_not_allowed" in decision.reasons with input as ns_call(["team-a"], {"args": {"namespace": "team-a"}, "facts": {"k8s": {"namespace": "kube-system"}}}) with data.airlock.allowedTools as ["k8s.list_pods"]
}

test_namespace_isolation_checks_k8s_and_manifest_union if {
	# An allowed k8s.namespace does not mask an unauthorized namespace in the manifest.
	"scope_not_allowed" in decision.reasons with input as ns_call(["team-a"], {"facts": {"k8s": {"namespace": "team-a"}, "k8s_manifest": {"namespaces": ["team-a", "kube-system"]}}}) with data.airlock.allowedTools as ["k8s.list_pods"]
	decision.decision == "allow" with input as ns_call(["team-a"], {"facts": {"k8s": {"namespace": "team-a"}, "k8s_manifest": {"namespaces": ["team-a"]}}}) with data.airlock.allowedTools as ["k8s.list_pods"]
}

test_namespace_isolation_checks_every_manifest_namespace if {
	"scope_not_allowed" in decision.reasons with input as ns_call(["team-a"], {"facts": {"k8s_manifest": {"namespaces": ["team-a", "team-b"]}}}) with data.airlock.allowedTools as ["k8s.list_pods"]
	decision.decision == "allow" with input as ns_call(["team-a"], {"facts": {"k8s_manifest": {"namespaces": ["team-a"]}}}) with data.airlock.allowedTools as ["k8s.list_pods"]
}

test_namespace_isolation_requires_a_target if {
	"scope_not_allowed" in decision.reasons with input as ns_call(["team-a"], {}) with data.airlock.allowedTools as ["k8s.list_pods"]
}

test_namespace_isolation_wildcard_and_unlimited if {
	decision.decision == "allow" with input as ns_call(["*"], {"args": {"namespace": "anything"}}) with data.airlock.allowedTools as ["k8s.list_pods"]
	decision.decision == "allow" with input as ns_call([], {"args": {"namespace": "anything"}}) with data.airlock.allowedTools as ["k8s.list_pods"]
}

test_namespace_isolation_ignores_upstream_scope if {
	decision.decision == "allow" with input as object.union(ns_call(["team-a"], {}), {"scope": "upstream"}) with data.airlock.allowedTools as ["k8s.list_pods"]
}

test_generic_scope_isolation if {
	db_call := {
		"subject": "observer",
		"agent": "agent",
		"tool": "db.query",
		"env": "dev",
		"access": "read",
		"scope": "database",
		"scopeArg": "dbname",
		"allowedScopes": {"database": ["analytics"]},
	}
	decision.decision == "allow" with input as object.union(db_call, {"args": {"dbname": "analytics"}}) with data.airlock.allowedTools as ["db.query"]
	"scope_not_allowed" in decision.reasons with input as object.union(db_call, {"args": {"dbname": "billing"}}) with data.airlock.allowedTools as ["db.query"]
	"scope_not_allowed" in decision.reasons with input as object.union(db_call, {"args": {"dbname": ["analytics", "billing"]}}) with data.airlock.allowedTools as ["db.query"]
	decision.decision == "allow" with input as object.union(db_call, {"args": {"dbname": ["analytics"]}}) with data.airlock.allowedTools as ["db.query"]
	"scope_not_allowed" in decision.reasons with input as db_call with data.airlock.allowedTools as ["db.query"]
}
