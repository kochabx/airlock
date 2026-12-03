package airlock.read

import rego.v1

test_allow if {
	result.decision == "allow" with input as {"subject": "observer", "agent": "agent", "risk": "read", "tool": "k8s.list_pods", "args": {"namespace": "orders"}} with data.airlock.allowedTools as ["k8s.list_pods"] with data.airlock.namespaces as ["orders"]
}

test_default_deny if {
	result.decision == "deny" with input as {}
}

test_production_approval if {
	result.decision == "require_approval" with input as {"subject": "runner", "agent": "agent", "risk": "write", "tool": "awx.deploy", "impact": "deploy", "env": "production"} with data.airlock.allowedTools as ["awx.deploy"]
}

test_write_requires_impact if {
	result.decision == "deny" with input as {"subject": "runner", "agent": "agent", "risk": "write", "tool": "awx.deploy", "env": "staging"} with data.airlock.allowedTools as ["awx.deploy"]
}

test_environment_restriction if {
	result.decision == "deny" with input as {"subject": "observer", "agent": "agent", "risk": "read", "tool": "k8s.list_pods", "scope": "upstream", "env": "prod", "allowedEnvs": ["staging"]} with data.airlock.allowedTools as ["k8s.list_pods"]
}

test_namespace_reason if {
	result.reason == "namespace_not_allowed" with input as {"subject": "observer", "agent": "agent", "risk": "read", "tool": "k8s.list_pods", "args": {"namespace": "kube-system"}} with data.airlock.allowedTools as ["k8s.list_pods"] with data.airlock.namespaces as ["orders"]
}
