package airlock.tenant

import rego.v1

test_allow if {
	decision.decision == "allow" with input as {"subject": "observer", "agent": "agent", "access": "read", "tool": "k8s.list_pods", "args": {"namespace": "orders"}} with data.airlock.allowedTools as ["k8s.list_pods"]
}

# A read tool needs no namespace: Grafana, SQL and other upstreams have none.
test_allow_without_namespace if {
	decision.decision == "allow" with input as {"subject": "observer", "agent": "agent", "access": "read", "tool": "grafana.list_datasources", "scope": "upstream", "args": {}} with data.airlock.allowedTools as ["grafana.list_datasources"]
}

test_default_deny if {
	decision.decision == "deny" with input as {}
}

test_production_approval if {
	decision.decision == "require_approval" with input as {"subject": "runner", "agent": "agent", "access": "write", "tool": "awx.deploy", "impact": "deploy", "env": "production"} with data.airlock.allowedTools as ["awx.deploy"]
}

test_write_requires_impact if {
	decision.decision == "deny" with input as {"subject": "runner", "agent": "agent", "access": "write", "tool": "awx.deploy", "env": "staging"} with data.airlock.allowedTools as ["awx.deploy"]
}

test_environment_restriction if {
	decision.decision == "deny" with input as {"subject": "observer", "agent": "agent", "access": "read", "tool": "k8s.list_pods", "scope": "upstream", "env": "prod", "allowedEnvs": ["staging"]} with data.airlock.allowedTools as ["k8s.list_pods"]
}
