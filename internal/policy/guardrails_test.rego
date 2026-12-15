package airlock.guardrails

import rego.v1

test_prod_rm_denied if {
	decision.decision == "deny" with input as {"env": "prod", "facts": {"shell": {"programs": ["rm"]}}}
}

test_staging_rm_allowed if {
	decision.decision == "allow" with input as {"env": "staging", "facts": {"shell": {"programs": ["rm"]}}}
}

test_mkfs_variant_denied if {
	decision.decision == "deny" with input as {"env": "production", "facts": {"shell": {"programs": ["mkfs.ext4"]}}}
}

test_decode_pipe_denied if {
	"pipe_to_interpreter" in decision.reasons with input as {"env": "dev", "facts": {"shell": {"programs": ["base64", "sh"], "pipesToInterpreter": true}}}
}

test_delete_without_where_denied if {
	decision.decision == "deny" with input as {"env": "dev", "facts": {"sql": {"statementType": "DELETE", "hasWhere": false}}}
}

test_read_tool_write_sql_denied if {
	decision.decision == "deny" with input as {"env": "dev", "access": "read", "facts": {"sql": {"statementType": "UPDATE", "hasWhere": true, "readOnly": false}}}
}

test_secret_read_denied if {
	decision.decision == "deny" with input as {"env": "dev", "facts": {"k8s": {"resource": "secrets", "verb": "get"}}}
}

test_read_tool_k8s_mutate_denied if {
	"read_tool_mutates" in decision.reasons with input as {"env": "dev", "access": "read", "facts": {"k8s": {"resource": "pods", "verb": "delete"}}}
	"read_tool_mutates" in decision.reasons with input as {"env": "dev", "access": "read", "facts": {"k8s": {"resource": "pods", "verb": "PATCH"}}}
	decision.decision == "allow" with input as {"env": "dev", "access": "read", "facts": {"k8s": {"resource": "pods", "verb": "get"}}}
	decision.decision == "allow" with input as {"env": "dev", "access": "write", "facts": {"k8s": {"resource": "pods", "verb": "delete"}}}
}

test_plain_call_allowed if {
	decision.decision == "allow" with input as {"env": "prod"}
}

test_privileged_container_denied if {
	"privileged_container" in decision.reasons with input as {"env": "dev", "facts": {"k8s_manifest": {"privileged": true, "hostPaths": []}}}
}

test_host_network_denied if {
	"host_namespace" in decision.reasons with input as {"env": "dev", "facts": {"k8s_manifest": {"hostNetwork": true}}}
}

test_host_pid_denied if {
	"host_namespace" in decision.reasons with input as {"env": "dev", "facts": {"k8s_manifest": {"hostPID": true}}}
}

test_root_host_path_denied if {
	"sensitive_host_path" in decision.reasons with input as {"env": "dev", "facts": {"k8s_manifest": {"hostPaths": ["/"]}}}
}

test_docker_socket_denied if {
	"sensitive_host_path" in decision.reasons with input as {"env": "dev", "facts": {"k8s_manifest": {"hostPaths": ["/var/run/docker.sock"]}}}
}

test_data_host_path_allowed if {
	decision.decision == "allow" with input as {"env": "dev", "facts": {"k8s_manifest": {"hostPaths": ["/data/cache"], "addedCapabilities": ["NET_BIND_SERVICE"]}}}
}

test_sys_admin_denied if {
	"dangerous_capability" in decision.reasons with input as {"env": "dev", "facts": {"k8s_manifest": {"addedCapabilities": ["SYS_ADMIN"]}}}
}

test_scale_patch_allowed if {
	decision.decision == "allow" with input as {"env": "prod", "facts": {"k8s_manifest": {"modifiedPaths": ["spec.replicas"], "hostPaths": [], "addedCapabilities": []}}}
}

test_unbounded_query_denied if {
	"unbounded_query" in decision.reasons with input as {"env": "dev", "facts": {"query": {"unboundedRegex": true}}}
}

test_scoped_query_allowed if {
	decision.decision == "allow" with input as {"env": "prod", "facts": {"query": {"unboundedRegex": false, "hasRequiredLabels": true, "maxRangeSeconds": 300}}}
}

test_redis_flushall_denied if {
	"redis_dangerous_command" in decision.reasons with input as {"env": "dev", "facts": {"redis": {"command": "FLUSHALL", "isAdmin": true, "isWrite": true}}}
}

test_redis_config_set_denied if {
	"redis_admin_command" in decision.reasons with input as {"env": "dev", "facts": {"redis": {"command": "CONFIG", "subcommand": "SET", "isAdmin": true}}}
}

test_redis_keys_denied if {
	"redis_blocking_command" in decision.reasons with input as {"env": "dev", "facts": {"redis": {"command": "KEYS", "isBlocking": true}}}
}

test_redis_write_on_read_tool_denied if {
	"read_tool_mutates" in decision.reasons with input as {"env": "dev", "access": "read", "facts": {"redis": {"command": "SET", "isWrite": true}}}
}

test_redis_get_allowed if {
	decision.decision == "allow" with input as {"env": "prod", "access": "read", "facts": {"redis": {"command": "GET", "isWrite": false, "isAdmin": false, "isBlocking": false}}}
}

test_a2a_delegation_loop_denied if {
	"a2a_delegation_loop" in decision.reasons with input as {"env": "prod", "kind": "a2a_task", "facts": {"delegationLoop": true, "delegationHops": 2, "maxHops": 4}}
}

test_a2a_delegation_hop_limit_denied if {
	"a2a_delegation_hop_limit" in decision.reasons with input as {"env": "prod", "kind": "a2a_task", "facts": {"delegationLoop": false, "delegationHops": 5, "maxHops": 4}}
}

test_a2a_delegation_within_limit_allowed if {
	decision.decision == "allow" with input as {"env": "prod", "kind": "a2a_task", "facts": {"delegationLoop": false, "delegationHops": 2, "maxHops": 4}}
}

test_llm_public_model_p0_denied if {
	"llm_public_model_sensitive_data" in decision.reasons with input as {"env": "prod", "kind": "llm", "facts": {"llm": {"providerSensitivity": "public", "dataSensitivity": "P0"}}}
}

test_llm_public_model_tainted_session_denied if {
	"llm_public_model_sensitive_data" in decision.reasons with input as {"env": "prod", "kind": "llm", "facts": {"llm": {"providerSensitivity": "public", "sessionTainted": true}}}
}

test_llm_internal_model_p0_allowed if {
	decision.decision == "allow" with input as {"env": "prod", "kind": "llm", "facts": {"llm": {"providerSensitivity": "internal", "dataSensitivity": "P0", "sessionTainted": true}}}
}

test_manifest_reads_secret_denied if {
	"secret_read" in decision.reasons with input as {"env": "dev", "facts": {"k8s_manifest": {"readsSecret": true}}}
}

test_manifest_privilege_escalation_denied if {
	"privilege_escalation" in decision.reasons with input as {"env": "dev", "facts": {"k8s_manifest": {"allowPrivilegeEscalation": true}}}
}

test_cluster_rbac_change_prod_denied if {
	"cluster_rbac_change" in decision.reasons with input as {"env": "prod", "facts": {"k8s_manifest": {"kinds": ["ClusterRoleBinding"]}}}
	decision.decision == "allow" with input as {"env": "dev", "facts": {"k8s_manifest": {"kinds": ["ClusterRoleBinding"]}}}
}

test_shell_extra_paths_and_destructive_programs if {
	"sensitive_redirect" in decision.reasons with input as {"env": "dev", "facts": {"shell": {"redirectTargets": ["/root/.ssh/authorized_keys"]}}}
	"prod_destructive_command" in decision.reasons with input as {"env": "prod", "facts": {"shell": {"programs": ["lvremove"]}}}
}

test_redis_prod_wildcard_write_denied if {
	"redis_wildcard_write" in decision.reasons with input as {"env": "prod", "facts": {"redis": {"command": "DEL", "isWrite": true, "hasWildcardKey": true}}}
	decision.decision == "allow" with input as {"env": "dev", "facts": {"redis": {"command": "DEL", "isWrite": true, "hasWildcardKey": true}}}
}
