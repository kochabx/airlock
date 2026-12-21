# Layer 1: guardrails. Nothing below this layer can relax them.
package airlock.guardrail_layer

import rego.v1

default decision := {"decision": "allow", "reasons": [], "obligations": {}}

decision := {"decision": "deny", "reasons": sort([r | some r in reasons]), "obligations": {}} if count(reasons) > 0

guardrail_enabled(name) if not data.airlock.guardrails[name] == false

destructive_programs := {
	"rm", "dd", "shred", "wipefs", "fdisk", "sfdisk", "parted", "mkswap",
	"blkdiscard", "lvremove", "vgremove", "zpool",
	"reboot", "shutdown", "halt", "poweroff", "init", "telinit",
}

destructive(p) if p in destructive_programs

destructive(p) if startswith(p, "mkfs")

sensitive_path(t) if startswith(t, "/etc/")

sensitive_path(t) if startswith(t, "/boot/")

sensitive_path(t) if startswith(t, "/root/")

sensitive_path(t) if startswith(t, "/sys/")

sensitive_path(t) if startswith(t, "/var/spool/cron/")

sensitive_path(t) if startswith(t, "/dev/sd")

sensitive_path(t) if startswith(t, "/dev/nvme")

sensitive_path(t) if startswith(t, "/proc/sys")

reasons contains "destructive_command" if {
	guardrail_enabled("destructive_command")
	some p in input.facts.shell.programs
	destructive(p)
}

reasons contains "pipe_to_interpreter" if input.facts.shell.pipesToInterpreter

reasons contains "shell_interpreter" if {
	guardrail_enabled("shell_interpreter")
	input.facts.shell.hasInterpreter
}

reasons contains "env_override" if {
	guardrail_enabled("env_override")
	input.facts.shell.hasEnvOverride
}

reasons contains "sensitive_redirect" if {
	some t in input.facts.shell.redirectTargets
	sensitive_path(t)
}

reasons contains "unbounded_sql_write" if {
	input.facts.sql.statementType in {"UPDATE", "DELETE"}
	not input.facts.sql.hasWhere
}

reasons contains "sql_ddl" if {
	guardrail_enabled("sql_ddl")
	input.facts.sql.statementType == "DDL"
}

reasons contains "sql_privilege_change" if {
	guardrail_enabled("sql_privilege_change")
	input.facts.sql.statementType in {"PRIVILEGE", "DYNAMIC", "ADMIN"}
}

reasons contains "read_tool_mutates" if {
	input.access == "read"
	input.facts.sql
	not input.facts.sql.readOnly
}

reasons contains "secret_read" if {
	input.facts.k8s.resource == "secrets"
	input.facts.k8s.verb in {"get", "list", "watch"}
}

k8s_mutating_verbs := {"create", "update", "patch", "delete", "deletecollection"}

reasons contains "read_tool_mutates" if {
	input.access == "read"
	lower(input.facts.k8s.verb) in k8s_mutating_verbs
}

# Container escapes through manifests or patches.
reasons contains "privileged_container" if input.facts.k8s_manifest.privileged

reasons contains "privilege_escalation" if input.facts.k8s_manifest.allowPrivilegeEscalation

reasons contains "secret_read" if input.facts.k8s_manifest.readsSecret

cluster_privileged_kinds := {
	"ClusterRole", "ClusterRoleBinding",
	"ValidatingWebhookConfiguration", "MutatingWebhookConfiguration",
}

reasons contains "cluster_rbac_change" if {
	guardrail_enabled("cluster_rbac_change")
	some k in input.facts.k8s_manifest.kinds
	k in cluster_privileged_kinds
}

reasons contains "host_namespace" if input.facts.k8s_manifest.hostNetwork

reasons contains "host_namespace" if input.facts.k8s_manifest.hostPID

reasons contains "host_namespace" if input.facts.k8s_manifest.hostIPC

reasons contains "sensitive_host_path" if {
	some p in input.facts.k8s_manifest.hostPaths
	sensitive_host_path(p)
}

reasons contains "dangerous_capability" if {
	some c in input.facts.k8s_manifest.addedCapabilities
	c in dangerous_capabilities
}

# An empty path means the hostPath could not be read: treat it as sensitive.
sensitive_host_path(p) if p in {"", "/"}

sensitive_host_path(p) if {
	some dir in sensitive_host_dirs
	p == dir
}

sensitive_host_path(p) if {
	some dir in sensitive_host_dirs
	startswith(p, concat("", [dir, "/"]))
}

sensitive_host_dirs := {
	"/etc", "/root", "/home", "/boot", "/dev", "/proc", "/sys",
	"/var/run", "/run", "/var/lib/kubelet", "/var/lib/docker", "/var/lib/containerd",
	"/var/log", "/usr", "/bin", "/sbin", "/lib",
}

dangerous_capabilities := {
	"*",
	"ALL", "SYS_ADMIN", "SYS_PTRACE", "SYS_MODULE", "SYS_RAWIO", "SYS_BOOT",
	"NET_ADMIN", "DAC_READ_SEARCH", "BPF", "PERFMON", "MAC_ADMIN",
}

# A PromQL/LogQL selector that can match every series scans the whole
# monitoring database.
reasons contains "unbounded_query" if input.facts.query.unboundedRegex

# Redis: commands that wipe data, run arbitrary code, reconfigure or
# replicate the server, or stall its single main thread.
redis := input.facts.redis

redis_dangerous_commands := {
	"KEYS", "FLUSHALL", "FLUSHDB", "SWAPDB", "EVAL", "EVALSHA", "EVAL_RO", "EVALSHA_RO", "FCALL", "FCALL_RO",
	"DEBUG", "SHUTDOWN", "SLAVEOF", "REPLICAOF", "FAILOVER", "MODULE", "MONITOR", "SAVE", "SYNC", "PSYNC", "MIGRATE",
}

reasons contains "redis_dangerous_command" if redis.command in redis_dangerous_commands

reasons contains "redis_admin_command" if redis.isAdmin

reasons contains "redis_blocking_command" if redis.isBlocking

reasons contains "read_tool_mutates" if {
	input.access == "read"
	redis.isWrite
}

reasons contains "redis_wildcard_write" if {
	guardrail_enabled("redis_wildcard_write")
	redis.isWrite
	redis.hasWildcardKey
}

# A2A delegation guardrails: prevent delegation loops and unbounded hop chains.
reasons contains "a2a_delegation_loop" if {
	input.kind == "a2a_task"
	input.facts.delegationLoop == true
}

reasons contains "a2a_delegation_hop_limit" if {
	input.kind == "a2a_task"
	input.facts.delegationHops > input.facts.maxHops
}

# LLM data-sensitivity guardrail: keep P0 / restricted / confidential or
# tainted sessions off public cloud models.
reasons contains "llm_public_model_sensitive_data" if {
	input.kind == "llm"
	input.facts.llm.providerSensitivity == "public"
	input.facts.llm.dataSensitivity in {"P0", "restricted", "confidential"}
}

reasons contains "llm_public_model_sensitive_data" if {
	input.kind == "llm"
	input.facts.llm.providerSensitivity == "public"
	input.facts.llm.sessionTainted == true
}
