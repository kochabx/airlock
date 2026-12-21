package broker

import (
	"errors"
	"strings"
)

// Explanation tells an agent why a call failed in terms it can act on,
// without revealing policy rules, internal errors or data. Code is stable
// for programs; Retryable says whether the same call may succeed later.
type Explanation struct {
	Code      string `json:"error"`
	Message   string `json:"message"`
	Hint      string `json:"hint,omitempty"`
	Retryable bool   `json:"retryable"`
}

type code struct {
	name, hint string
	retryable  bool
}

var (
	rateLimited = code{"rate_limited", "Too many concurrent requests; reduce parallel calls and retry with backoff.", true}
	guardrail   = code{
		"platform_guardrail",
		"This operation is never allowed through the gateway; do not retry it.",
		false,
	}
	changeWindow = code{
		"change_window_closed",
		"Changes are blocked by a change window; retry after it ends.",
		true,
	}
	schemaInvalid = code{
		"schema_validation_failed",
		"Fix the arguments to match the tool's input schema and call again.",
		false,
	}
	planInvalidated = code{
		"plan_invalidated",
		"The plan no longer matches policy or arguments; create a new plan.",
		false,
	}
	requiresApproval = code{"requires_approval", "Ask a reviewer to approve the plan, then execute it again.", true}
	policyError      = code{ReasonPolicyError, "The request could not be evaluated safely; contact an operator.", false}
)

// Reasons and messages that several packages produce and Explain reads.
const (
	// ReasonResponseTooLarge identifies output that exceeds a gateway or policy budget.
	ReasonResponseTooLarge = "response_too_large"
	// ReasonQuotaPrefix starts the reason of a quota rejection: quota_<dimension>.
	ReasonQuotaPrefix = "quota_"
	// ReasonObligationUnsupported starts the reason when policy demands an
	// obligation the gateway does not implement: obligation_unsupported:<name>.
	ReasonObligationUnsupported = "obligation_unsupported"
	// ReasonForensicsUnavailable identifies calls blocked because forensics storage is unavailable.
	ReasonForensicsUnavailable = "forensics_unavailable"
	// ReasonPolicyError identifies calls rejected because policy evaluation failed.
	ReasonPolicyError = "policy_error"
	// MessagePlanNotAuthorized is what an agent sees when a plan is not (or
	// no longer) approved for execution.
	MessagePlanNotAuthorized = "plan not authorized"
)

// ErrAwaitingApproval marks a plan that cannot run yet because it still
// lacks the approvals it needs; Explain tells the agent to get them. Wrap it
// in a Rejection's Err.
var ErrAwaitingApproval = errors.New("plan awaits approval")

// byReason maps internal audit reasons to public codes.
var byReason = map[string]code{
	"unknown_tool":        {"unknown_tool", "Use a tool from tools/list.", false},
	"invalid_arguments":   schemaInvalid,
	"forced_args_invalid": schemaInvalid,
	"invalid_plan": {
		"plan_unavailable",
		"The plan ID is invalid, expired or not yours; create a new plan.",
		false,
	},
	"plan_drift":          planInvalidated,
	"forced_args_changed": planInvalidated,
	"param_locked": {
		"param_locked",
		"This argument is fixed by the gateway; omit it or pass the const value from the tool schema.",
		false,
	},
	"forced_args_conflict": policyError,
	"canonicalize_rejected": {
		"command_rejected",
		"Use one plain command without variable expansion, command substitution or eval.",
		false,
	},
	"canonicalize_error": {"command_rejected", "The command could not be analyzed; simplify it.", false},
	"change_freeze":      changeWindow,
	"night_write_block":  changeWindow,
	"scope_not_allowed":  {"scope_not_allowed", "Use a resource scope value you are allowed to access.", false},
	"not_authorized":     {"not_authorized", "You are not allowed to use this tool with these arguments.", false},
	"missing_principal":  {"not_authorized", "Authenticate with a valid principal and agent before calling this tool.", false},
	"tool_not_allowed":   {"not_authorized", "This tool is not on your allowed list.", false},
	"invalid_access":     {"not_authorized", "This tool call has an invalid access mode.", false},

	"missing_impact":       {"invalid_arguments", "Provide a non-empty impact description for write tool calls.", false},
	"plugin_policy_denied": {"plugin_denied", "A policy extension denied this request.", false},
	"command_not_granted": {
		"command_not_granted",
		"This command is not on the allowed list for this host and role.",
		false,
	},
	"dry_run_unavailable": {
		"dry_run_unavailable",
		"This change needs a dry run, which failed or is not supported; contact an operator.",
		false,
	},
	"secret_unavailable": {
		"credentials_unavailable",
		"The gateway could not obtain credentials for this backend; retry later.",
		true,
	},
	"lease_unsupported": {
		"backend_misconfigured",
		"This backend cannot take per-call credentials; contact an operator.",
		false,
	},
	ReasonForensicsUnavailable: {
		ReasonForensicsUnavailable,
		"This call must be recorded for forensics, which is unavailable; retry later.",
		true,
	},
	ReasonPolicyError:     policyError,
	"destructive_command": guardrail, "pipe_to_interpreter": guardrail, "shell_interpreter": guardrail,
	"env_override": guardrail, "sensitive_redirect": guardrail, "unbounded_sql_write": guardrail,
	"sql_ddl": guardrail, "sql_privilege_change": guardrail, "read_tool_mutates": guardrail, "secret_read": guardrail,
	"privilege_escalation": guardrail, "cluster_rbac_change": guardrail, "redis_wildcard_write": guardrail,
	"unbounded_query": {
		"query_too_expensive",
		"Add a metric name and a namespace/service label instead of a match-everything selector.",
		false,
	},
	"query_range_too_large": {"query_too_expensive", "Use a shorter range window or step.", false},
	"query_subquery_too_deep": {
		"query_too_expensive",
		"Avoid nested subqueries; query a recording rule or a shorter window.",
		false,
	},
	"query_missing_scope_labels": {
		"query_too_expensive",
		"Add a namespace, service, job or app label, or use a window of at most one hour.",
		false,
	},
	"redis_dangerous_command": {
		"command_rejected",
		"Use read-only troubleshooting commands such as SCAN, GET, TTL or INFO.",
		false,
	},
	"redis_admin_command": {
		"command_rejected",
		"Server administration is not allowed through the gateway; use INFO, CONFIG GET or SLOWLOG GET to inspect.",
		false,
	},
	"redis_blocking_command": {
		"command_rejected",
		"Avoid commands that block Redis; use SCAN with MATCH and COUNT instead of KEYS.",
		false,
	},
	"session_call_budget_exceeded": {
		"session_budget_exceeded",
		"This session has used its call budget; summarize what you found and ask a human before continuing.",
		false,
	},
	"repeated_failure": {
		"repeated_failure",
		"This exact call already failed several times; change the arguments or the approach instead of retrying.",
		false,
	},
	"loop_guard_unavailable": {
		"loop_guard_unavailable",
		"The gateway could not check its loop limits; retry later.",
		true,
	},
	"privileged_container": guardrail, "host_namespace": guardrail, "sensitive_host_path": guardrail, "dangerous_capability": guardrail,
}

// byOutcome maps audit outcomes that are not policy decisions.
var byOutcome = map[string]code{
	OutcomeRateLimited:     rateLimited,
	OutcomeCircuitOpen:     {"backend_unavailable", "The downstream is unavailable; retry later.", true},
	OutcomeDownstreamError: {"downstream_error", "The downstream failed; check the arguments or retry later.", true},
	OutcomeSchemaPaused: {
		"tool_paused",
		"The tool's definition changed and it is paused until an operator reviews it.",
		false,
	},
	OutcomeAuditFailed:  {"audit_unavailable", "The audit trail is unavailable; retry later.", true},
	OutcomeHookRejected: {"response_withheld", "A policy extension withheld the response.", false},
	OutcomeDLPWithheld:  {"response_withheld", "The response was withheld by egress data protection.", false},
	OutcomeInjectionWithheld: {
		"response_withheld",
		"The response looked like instructions to the model and was withheld; do not retry, ask an operator.",
		false,
	},
	OutcomeLaunchUnknown: {
		"execution_status_unknown",
		"Do not retry: the change may have been applied; an operator will reconcile the plan.",
		false,
	},
}

// Explain derives the agent-facing explanation of a failed call.
func Explain(call *Call, err error) Explanation {
	e := Explanation{Code: "denied", Message: PublicMessage(err)}
	reason := ""
	if rejection, ok := errors.AsType[*Rejection](err); ok {
		reason = rejection.Reason
	}
	if reason == "" && call != nil {
		reason = call.Decision.Reason()
	}
	outcome := Outcome(nil, err)
	var c code
	var ok bool
	switch {
	case strings.HasPrefix(reason, ReasonQuotaPrefix):
		c, ok = rateLimited, true
	case strings.HasPrefix(reason, ReasonObligationUnsupported):
		c, ok = policyError, true
	case reason == ReasonResponseTooLarge:
		c, ok = code{ReasonResponseTooLarge, "Retry with a smaller limit, narrower filters or fewer output fields.", false}, true
	case errors.Is(err, ErrAwaitingApproval):
		c, ok = requiresApproval, true
	default:
		if c, ok = byOutcome[outcome]; !ok {
			c, ok = byReason[reason]
		}
	}
	if ok {
		e.Code, e.Hint, e.Retryable = c.name, c.hint, c.retryable
	}
	return e
}
