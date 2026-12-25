package manage

import (
	"github.com/kochabx/airlock/internal/controlplane"
	"github.com/kochabx/airlock/internal/dataplane/policy"
)

// PolicyCompileOptions resolves the gateway-owned security settings.
func PolicyCompileOptions(c controlplane.Config) []policy.CompileOption {
	return []policy.CompileOption{
		policy.WithGuardrails(c.Policy.Guardrails),
		policy.WithDefaultRequireApproval(c.Approval.RequiresApprovalByDefault()),
	}
}
