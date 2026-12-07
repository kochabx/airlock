package controlplane

import (
	"fmt"
	"reflect"
	"strings"
)

// Hot-reload contract. A reload rebuilds the catalog (tools, resources,
// prompts, rules and the upstreams serving them), policy content, the asset
// inventory, egress tuning (customRules, allowKeys), coarse limits,
// agent.calls.composites and loopGuard, and the A2A agents and LLM
// providers and routes (but not whether either protocol is enabled). Every other setting shapes listeners, stores,
// identity or long-lived workers built at start, so a changed value is
// refused with the names of the settings that need a restart.

// RestartRequired lists the settings that differ between cur and next and
// cannot be applied without a restart.
func RestartRequired(cur, next Config) []string {
	agentCur, agentNext := cur.Agent, next.Agent
	agentCur.Calls.Composites, agentNext.Calls.Composites = nil, nil
	agentCur.Calls.LoopGuard, agentNext.Calls.LoopGuard = false, false
	fields := []struct {
		name      string
		cur, next any
	}{
		{"agent (except calls.composites and calls.loopGuard)", agentCur, agentNext},
		{"plugins", cur.Plugins, next.Plugins},
		{"telemetry", cur.Telemetry, next.Telemetry},
		{"metrics", cur.Metrics, next.Metrics},
		{"listen", cur.Listen, next.Listen},
		{"adminListen", cur.AdminListen, next.AdminListen},
		{"trustedProxies", cur.TrustedProxies, next.TrustedProxies},
		{"stdio", cur.Stdio, next.Stdio},
		{"environment", cur.Environment, next.Environment},
		{"logFile", cur.LogFile, next.LogFile},
		{"oidc", cur.OIDC, next.OIDC},
		{"authorizationServer", cur.AuthorizationServer, next.AuthorizationServer},
		// A2A agents and LLM routes reload; turning either on or off
		// changes the mounted routes.
		{"a2a.enabled", cur.A2A != nil && cur.A2A.Enabled, next.A2A != nil && next.A2A.Enabled},
		{"llm.enabled", cur.LLM != nil && cur.LLM.Enabled, next.LLM != nil && next.LLM.Enabled},
		{"console", cur.Console, next.Console},
		{"tls", cur.TLS, next.TLS},
		{"policy (sources and keys)", cur.Policy, next.Policy},
		{"approval", cur.Approval, next.Approval},
		{"storage", cur.Storage, next.Storage},
		{"secrets", cur.Secrets, next.Secrets},
		{"audit", cur.Audit, next.Audit},
	}
	var out []string
	for _, f := range fields {
		if !reflect.DeepEqual(f.cur, f.next) {
			out = append(out, f.name)
		}
	}
	return out
}

// CheckReload refuses a reload that changes restart-only settings.
func CheckReload(cur, next Config) error {
	if changed := RestartRequired(cur, next); len(changed) > 0 {
		return fmt.Errorf("these settings changed and require a restart: %s", strings.Join(changed, ", "))
	}
	return nil
}
