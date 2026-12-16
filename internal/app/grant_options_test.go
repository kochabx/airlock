package app

import (
	"slices"
	"strings"
	"testing"

	"github.com/kochabx/airlock/internal/broker"
)

const grantTools = `tools:
  - name: ops.read
    description: Read something.
    upstream: ops
    tool: pods_get
    access: read
    inputSchema: {type: object, additionalProperties: false}
  - name: ops.restart
    description: Restart a deployment.
    upstream: ops
    tool: scale_deployment
    access: write
    impact: Restarts pods.
    scope: namespace
    paramLocks: {namespace: payments}
    inputSchema:
      type: object
      properties:
        namespace: {type: string}
      additionalProperties: false
`

// TestGrantOptionsFromConfig: JIT choices come from the configuration and
// the requester's own limits, never from free text.
func TestGrantOptionsFromConfig(t *testing.T) {
	_, path := writeConfig(t, grantTools)
	gw, _, _ := start(t, path)
	sre := broker.Principal{Subject: "sre", Roles: []string{"sre"}}

	opts := gw.grantOptions(sre)
	// The gateway environment plus the asset inventory's environments.
	if !slices.Equal(opts.Environments, []string{"prod", "staging"}) {
		t.Errorf("environments: %v", opts.Environments)
	}
	if !slices.Equal(opts.Upstreams, []string{"ops"}) {
		t.Errorf("upstreams from visible write tools: %v", opts.Upstreams)
	}
	if k, ok := opts.Scopes["namespace"]; !ok || !k.Open || !slices.Equal(k.Values, []string{"payments"}) {
		t.Errorf("unlimited scopes with paramLocks suggestions: %+v", opts)
	}

	limited := sre
	limited.AllowedEnvs, limited.AllowedScopes = []string{"STAGING"}, map[string][]string{"namespace": {"orders", "orders"}}
	opts = gw.grantOptions(limited)
	if k, ok := opts.Scopes["namespace"]; !slices.Equal(opts.Environments, []string{"staging"}) || !ok || k.Open || !slices.Equal(k.Values, []string{"orders"}) {
		t.Errorf("limited principal: %+v", opts)
	}
	wildcard := sre
	wildcard.AllowedScopes = map[string][]string{"namespace": {"orders", "*"}}
	if opts := gw.grantOptions(wildcard); !opts.Scopes["namespace"].Open {
		t.Errorf("\"*\" should leave scopes open: %+v", opts)
	}

	// Without the role the write tool is invisible, so there is nothing to open.
	if opts := gw.grantOptions(broker.Principal{Subject: "dev"}); len(opts.Upstreams) != 0 || len(opts.Scopes) != 0 {
		t.Errorf("options without a visible write tool: %+v", opts)
	}
}

// TestGrantOptionsWithoutNamespaceTools: with only upstream-scoped write
// tools a window is bounded by upstreams.
func TestGrantOptionsWithoutNamespaceTools(t *testing.T) {
	_, path := writeConfig(t, strings.Replace(grantTools, "    scope: namespace\n", "", 1))
	gw, _, _ := start(t, path)
	opts := gw.grantOptions(broker.Principal{Subject: "sre", Roles: []string{"sre"}})
	if !slices.Equal(opts.Upstreams, []string{"ops"}) || len(opts.Scopes) != 0 {
		t.Errorf("upstream-scoped write tools offer no scopes: %+v", opts)
	}
}

func TestUserOptionsScopes(t *testing.T) {
	_, path := writeConfig(t, strings.Replace(grantTools, "    scope: namespace\n", "", 1))
	gw, _, _ := start(t, path)
	got, err := gw.userOptions(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if len(got.Scopes) != 0 || len(got.RoleScopes) != 0 {
		t.Fatalf("expected empty userOptions Scopes/RoleScopes when no scoped tools exist, got %+v", got)
	}

	_, path2 := writeConfig(t, grantTools)
	gw2, _, _ := start(t, path2)
	got2, err := gw2.userOptions(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if vals, ok := got2.Scopes["namespace"]; !ok || !slices.Equal(vals, []string{"payments"}) {
		t.Fatalf("expected namespace=[payments] in userOptions.Scopes, got %+v", got2.Scopes)
	}
	if rvals, ok := got2.RoleScopes["sre"]; !ok || !slices.Equal(rvals, []string{"namespace"}) {
		t.Fatalf("expected sre=[namespace] in userOptions.RoleScopes, got %+v", got2.RoleScopes)
	}
}
