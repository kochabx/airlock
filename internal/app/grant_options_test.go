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
    roles: [sre]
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
	if k := opts.Kubernetes; k == nil || !k.Open || !slices.Equal(k.Namespaces, []string{"payments"}) {
		t.Errorf("unlimited namespaces with paramLocks suggestions: %+v", opts)
	}

	limited := sre
	limited.AllowedEnvs, limited.AllowedNamespaces = []string{"STAGING"}, []string{"orders", "orders"}
	opts = gw.grantOptions(limited)
	if !slices.Equal(opts.Environments, []string{"staging"}) || opts.Kubernetes == nil || opts.Kubernetes.Open || !slices.Equal(opts.Kubernetes.Namespaces, []string{"orders"}) {
		t.Errorf("limited principal: %+v", opts)
	}
	wildcard := sre
	wildcard.AllowedNamespaces = []string{"orders", "*"}
	if opts := gw.grantOptions(wildcard); opts.Kubernetes == nil || !opts.Kubernetes.Open {
		t.Errorf("\"*\" should leave namespaces open: %+v", opts)
	}

	// Without the role the write tool is invisible, so there is nothing to open.
	if opts := gw.grantOptions(broker.Principal{Subject: "dev"}); len(opts.Upstreams) != 0 || opts.Kubernetes != nil {
		t.Errorf("options without a visible write tool: %+v", opts)
	}
}

// TestGrantOptionsWithoutNamespaceTools: namespaces are a Kubernetes notion;
// with only upstream-scoped write tools a window is bounded by upstreams.
func TestGrantOptionsWithoutNamespaceTools(t *testing.T) {
	_, path := writeConfig(t, strings.Replace(grantTools, "    scope: namespace\n", "", 1))
	gw, _, _ := start(t, path)
	opts := gw.grantOptions(broker.Principal{Subject: "sre", Roles: []string{"sre"}})
	if !slices.Equal(opts.Upstreams, []string{"ops"}) || opts.Kubernetes != nil {
		t.Errorf("upstream-scoped write tools offer no namespaces: %+v", opts)
	}
}
