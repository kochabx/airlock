package app

import (
	"slices"
	"testing"

	"airlock/internal/broker"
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
	if !opts.NamespacesOpen || !slices.Equal(opts.Namespaces, []string{"payments"}) {
		t.Errorf("unlimited namespaces with paramLocks suggestions: %+v", opts)
	}

	limited := sre
	limited.AllowedEnvs, limited.AllowedNamespaces = []string{"STAGING"}, []string{"orders", "orders"}
	opts = gw.grantOptions(limited)
	if !slices.Equal(opts.Environments, []string{"staging"}) || opts.NamespacesOpen || !slices.Equal(opts.Namespaces, []string{"orders"}) {
		t.Errorf("limited principal: %+v", opts)
	}
	wildcard := sre
	wildcard.AllowedNamespaces = []string{"orders", "*"}
	if opts := gw.grantOptions(wildcard); !opts.NamespacesOpen {
		t.Errorf("\"*\" should leave namespaces open: %+v", opts)
	}

	// Without the role the write tool is invisible, so there is nothing to open.
	if opts := gw.grantOptions(broker.Principal{Subject: "dev"}); len(opts.Upstreams) != 0 {
		t.Errorf("upstreams without a visible write tool: %v", opts.Upstreams)
	}
}
