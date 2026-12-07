package app

import (
	"testing"
	"time"

	"github.com/kochabx/airlock/internal/broker"
)

// TestNamespaceIsolation: two teams share one namespace-scoped tool; each
// principal reaches only the namespaces its groups grant, while a "*"
// grant (or none) is not limited.
func TestNamespaceIsolation(t *testing.T) {
	_, path := writeConfig(t, `tools:
  - name: ops.pods
    description: List pods in a namespace.
    upstream: ops
    tool: pods_list_in_namespace
    access: read
    scope: namespace
    inputSchema:
      type: object
      properties:
        namespace: {type: string}
      required: [namespace]
      additionalProperties: false
`)
	gw, _, _ := start(t, path)
	var last *broker.Call
	run := func(namespaces []string, ns string) error {
		p := gw.Principal
		p.AllowedNamespaces = namespaces
		last = &broker.Call{Kind: broker.KindTool, Name: "ops.pods", RawArgs: []byte(`{"namespace":"` + ns + `"}`), Timestamp: time.Now(), Principal: p}
		_, err := gw.Pipeline.Execute(t.Context(), last)
		return err
	}
	if err := run([]string{"orders"}, "orders"); err != nil {
		t.Fatalf("own namespace refused: %v", err)
	}
	err := run([]string{"orders"}, "payments")
	if err == nil {
		t.Fatal("other team's namespace allowed")
	}
	if e := broker.Explain(last, err); e.Code != "namespace_not_allowed" {
		t.Fatalf("explanation: %+v", e)
	}
	for _, unlimited := range [][]string{{"*"}, nil} {
		if err := run(unlimited, "payments"); err != nil {
			t.Fatalf("%v refused: %v", unlimited, err)
		}
	}
}
