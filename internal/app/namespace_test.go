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
		if namespaces != nil {
			p.AllowedScopes = map[string][]string{"namespace": namespaces}
		}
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
	if e := broker.Explain(last, err); e.Code != "scope_not_allowed" {
		t.Fatalf("explanation: %+v", e)
	}
	for _, unlimited := range [][]string{{"*"}, nil} {
		if err := run(unlimited, "payments"); err != nil {
			t.Fatalf("%v refused: %v", unlimited, err)
		}
	}
}

func TestGenericScopeIsolation(t *testing.T) {
	_, path := writeConfig(t, `tools:
  - name: db.query
    description: Query a database.
    upstream: ops
    tool: pods_list_in_namespace
    access: read
    scope: database
    scopeArg: dbname
    inputSchema:
      type: object
      properties:
        dbname: {type: string}
      required: [dbname]
      additionalProperties: false
`)
	gw, _, _ := start(t, path)
	p := gw.Principal
	p.AllowedScopes = map[string][]string{"database": {"analytics"}}

	allow := &broker.Call{Kind: broker.KindTool, Name: "db.query", RawArgs: []byte(`{"dbname":"analytics"}`), Timestamp: time.Now(), Principal: p}
	if _, err := gw.Pipeline.Execute(t.Context(), allow); err != nil {
		t.Fatalf("allowed database refused: %v", err)
	}

	deny := &broker.Call{Kind: broker.KindTool, Name: "db.query", RawArgs: []byte(`{"dbname":"billing"}`), Timestamp: time.Now(), Principal: p}
	err := func() error { _, err := gw.Pipeline.Execute(t.Context(), deny); return err }()
	if err == nil {
		t.Fatal("disallowed database allowed")
	}
	if e := broker.Explain(deny, err); e.Code != "scope_not_allowed" {
		t.Fatalf("explanation: %+v", e)
	}
}
