package canonicalizer

import (
	"encoding/json/v2"
	"reflect"
	"testing"
)

// TestToMapMatchesJSONRoundTrip: facts reach policy exactly as a JSON
// round trip of each facts type would produce them.
func TestToMapMatchesJSONRoundTrip(t *testing.T) {
	shell, _ := Shell("sudo -u root kubectl get pods -n prod | grep x > /tmp/out &")
	sql, _ := SQL("SELECT a FROM t WHERE x = 1 LIMIT 5")
	manifest, _ := Manifest(map[string]any{
		"apiVersion": "v1", "kind": "Pod", "metadata": map[string]any{"name": "a", "namespace": "prod"},
		"spec": map[string]any{"hostNetwork": true, "containers": []any{map[string]any{"name": "c", "image": "x"}}},
	})
	query, _ := PromQL(`sum(rate(http_requests_total{job="api"}[5m]))`, nil)
	logs, _ := LogQL(`sum(count_over_time({app="x"} |= "err" [10m]))`, []string{"app"})
	redis, _ := Redis([]any{"GET", "k"})
	cases := []any{
		shell, sql, manifest, query, logs, redis, ShellFacts{}, SQLFacts{}, ManifestFacts{}, QueryFacts{}, RedisFacts{},
		Asset{ID: "web", Environment: "prod"},
		Asset{ID: "web", Labels: map[string]string{"team": "sre"}},
		Command{Program: "ls", WrappedBy: "sudo"},
	}
	for _, facts := range cases {
		raw, err := json.Marshal(facts)
		if err != nil {
			t.Fatal(err)
		}
		var want map[string]any
		if err := json.Unmarshal(raw, &want); err != nil {
			t.Fatal(err)
		}
		got, err := toMap(facts)
		if err != nil {
			t.Fatal(err)
		}
		if !reflect.DeepEqual(got, want) {
			t.Fatalf("%T:\n got %#v\nwant %#v", facts, got, want)
		}
	}
}
