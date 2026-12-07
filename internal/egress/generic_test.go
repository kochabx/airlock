package egress

import (
	"strings"
	"testing"

	"github.com/kochabx/airlock/internal/broker"
)

// Generic structured data is redacted without an encode/decode round trip
// and without changing the caller's value.
func TestProcessGenericDataIsCopied(t *testing.T) {
	data := map[string]any{
		"password": "hunter2-hunter2",
		"items":    []any{map[string]any{"name": "DB_PASSWORD", "value": "s3cr3t"}, "\x1b[31mred\u200b"},
		"n":        float64(3),
	}
	out := data2(t, data)
	for _, leak := range []string{"hunter2", "s3cr3t", "\x1b", "\u200b"} {
		if strings.Contains(out, leak) {
			t.Errorf("leaked %q in %s", leak, out)
		}
	}
	if data["password"] != "hunter2-hunter2" {
		t.Fatal("caller's data was rewritten")
	}
	if item := data["items"].([]any)[0].(map[string]any); item["value"] != "s3cr3t" {
		t.Fatal("caller's nested data was rewritten")
	}
}

func data2(t *testing.T, v any) string {
	t.Helper()
	res, err := (Processor{}).Process(t.Context(), &broker.Call{}, &broker.Result{Data: v})
	if err != nil {
		t.Fatal(err)
	}
	return res.Text
}

func BenchmarkProcessGenericData(b *testing.B) {
	items := make([]any, 200)
	for i := range items {
		items[i] = map[string]any{"name": "pod", "status": "Running", "note": "plain ascii text here"}
	}
	data := map[string]any{"items": items}
	for b.Loop() {
		if _, err := (Processor{}).Process(b.Context(), &broker.Call{}, &broker.Result{Data: data}); err != nil {
			b.Fatal(err)
		}
	}
}
