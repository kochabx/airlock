package egress

import (
	"context"
	"slices"
	"strings"
	"testing"

	"github.com/kochabx/airlock/internal/broker"
)

func TestStandardKeepsTroubleshootingContext(t *testing.T) {
	text := strings.Join([]string{
		"GET http://orders.payments.svc.cluster.local:8080/healthz from 10.24.18.9 ok",
		`trace_id=4bf92f3577b34da6a3ce929d0e0e4736 span_id: 00f067aa0ba902b7 request_id="7f9c2ba4e88f827d616045507605853e"`,
		"uid: 3f1c9e2a-6b7d-4e1f-9a2c-8d5e7f6a1b3c commit=9fceb02d0ae598e95dc970b74767f19372d61af8",
		"image: registry.example/web@sha256:4c1e3a9b2f7d6e5c8a0b1d2e3f4a5b6c7d8e9f0a1b2c3d4e5f6a7b8c9d0e1f2a",
		"digest=sha256:4c1e3a9b2f7d6e5c8a0b1d2e3f4a5b6c7d8e9f0a1b2c3d4e5f6a7b8c9d0e1f2a",
		"created 1733112000000 order 1859734456123904000 snowflake 7391846251038475263",
	}, "\n")
	out := data(process(t, Processor{}, &broker.Call{}, &broker.Result{Content: []string{text}}))
	for _, keep := range []string{"orders.payments.svc.cluster.local", "10.24.18.9", "4bf92f3577b34da6a3ce929d0e0e4736", "00f067aa0ba902b7",
		"7f9c2ba4e88f827d616045507605853e", "3f1c9e2a-6b7d-4e1f-9a2c-8d5e7f6a1b3c", "9fceb02d0ae598e95dc970b74767f19372d61af8",
		"sha256:4c1e3a9b2f7d", "1733112000000", "1859734456123904000", "7391846251038475263"} {
		if !strings.Contains(out, keep) {
			t.Errorf("standard profile hid %q:\n%s", keep, out)
		}
	}
	strict := &broker.Call{Decision: broker.Decision{Obligations: broker.Obligations{RedactProfile: "strict"}}}
	if out := data(process(t, Processor{}, strict, &broker.Result{Content: []string{text}})); strings.Contains(out, "svc.cluster.local") || strings.Contains(out, "10.24.18.9") {
		t.Fatalf("strict profile kept hosts or addresses:\n%s", out)
	}
	if out := data(process(t, Processor{}, &broker.Call{}, &broker.Result{Content: []string{"card 4111111111111111 amex 378282246310005 unionpay 6212345678901232"}})); strings.Contains(out, "4111111111111111") || strings.Contains(out, "378282246310005") || strings.Contains(out, "6212345678901232") {
		t.Fatalf("card numbers kept: %s", out)
	}
}

func TestOpsTokensAndCookies(t *testing.T) {
	secrets := []string{
		"glpat-AbCdEfGhIjKlMnOpQrSt12", "glrt-ZyXwVuTsRqPoNmLkJiHg98",
		"hvs.CAESIJ3k9fW2xLmQpRtYvBnZ0aSdFgHjKl", "hvb.AAAAAQJx7Yk2mNpQrStUvWxYz012345",
		"glsa_AbCdEfGhIjKlMnOpQrStUvWxYz012345_a1b2c3d4", "glc_eyJvIjoiMTIzIiwibiI6Im1jcGdhdGUiLCJrIjoiYWJj",
		"sk-proj-AbCdEfGhIjKlMnOpQrStUvWxYz0123456789", "sk-ant-api03-AbCdEfGhIjKlMnOpQrStUvWx",
		"sessionid=s3cr3tSess10n", "csrftoken=9a8b7c6d", "LS0tLS1CRUdJTiBSU0EgUFJJVkFURSBLRVktLS0tLQo",
	}
	text := strings.Join([]string{
		"gitlab " + secrets[0] + " runner " + secrets[1],
		"vault " + secrets[2] + " batch " + secrets[3],
		"grafana " + secrets[4] + " cloud " + secrets[5],
		"openai " + secrets[6] + " anthropic " + secrets[7],
		"Cookie: " + secrets[8] + "; theme=dark",
		"Set-Cookie: " + secrets[9] + "; Path=/; HttpOnly",
		"    client-key-data: " + secrets[10],
	}, "\n")
	out := data(process(t, Processor{}, &broker.Call{}, &broker.Result{Content: []string{text}}))
	for _, secret := range secrets {
		if strings.Contains(out, secret) {
			t.Errorf("leaked %q", secret)
		}
	}
	kubeconfig := map[string]any{"users": []any{map[string]any{"name": "admin", "user": map[string]any{"client-key-data": "LS0tLS1CRUdJTiBSU0EgUFJJVkFURSBLRVktLS0tLQo", "client-certificate-data": "cert-ok"}}}}
	out = data(process(t, Processor{}, &broker.Call{}, &broker.Result{Data: kubeconfig}))
	if strings.Contains(out, "LS0tLS1CRUdJTiBSU0Eg") || !strings.Contains(out, "cert-ok") {
		t.Fatalf("kubeconfig client key not withheld: %s", out)
	}
}

func TestCustomRulesAndAllowKeys(t *testing.T) {
	tuning, err := NewTuning([]CustomRule{{Name: "acme", Pattern: `\bACME-[0-9A-F]{16}\b`}, {Name: "ticket", Pattern: `\bTCK-[0-9]{6}\b`, Profile: "strict"}}, []string{"build_id"})
	if err != nil {
		t.Fatal(err)
	}
	p := Processor{Tuning: tuning}
	text := "token ACME-0123456789ABCDEF ticket TCK-123456 build_id=Zk9pQ2xLmN8vB4tR7yW1cX5dE3"
	out := data(process(t, p, &broker.Call{}, &broker.Result{Content: []string{text}}))
	if strings.Contains(out, "ACME-0123456789ABCDEF") || !strings.Contains(out, "TCK-123456") || !strings.Contains(out, "Zk9pQ2xLmN8vB4tR7yW1cX5dE3") {
		t.Fatalf("custom rule or allow key wrong: %s", out)
	}
	strict := &broker.Call{Decision: broker.Decision{Obligations: broker.Obligations{RedactProfile: "strict"}}}
	if out := data(process(t, p, strict, &broker.Result{Content: []string{text}})); strings.Contains(out, "TCK-123456") {
		t.Fatalf("strict custom rule not applied: %s", out)
	}
	for _, bad := range []CustomRule{{Name: "x", Pattern: "("}, {Name: "y", Pattern: ".*"}, {Name: "z", Pattern: "a", Profile: "bogus"}} {
		if _, err := NewTuning([]CustomRule{bad}, nil); err == nil {
			t.Errorf("accepted %+v", bad)
		}
	}
}

func TestCustomRulePartialMasking(t *testing.T) {
	tuning, err := NewTuning([]CustomRule{
		{Name: "card", Pattern: `(\b[0-9]{4})[0-9]{4}([0-9]{4}\b)`, Replace: "$1****$2"},
		{Name: "phone", Pattern: `(\b1[0-9]{2})[0-9]{4}([0-9]{4}\b)`, Replace: "$1****$2"},
		{Name: "corp", Pattern: `(CORP-)[0-9]{4}`, Replace: "$1****"},
		{Name: "email", Pattern: `([a-zA-Z0-9._%+-]{2})[a-zA-Z0-9._%+-]*(@[a-zA-Z0-9.-]+)`, Replace: "$1****$2"},
		{Name: "full", Pattern: `SECRET-[0-9]{4}`},
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	p := Processor{Tuning: tuning}
	out := data(process(t, p, &broker.Call{}, &broker.Result{
		Content: []string{"card=112399992345 phone=13812345678 corp=CORP-1234 email=alice@example.com full=SECRET-9999"},
	}))
	for _, want := range []string{"card=1123****2345", "phone=138****5678", "corp=CORP-****", "email=al****@example.com", "full=[redacted:secret]"} {
		if !strings.Contains(out, want) {
			t.Fatalf("expected %q in output, got %q", want, out)
		}
	}
}

func TestSlimEnvelope(t *testing.T) {
	call := &broker.Call{TraceID: "019a-trace", Binding: broker.BindingMeta{Name: "k8s.logs"}}
	meta := process(t, Processor{}, call, &broker.Result{Content: []string{"all good"}}).Metadata
	keys := []string{}
	for k := range meta {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	if !slices.Equal(keys, []string{"kind", "tool", "traceId"}) || meta["traceId"] != "019a-trace" || call.EstimatedTokens != 2 {
		t.Fatalf("metadata not minimal: %v (tokens %d)", meta, call.EstimatedTokens)
	}
	meta = process(t, Processor{Limits: func(context.Context, string, string) Limits { return Limits{MaxLines: 2} }}, call, &broker.Result{Content: []string{"password=hunter2\na\nb\nc\nd"}}).Metadata
	if n, _ := meta["redactionsApplied"].(int); n < 1 || meta["truncated"] != true {
		t.Fatalf("counters missing when they matter: %v", meta)
	}
}
