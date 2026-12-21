package dlp

import (
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"
	"unicode/utf8"
)

func TestRuleExamples(t *testing.T) {
	for _, rule := range DefaultEngine().rules {
		t.Run(rule.ID(), func(t *testing.T) {
			if len(rule.Examples.Positive) == 0 || len(rule.Examples.Negative) == 0 {
				t.Fatal("missing fixtures")
			}
			for _, positive := range rule.Examples.Positive {
				found := false
				for _, f := range DefaultEngine().Inspect(positive) {
					found = found || f.RuleID == rule.ID()
				}
				if !found {
					t.Fatal("positive fixture did not match")
				}
			}
			for _, negative := range rule.Examples.Negative {
				for _, f := range DefaultEngine().Inspect(negative) {
					if f.RuleID == rule.ID() {
						t.Fatal("negative fixture matched")
					}
				}
			}
		})
	}
}

func TestContextGating(t *testing.T) {
	const secret = "9b0a7d12c4e3af56b8d20e7c9014be92"
	const diagnostic = "resource not found: message/message-654bdb49db-kmvbp/eMail/2026-12-17.txt"
	input := diagnostic + " tokenCount=" + secret + " publicKey=" + secret + " data=" + secret + " nonce=" + secret
	out, report := DefaultEngine().Scan(input, Options{})
	if out != strings.TrimSuffix(input, secret)+"[redacted:secret]" || report.Redactions != 1 {
		t.Fatalf("unexpected output: %s", out)
	}
}

func TestStructuredCanary(t *testing.T) {
	const canary = "canary-crimson-secret"
	pem := base64.StdEncoding.EncodeToString([]byte("-----BEGIN PRIVATE KEY-----\n" + canary + "\n-----END PRIVATE KEY-----"))
	for _, input := range []string{
		`{"spec":{"containers":[{"env":[{"name":"DB_PASSWORD","value":"` + canary + `"}]}]}}`,
		`{"payload":"{\"password\":\"` + canary + `\"}","encoded":"` + pem + `"}`,
		`payload="{\"password\":\"` + canary + `\"}"`,
		"---\napiVersion: v1\nkind: Secret\ndata:\n  value: " + canary + "\n---\npassword: " + canary,
		"https://example.test/?q=1%26x-amz-signature%3D" + canary,
	} {
		out, report := DefaultEngine().ScanDocument(input, Options{})
		raw, _ := json.Marshal(report)
		if strings.Contains(out, canary) || strings.Contains(out, pem) || strings.Contains(string(raw), canary) || report.Redactions == 0 {
			t.Fatalf("canary leaked or no finding: %s, %s", out, raw)
		}
	}
}

func TestAuditAndWithhold(t *testing.T) {
	e, err := Compile(Config{
		DefaultProfile: "shadow",
		Allowlist:      Allowlist{Paths: []string{"$.items[*].except"}},
		Profiles: map[string]Profile{"shadow": {MinConfidence: .55, Actions: map[string]Action{
			"key.definite":   {Kind: ActionAudit},
			"aws_access_key": {Kind: ActionWithhold},
		}}},
	})
	if err != nil {
		t.Fatal(err)
	}
	const text = `{"items":[{"except":{"token":"safe"},"token":"secret"}]}`
	out, r := e.ScanDocument(text, Options{})
	if out != text || r.Audited != 1 || r.Findings[0].Path != "$.items[0].token" {
		t.Fatalf("%q %+v", out, r)
	}
	out, r = e.Scan("AKIAIOSFODNN7EXAMPLE password=secret", Options{})
	if !r.Withheld || strings.Contains(out, "AKIA") || r.Audited != 1 {
		t.Fatalf("%q %+v", out, r)
	}
}

func TestStreamOversize(t *testing.T) {
	s := DefaultEngine().NewStream(Options{})
	out, r := s.Write("password=" + strings.Repeat("x", MaxStreamHold))
	if !r.Withheld || out != "[redacted:withheld]" {
		t.Fatalf("%q %+v", out, r)
	}
	out, _ = s.Write("secret continuation")
	if out != "" {
		t.Fatal("oversized token continuation escaped")
	}
}

func FuzzEngineScan(f *testing.F) {
	f.Add("password=secret-value\nphone +86 13812345678")
	f.Add("resource not found: message/message-654bdb49db-kmvbp/eMail/2026-12-17.txt")
	f.Add(string([]byte{0xff, 0xfe}))
	f.Fuzz(func(t *testing.T, input string) {
		if len(input) > MaxStreamHold {
			t.Skip()
		}
		text, report := DefaultEngine().Scan(input, Options{})
		if !utf8.ValidString(text) {
			t.Fatal("invalid UTF-8 output")
		}
		for _, finding := range report.Findings {
			if finding.Start < 0 || finding.Start > finding.End || finding.End > len(strings.ToValidUTF8(input, "�")) {
				t.Fatal("invalid finding span")
			}
		}
		second, _ := DefaultEngine().Scan(input, Options{})
		if second != text {
			t.Fatal("nondeterministic output")
		}
	})
}

func FuzzStreamScrubber(f *testing.F) {
	f.Add(uint16(3), "key AKIAIOSFODNN7EXAMPLE")
	f.Add(uint16(2), "中文\n-----BEGIN PRIVATE KEY-----\nbody\n-----END PRIVATE KEY-----")
	f.Add(uint16(30), strings.Repeat("ready\n", 400)+"password=canary")
	f.Fuzz(func(t *testing.T, size uint16, input string) {
		if len(input) >= MaxStreamHold {
			t.Skip()
		}
		stream := DefaultEngine().NewStream(Options{})
		width := 1 + int(size)%1024
		var out strings.Builder
		for start := 0; start < len(input); start += width {
			part, r := stream.Write(input[start:min(len(input), start+width)])
			if r.Withheld {
				return
			}
			if !utf8.ValidString(part) {
				t.Fatal("invalid UTF-8 chunk")
			}
			out.WriteString(part)
		}
		part, r := stream.Flush()
		if r.Withheld {
			return
		}
		out.WriteString(part)
		want, _ := DefaultEngine().ScanDocument(input, Options{})
		// Short documents fit in a single inspection window.
		if len(input) <= stream.overlap && out.String() != want {
			t.Fatal("fragmented input changed inspection result")
		}
	})
}

func BenchmarkDLPEngine(b *testing.B) {
	for _, input := range []struct{ name, text string }{
		{"clean", strings.Repeat("worker started diagnostic collection\n", 90)},
		{"matches", strings.Repeat("level=info password=secret-value peer db.svc\n", 90)},
	} {
		b.Run(input.name, func(b *testing.B) {
			b.SetBytes(int64(len(input.text)))
			b.ReportAllocs()
			for b.Loop() {
				DefaultEngine().Scan(input.text, Options{})
			}
		})
	}
}

func TestPathActionAndPreviewSpan(t *testing.T) {
	engine, err := Compile(Config{Profiles: map[string]Profile{
		"standard": {MinConfidence: .75, PathActions: map[string]Action{
			"$.items[*].description": {Kind: ActionRedact, Tag: "private"},
		}},
	}})
	if err != nil {
		t.Fatal(err)
	}
	input := `{"caption":"中文","items":[{"description":"hello world"}]}`
	result, report := engine.ScanDocument(input, Options{SourceSpans: true})
	if strings.Contains(result, "hello world") || len(report.Findings) != 1 {
		t.Fatalf("%s %+v", result, report)
	}
	f := report.Findings[0]
	if f.Start < 0 || f.End > len(input) || input[f.Start:f.End] != "hello world" || f.Path != "$.items[0].description" {
		t.Fatalf("%+v", f)
	}
}

func TestStreamContextAcrossCut(t *testing.T) {
	text := strings.Repeat("worker ready\n", 100) + "phone\n+86 13800138000\n" + strings.Repeat("worker ready\n", 100)
	expected, _ := DefaultEngine().ScanDocument(text, Options{})
	for _, size := range []int{1, 7, 64, 511, 4096} {
		s := DefaultEngine().NewStream(Options{})
		var out strings.Builder
		for start := 0; start < len(text); start += size {
			part, r := s.Write(text[start:min(start+size, len(text))])
			if r.Withheld {
				t.Fatal("unexpected withholding")
			}
			out.WriteString(part)
		}
		last, _ := s.Flush()
		out.WriteString(last)
		if out.String() != expected {
			t.Fatalf("stream output differed at chunk size %d", size)
		}
	}
}

func TestTextRuleScopeAllowlist(t *testing.T) {
	engine, err := Compile(Config{Allowlist: Allowlist{Keys: []string{"fixture"}}})
	if err != nil {
		t.Fatal(err)
	}
	input := "fixture=AKIAIOSFODNN7EXAMPLE peer AKIAIOSFODNN7EXAMPL2"
	got, report := engine.Scan(input, Options{})
	if !strings.Contains(got, "AKIAIOSFODNN7EXAMPLE") || strings.Contains(got, "AKIAIOSFODNN7EXAMPL2") || report.Redactions != 1 {
		t.Fatalf("%s %+v", got, report)
	}
}

func TestEncodedQueryPreservesSurroundingURL(t *testing.T) {
	const input = "https://example.test/path?q=1%2526x-amz-signature%253Dcanary%252Bvalue"
	engine, err := Compile(Config{MaxDecodeDepth: 2})
	if err != nil {
		t.Fatal(err)
	}
	got, r := engine.ScanDocument(input, Options{})
	if got != "https://example.test/path?q=1%2526x-amz-signature%253D[redacted:secret]" || r.Redactions != 1 {
		t.Fatalf("%s %+v", got, r)
	}
}

func TestEncodedPEMAlignments(t *testing.T) {
	engine := DefaultEngine()
	pem := "-----BEGIN PRIVATE KEY-----\nfixture-private-data\n-----END PRIVATE KEY-----"
	for offset := range 3 {
		raw := base64.StdEncoding.EncodeToString([]byte(strings.Repeat("x", offset) + pem))
		out, report := engine.ScanDocument("artifact="+raw, Options{})
		if report.Redactions == 0 || strings.Contains(out, raw) {
			t.Errorf("encoded PEM at byte offset %d was retained", offset)
		}
	}
}
