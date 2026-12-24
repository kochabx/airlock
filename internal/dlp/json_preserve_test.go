package dlp

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestScanDocumentPreservesJSON(t *testing.T) {
	t.Run("2-level MCP envelope keeps inner JSON valid", func(t *testing.T) {
		inner := `{"url":"/api/v1/order","token":"eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJ0ZXN0In0.signature","errno":0}`
		envelopeBytes, err := json.Marshal(map[string]any{
			"matches": []map[string]any{
				{"text": inner},
			},
		})
		if err != nil {
			t.Fatal(err)
		}

		out, report := DefaultEngine().ScanDocument(string(envelopeBytes), Options{})
		if report.Redactions == 0 {
			t.Fatalf("expected redactions > 0, got %+v", report)
		}
		if !json.Valid([]byte(out)) {
			t.Fatalf("outer JSON invalid: %s", out)
		}
		var parsed struct {
			Matches []struct {
				Text string `json:"text"`
			} `json:"matches"`
		}
		if err := json.Unmarshal([]byte(out), &parsed); err != nil {
			t.Fatalf("unmarshal outer: %v", err)
		}
		if len(parsed.Matches) != 1 {
			t.Fatalf("unexpected matches count: %d", len(parsed.Matches))
		}
		if !json.Valid([]byte(parsed.Matches[0].Text)) {
			t.Fatalf("inner JSON invalid: %s", parsed.Matches[0].Text)
		}
		var logObj map[string]any
		if err := json.Unmarshal([]byte(parsed.Matches[0].Text), &logObj); err != nil {
			t.Fatalf("unmarshal inner: %v", err)
		}
		if logObj["token"] != "[redacted:token]" {
			t.Fatalf("expected redacted token, got %#v", logObj["token"])
		}
	})

	t.Run("3-level nested JSON exhausting MaxDecodeDepth=2 stays valid", func(t *testing.T) {
		deep := `{"token":null,"flag":true,"session":{"token":false},"num":{"token":123456},"obj":{"token":{"a":"b"}},"arr":{"token":["x"]},"user":{"token":"secret123"}}`
		midBytes, _ := json.Marshal(map[string]any{"text": deep})
		outerBytes, _ := json.Marshal(map[string]any{"wrapper": string(midBytes)})

		out, report := DefaultEngine().ScanDocument(string(outerBytes), Options{})
		if report.Redactions == 0 {
			t.Fatalf("expected redactions > 0, got %+v", report)
		}
		var outer struct {
			Wrapper string `json:"wrapper"`
		}
		if err := json.Unmarshal([]byte(out), &outer); err != nil {
			t.Fatalf("unmarshal outer: %v", err)
		}
		var mid struct {
			Text string `json:"text"`
		}
		if err := json.Unmarshal([]byte(outer.Wrapper), &mid); err != nil {
			t.Fatalf("unmarshal mid: %v", err)
		}
		if !json.Valid([]byte(mid.Text)) {
			t.Fatalf("deep JSON invalid after depth exhaustion: %s", mid.Text)
		}
		var obj map[string]any
		if err := json.Unmarshal([]byte(mid.Text), &obj); err != nil {
			t.Fatalf("unmarshal deep: %v", err)
		}
		if obj["token"] != nil {
			t.Fatalf("expected null token preserved, got %#v", obj["token"])
		}
		if obj["session"].(map[string]any)["token"] != false {
			t.Fatalf("expected false token preserved, got %#v", obj["session"])
		}
		if obj["num"].(map[string]any)["token"] != "[redacted:token]" {
			t.Fatalf("expected numeric token redacted as string, got %#v", obj["num"])
		}
		if obj["obj"].(map[string]any)["token"] != "[redacted:token]" {
			t.Fatalf("expected object token redacted as string, got %#v", obj["obj"])
		}
		if obj["arr"].(map[string]any)["token"] != "[redacted:token]" {
			t.Fatalf("expected array token redacted as string, got %#v", obj["arr"])
		}
		if obj["user"].(map[string]any)["token"] != "[redacted:token]" {
			t.Fatalf("expected user.token redacted, got %#v", obj["user"])
		}
	})

	t.Run("prefixed log line keeps JSON suffix valid and preserves sibling fields", func(t *testing.T) {
		line := `2026-12-23T12:00:00Z INFO {"url":"/api","token":null,"session":{"token":12345,"ok":true},"request":{"url":"/api/order","errno":0,"token":"eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJ0ZXN0In0.signature"}}`
		out, _ := DefaultEngine().ScanDocument(line, Options{})
		idx := strings.Index(out, "{")
		if idx < 0 {
			t.Fatalf("missing JSON suffix in %q", out)
		}
		suffix := out[idx:]
		if !json.Valid([]byte(suffix)) {
			t.Fatalf("JSON suffix invalid: %s", suffix)
		}
		var obj map[string]any
		if err := json.Unmarshal([]byte(suffix), &obj); err != nil {
			t.Fatalf("unmarshal suffix: %v", err)
		}
		if obj["url"] != "/api" || obj["token"] != nil {
			t.Fatalf("unexpected top-level fields: %#v", obj)
		}
		session, ok := obj["session"].(map[string]any)
		if !ok {
			t.Fatalf("expected session object preserved, got %#v", obj["session"])
		}
		if session["ok"] != true || session["token"] != "[redacted:token]" {
			t.Fatalf("unexpected session fields: %#v", session)
		}
		req, ok := obj["request"].(map[string]any)
		if !ok {
			t.Fatalf("expected request object preserved, got %#v", obj["request"])
		}
		if req["url"] != "/api/order" || req["errno"] != float64(0) || req["token"] != "[redacted:token]" {
			t.Fatalf("unexpected request fields: %#v", req)
		}
	})

	t.Run("truncated JSON does not panic or turn open brace into placeholder", func(t *testing.T) {
		input := `{"token": {"a": "secret123"`
		out, _ := DefaultEngine().ScanDocument(input, Options{})
		if strings.HasPrefix(out, `{"token": [redacted:token]`) {
			t.Fatalf("unexpected bare placeholder replacing open brace: %s", out)
		}
	})

	t.Run("non-JSON text stays unquoted and placeholders are not double-redacted", func(t *testing.T) {
		out, r := DefaultEngine().ScanDocument("token=secret123", Options{})
		if r.Redactions != 1 || out != "token=[redacted:token]" {
			t.Fatalf("unexpected key=value redaction: %q %+v", out, r)
		}
		outCookie, rCookie := DefaultEngine().ScanDocument("Cookie: a=b", Options{})
		if rCookie.Redactions != 1 || outCookie != "Cookie: [redacted:token]" {
			t.Fatalf("unexpected cookie redaction: %q %+v", outCookie, rCookie)
		}
		outPlaceholder, rPlaceholder := DefaultEngine().ScanDocument("token=[redacted:token]", Options{})
		if rPlaceholder.Redactions != 0 || outPlaceholder != "token=[redacted:token]" {
			t.Fatalf("placeholder should not be re-redacted: %q %+v", outPlaceholder, rPlaceholder)
		}
	})

	t.Run("overlap between container key.definite and inner jwt keeps quoteJSON", func(t *testing.T) {
		input := `{"token": {"jwt": "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJ0ZXN0In0.signature"}}`
		out, report := DefaultEngine().Scan(input, Options{})
		if report.Redactions == 0 {
			t.Fatalf("expected redactions > 0, got %+v", report)
		}
		if !json.Valid([]byte(out)) {
			t.Fatalf("output JSON invalid: %s", out)
		}
		var obj map[string]any
		if err := json.Unmarshal([]byte(out), &obj); err != nil {
			t.Fatalf("unmarshal: %v", err)
		}
		if obj["token"] != "[redacted:token]" {
			t.Fatalf("expected quoted redacted token, got %#v", obj["token"])
		}
	})
}
