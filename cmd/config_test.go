package cmd

import (
	"bytes"
	"encoding/json/v2"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestConfigCheck(t *testing.T) {
	dir := t.TempDir()
	const base = "secretKey: '${OLD_CHECK_KEY}'\n"
	write := func(name, raw string) string {
		t.Helper()
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, []byte(raw+"audit: {stderr: true}\nstdio: {principal: config-check, agent: ci}\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	baseline := write("baseline.yaml", base)
	for _, tc := range []struct {
		name, raw string
		against   bool
		code      int
		path      string
	}{
		{name: "valid", raw: base},
		{name: "hot security", raw: base + "policy: {guardrails: {sql_ddl: false}}\n", against: true, path: "policy.guardrails.sql_ddl"},
		{name: "restart", raw: "secretKey: '${NEW_CHECK_KEY}'\n", against: true, code: 2, path: "secretKey"},
		{name: "invalid guardrail", raw: base + "policy: {guardrails: {missing: false}}\n", code: 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var out bytes.Buffer
			root := NewRoot(slog.New(slog.DiscardHandler))
			root.SetOut(&out)
			args := []string{"config", "check", "-c", write("next.yaml", tc.raw), "--output", "json"}
			if tc.against {
				args = append(args, "--against", baseline)
			}
			root.SetArgs(args)
			err := root.ExecuteContext(t.Context())
			if code := ExitCode(err); code != tc.code {
				t.Fatalf("exit %d, want %d: %v", code, tc.code, err)
			}
			if tc.code == 1 {
				return
			}
			var report struct {
				RestartRequired bool
				Changes         []struct{ Path, Old, New, Direction any }
			}
			if err := json.Unmarshal(out.Bytes(), &report, json.MatchCaseInsensitiveNames(true)); err != nil {
				t.Fatal(err)
			}
			if report.RestartRequired != (tc.code == 2) {
				t.Fatalf("report = %s", &out)
			}
			if tc.path != "" && (len(report.Changes) != 1 || report.Changes[0].Path != tc.path) {
				t.Fatalf("report = %s", &out)
			}
			if strings.Contains(out.String(), "CHECK_KEY") {
				t.Fatal("secret reference in output")
			}
		})
	}
}
