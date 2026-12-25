package canonicalizer

import (
	"slices"
	"testing"

	"github.com/kochabx/airlock/internal/broker"
)

func TestShellRejectsEvasion(t *testing.T) {
	for _, source := range []string{
		"rm -rf $HOME",
		"rm -rf ${HOME}",
		"echo $(cat /etc/shadow)",
		"echo `id`",
		"eval 'rm -rf /'",
		"exec rm -rf /",
		". ./payload.sh",
		"source payload.sh",
		"$'\\x72\\x6d' -rf /",
		"rm -rf {/,/tmp}",
		"cat <(id)",
		"f() { rm -rf /; }; f",
		"for f in a; do rm $f; done",
		"if true; then rm -rf /; fi",
		"x=$((1+1)) ls",
		"cat <<EOF\nhi\nEOF",
		"export PATH=/tmp",
		"",
		"rm -rf '/unterminated",
	} {
		if _, err := Shell(source); err == nil {
			t.Errorf("accepted %q", source)
		}
	}
}

func TestShellNormalizesQuotingAndFlags(t *testing.T) {
	for _, tc := range []struct {
		source string
		flags  []string
	}{
		{"rm -rf /", []string{"f", "r"}},
		{"rm -fr /", []string{"f", "r"}},
		{"rm -r -f /", []string{"f", "r"}},
		{"r''m -rf /", []string{"f", "r"}},
		{`"r"m -rf /`, []string{"f", "r"}},
		{`\rm -rf /`, []string{"f", "r"}},
		{`r\m -r -f /`, []string{"f", "r"}},
		{"/bin/rm -rf /", []string{"f", "r"}},
	} {
		facts, err := Shell(tc.source)
		if err != nil {
			t.Fatalf("%q: %v", tc.source, err)
		}
		c := facts.Commands[0]
		if c.Program != "rm" || !slices.Equal(c.Flags, tc.flags) || !slices.Equal(c.Args, []string{"/"}) {
			t.Errorf("%q normalized to %+v", tc.source, c)
		}
	}
}

func TestShellStructuralSignals(t *testing.T) {
	facts, err := Shell("echo cm0gLXJmIC8= | base64 -d | sh")
	if err != nil {
		t.Fatal(err)
	}
	if !facts.HasPipe || !facts.PipesToInterpreter || !slices.Contains(facts.Programs, "sh") {
		t.Fatalf("missed decode-and-execute: %+v", facts)
	}
	facts, _ = Shell("ls /tmp && rm -rf / > /dev/null &")
	if !facts.HasChainOp || !facts.HasRedirect || !facts.HasBackground || !slices.Contains(facts.Programs, "rm") {
		t.Fatalf("missed chain/redirect/background: %+v", facts)
	}
	facts, _ = Shell("sudo -u root timeout 5 env A=1 rm -rf /")
	if !slices.Contains(facts.Programs, "rm") || !slices.Contains(facts.Programs, "sudo") {
		t.Fatalf("missed wrapped command: %+v", facts.Programs)
	}
	facts, _ = Shell("LD_PRELOAD=/tmp/x.so ls")
	if !facts.HasEnvOverride {
		t.Fatal("missed environment override")
	}
	facts, _ = Shell("(cd /; rm -rf *)")
	if !facts.HasSubshell || !facts.HasGlob {
		t.Fatalf("missed subshell/glob: %+v", facts)
	}
}

func TestSQLFacts(t *testing.T) {
	facts, err := SQL("SELECT id FROM orders o JOIN users u ON o.uid = u.id WHERE o.id = 1 LIMIT 10")
	if err != nil {
		t.Fatal(err)
	}
	if facts.StatementType != "SELECT" || !facts.HasWhere || facts.Limit != 10 || !slices.Equal(facts.Tables, []string{"orders", "users"}) || !facts.ReadOnly {
		t.Fatalf("unexpected facts %+v", facts)
	}
	facts, _ = SQL("DELETE FROM orders")
	if facts.StatementType != "DELETE" || facts.HasWhere {
		t.Fatalf("unexpected facts %+v", facts)
	}
	facts, _ = SQL("DROP TABLE orders")
	if facts.StatementType != "DDL" {
		t.Fatalf("unexpected facts %+v", facts)
	}
	for _, bad := range []string{"SELECT 1; DROP TABLE orders", "SELECT 1;\nDELETE FROM orders", "SELECT 1 /* x */; UPDATE t SET a = 1", "SELEC * FROM x", ""} {
		if _, err := SQL(bad); err == nil {
			t.Errorf("accepted %q", bad)
		}
	}
}

func TestSQLMySQL8(t *testing.T) {
	for _, tc := range []struct {
		sql      string
		kind     string
		tables   []string
		readOnly bool
		where    bool
		limit    int
	}{
		{"WITH recent AS (SELECT * FROM orders WHERE created_at > NOW() - INTERVAL 1 DAY) SELECT r.id FROM recent r JOIN shop.users u ON r.uid = u.id LIMIT 5", "SELECT", []string{"orders", "shop.users"}, true, false, 5},
		{"SELECT id, ROW_NUMBER() OVER (PARTITION BY uid ORDER BY created_at DESC) AS rn FROM orders WHERE status = 'new'", "SELECT", []string{"orders"}, true, true, -1},
		{"SELECT doc->>'$.name' FROM events WHERE JSON_EXTRACT(doc, '$.type') = 'login' LIMIT 20", "SELECT", []string{"events"}, true, true, 20},
		{"SELECT a FROM t1 UNION SELECT a FROM t2", "SELECT", []string{"t1", "t2"}, true, false, -1},
		{"SELECT * FROM accounts WHERE id = 1 FOR UPDATE", "SELECT", []string{"accounts"}, false, true, -1},
		{"SELECT * FROM users INTO OUTFILE '/tmp/u'", "SELECT", []string{"users"}, false, false, -1},
		{"WITH x AS (SELECT 1) DELETE FROM orders", "DELETE", []string{"orders"}, false, false, -1},
		{"UPDATE orders SET status = 'x'", "UPDATE", []string{"orders"}, false, false, -1},
		{"REPLACE INTO orders (id) VALUES (1)", "REPLACE", []string{"orders"}, false, false, -1},
		{"ALTER TABLE orders ADD COLUMN x INT", "DDL", []string{"orders"}, false, false, -1},
		{"EXPLAIN SELECT * FROM orders", "OTHER_READ", []string{"orders"}, true, false, -1},
		{"EXPLAIN ANALYZE SELECT * FROM orders", "OTHER_READ", []string{"orders"}, false, false, -1},
		{"SHOW TABLES", "SHOW", []string{}, true, false, -1},
	} {
		facts, err := SQL(tc.sql)
		if err != nil {
			t.Errorf("%s: %v", tc.sql, err)
			continue
		}
		if facts.StatementType != tc.kind || !slices.Equal(facts.Tables, tc.tables) || facts.ReadOnly != tc.readOnly || facts.HasWhere != tc.where || facts.Limit != tc.limit {
			t.Errorf("%s: got %+v", tc.sql, facts)
		}
	}
	if _, err := SQLDialect("SELECT 1", DialectPostgres); err == nil {
		t.Error("reserved dialect parsed")
	}
}

func TestCanonicalizeWithAssets(t *testing.T) {
	inventory, err := NewInventory(map[string]Asset{"web-1": {Labels: map[string]string{"env": "prod"}, OwnerTeam: "sre", Criticality: "P0"}})
	if err != nil {
		t.Fatal(err)
	}
	c := Canonicalizer{Inventory: inventory}
	binding := broker.BindingMeta{Canonical: broker.CanonicalSpec{Kind: "shell", Arg: "command", AssetArg: "host_id"}}
	call := &broker.Call{Args: map[string]any{"command": "uptime", "host_id": "web-1", "env": "dev"}}
	facts, err := c.Canonicalize(t.Context(), call, binding)
	if err != nil {
		t.Fatal(err)
	}
	if facts["asset"].(map[string]any)["labels"].(map[string]any)["env"] != "prod" {
		t.Fatalf("labels not taken from inventory: %v", facts["asset"])
	}
	call.Args["host_id"] = "unknown"
	if _, err := c.Canonicalize(t.Context(), call, binding); err == nil {
		t.Fatal("accepted an unknown asset")
	}
}

// TestSQLScopeAndLockBypasses: a CTE name only hides tables inside its own
// statement, locking reads anywhere make the statement a write, and
// privilege or dynamic SQL is never classified as a harmless OTHER.
func TestSQLScopeAndLockBypasses(t *testing.T) {
	facts, err := SQL("SELECT * FROM (WITH users AS (SELECT 1) SELECT * FROM users) x JOIN users ON 1=1")
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(facts.Tables, "users") {
		t.Fatalf("outer table hidden by inner CTE name: %v", facts.Tables)
	}
	facts, _ = SQL("WITH secrets AS (SELECT * FROM secrets) SELECT * FROM secrets")
	if !slices.Contains(facts.Tables, "secrets") {
		t.Fatalf("non-recursive CTE shadowed its own source table: %v", facts.Tables)
	}
	for _, q := range []string{
		"WITH t AS (SELECT * FROM orders FOR UPDATE) SELECT * FROM t",
		"SELECT * FROM orders WHERE id IN (SELECT id FROM orders LOCK IN SHARE MODE)",
		"SELECT * FROM (SELECT * FROM orders FOR UPDATE) x",
	} {
		if facts, _ := SQL(q); facts.ReadOnly {
			t.Errorf("locking read classified read-only: %s", q)
		}
	}
	for q, kind := range map[string]string{
		"GRANT ALL ON *.* TO 'x'@'%'":           "PRIVILEGE",
		"CREATE USER 'x'@'%' IDENTIFIED BY 'y'": "PRIVILEGE",
		"PREPARE s FROM 'DROP TABLE t'":         "DYNAMIC",
		"EXECUTE s":                             "DYNAMIC",
	} {
		facts, err := SQL(q)
		if err != nil || facts.StatementType != kind || facts.ReadOnly {
			t.Errorf("%s: %+v %v, want %s", q, facts, err, kind)
		}
	}
}

// TestShellWrapperAndPathBypasses: wrapper option values cannot pose as the
// program, redirect targets are normalized, brace expansion is caught
// across quotes and pairs, and versioned interpreters count.
func TestShellWrapperAndPathBypasses(t *testing.T) {
	for cmd, hidden := range map[string]string{
		"timeout -s KILL 5 rm -rf /data":      "rm",
		"timeout --signal KILL 5s rm x":       "rm",
		"env -u HOME rm x":                    "rm",
		"ionice -c 3 rm x":                    "rm",
		"stdbuf -o L rm x":                    "rm",
		"xargs -a list.txt rm":                "rm",
		"nice -n 10 rm x":                     "rm",
		"watch 'printf sample' -x":            "printf",
		"su -lc 'printf sample'":              "printf",
		"env -iS 'printf sample'":             "printf",
		"flock -nc 'printf sample' /tmp/lock": "printf",
		"runuser -lc 'printf sample'":         "printf",
		"env -S 'rm -rf /'":                   "rm",
		"watch -n 1 'rm -rf /tmp/x'":          "rm",
		"flock /tmp/lock rm x":                "rm",
		"sudo -u root -- timeout 1 rm x":      "rm",
		"sudo -iu root rm -rf /":              "rm",
	} {
		facts, err := Shell(cmd)
		if err != nil {
			t.Errorf("%s: %v", cmd, err)
			continue
		}
		if !slices.Contains(facts.Programs, hidden) {
			t.Errorf("%s: programs %v miss %s", cmd, facts.Programs, hidden)
		}
	}
	for _, cmd := range []string{"echo x > //etc/passwd", "echo x > /tmp/../etc/passwd"} {
		facts, err := Shell(cmd)
		if err != nil || !slices.Contains(facts.RedirectTargets, "/etc/passwd") {
			t.Errorf("%s: targets %v %v", cmd, facts.RedirectTargets, err)
		}
	}
	for _, cmd := range []string{`echo {a,"b"}`, `echo {x}{a,b}`, `echo pre{1..3}`} {
		if _, err := Shell(cmd); err == nil {
			t.Errorf("brace expansion accepted: %s", cmd)
		}
	}
	for _, cmd := range []string{`echo "{a,b}"`, `echo \{a,b\}`, `echo {}`} {
		if _, err := Shell(cmd); err != nil {
			t.Errorf("literal braces rejected: %s: %v", cmd, err)
		}
	}
	for _, cmd := range []string{"python3.12 -c x", "ruby3.2 x.rb", "perl5.38 x", "mawk 1", "nawk 1"} {
		if facts, err := Shell(cmd); err != nil || !facts.HasInterpreter {
			t.Errorf("%s: interpreter not detected (%v)", cmd, err)
		}
	}
}

func TestCanonicalizeK8sKind(t *testing.T) {
	c := Canonicalizer{}
	call := &broker.Call{
		Args: map[string]any{"ns": "prod", "name": "api"},
	}
	facts, err := c.Canonicalize(t.Context(), call, broker.BindingMeta{
		Canonical: broker.CanonicalSpec{
			Kind:         "k8s",
			Group:        "apps",
			Version:      "v1",
			Resource:     "deployments",
			Verb:         "patch",
			NamespaceArg: "ns",
			NameArg:      "name",
		},
	})
	if err != nil {
		t.Fatalf("k8s canonicalize failed: %v", err)
	}
	k8s, ok := facts["k8s"].(map[string]any)
	if !ok || k8s["namespace"] != "prod" || k8s["name"] != "api" || k8s["verb"] != "patch" {
		t.Fatalf("unexpected k8s facts: %+v", facts)
	}
}

func TestShellEnvWrapperSetsHasEnvOverride(t *testing.T) {
	for _, cmd := range []string{
		"env LD_PRELOAD=/evil.so ls",
		"env -i ls",
		"env --ignore-environment ls",
		"env -u PATH ls",
		"env --unset=HOME ls",
		"env -iu PATH ls",
	} {
		facts, err := Shell(cmd)
		if err != nil {
			t.Fatalf("%s: unexpected error: %v", cmd, err)
		}
		if !facts.HasEnvOverride {
			t.Errorf("%s: expected HasEnvOverride=true, got false", cmd)
		}
	}
	if facts, err := Shell("env ls"); err != nil || facts.HasEnvOverride {
		t.Errorf("plain env ls: expected HasEnvOverride=false, got %v (err=%v)", facts.HasEnvOverride, err)
	}
}

func TestSQLExplainAnalyzeClassifiesInnerStatement(t *testing.T) {
	facts, err := SQLDialect("EXPLAIN ANALYZE DELETE FROM users", "mysql")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if facts.StatementType != "DELETE" || facts.HasWhere || facts.ReadOnly {
		t.Fatalf("EXPLAIN ANALYZE DELETE: got %+v, want DELETE with HasWhere=false, ReadOnly=false", facts)
	}

	facts, err = SQLDialect("EXPLAIN ANALYZE UPDATE users SET active = 0 WHERE id = 1", "mysql")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if facts.StatementType != "UPDATE" || !facts.HasWhere || facts.ReadOnly {
		t.Fatalf("EXPLAIN ANALYZE UPDATE: got %+v, want UPDATE with HasWhere=true, ReadOnly=false", facts)
	}

	facts, err = SQLDialect("EXPLAIN DELETE FROM users", "mysql")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if facts.StatementType != "OTHER_READ" || !facts.ReadOnly {
		t.Fatalf("EXPLAIN DELETE (no ANALYZE): got %+v, want OTHER_READ with ReadOnly=true", facts)
	}
}
