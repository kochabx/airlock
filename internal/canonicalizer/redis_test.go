package canonicalizer

import (
	"encoding/json"
	"encoding/json/jsontext"
	"slices"
	"testing"
)

func TestRedisFacts(t *testing.T) {
	for _, tc := range []struct {
		in                     any
		command, sub           string
		write, admin, blocking bool
		wildcard               bool
	}{
		{"flushAll", "FLUSHALL", "", true, true, true, false},
		{"  keys   *  ", "KEYS", "", false, false, true, true},
		{"config set maxmemory 1gb", "CONFIG", "SET", true, true, false, false},
		// CONFIG GET reveals requirepass and masterauth: not read-only.
		{"CONFIG GET maxmemory", "CONFIG", "GET", true, true, false, false},
		{"SLOWLOG GET 10", "SLOWLOG", "GET", true, true, false, false},
		{"JSON.SET doc $ 1", "JSON.SET", "", true, false, false, false},
		{"NEWCOMMAND x", "NEWCOMMAND", "", true, false, false, false},
		{"CLIENT LIST", "CLIENT", "LIST", false, false, false, false},
		{`EVAL "return redis.call('flushall')" 0`, "EVAL", "", true, true, true, false},
		{[]any{"debug", "sleep", 10}, "DEBUG", "SLEEP", true, true, true, false},
		{"replicaof 10.0.0.1 6379", "REPLICAOF", "", true, true, false, false},
		{"module load /tmp/x.so", "MODULE", "LOAD", true, true, false, false},
		{"client pause 10000", "CLIENT", "PAUSE", true, true, true, false},
		{"GET user:42", "GET", "", false, false, false, false},
		{"ttl session:abc", "TTL", "", false, false, false, false},
		{"HGETALL user:42", "HGETALL", "", false, false, false, false},
		{"SCAN 0 MATCH user:* COUNT 100", "SCAN", "", false, false, false, true},
		{"INFO memory", "INFO", "", false, false, false, false},
		{"SET k v", "SET", "", true, false, false, false},
		{"XREAD BLOCK 0 STREAMS s $", "XREAD", "", false, false, true, false},
	} {
		f, err := Redis(tc.in)
		if err != nil {
			t.Errorf("%v: %v", tc.in, err)
			continue
		}
		if f.Command != tc.command || f.Subcommand != tc.sub || f.IsWrite != tc.write || f.IsAdmin != tc.admin || f.IsBlocking != tc.blocking || f.HasWildcardKey != tc.wildcard {
			t.Errorf("%v: got %+v", tc.in, f)
		}
	}
	if f, _ := Redis("INFO memory"); len(f.KeyPatterns) != 0 {
		t.Fatalf("INFO section taken as a key: %+v", f)
	}
	f, _ := Redis(`SET "my key" 'quoted value'`)
	if !slices.Equal(f.KeyPatterns, []string{"my key"}) {
		t.Fatalf("quoted key not parsed: %+v", f)
	}
	if f, err := RedisWith("JSON.GET doc $", []string{"json.get"}); err != nil || f.IsWrite {
		t.Fatalf("configured read-only command counted as write: %+v %v", f, err)
	}
	for _, bad := range []any{[]any{"SET", "k", "v\r\nFLUSHALL"}, []string{"GET", "a\x00b"}, "", "GET a\nFLUSHALL", `GET "unterminated`, 42, []any{map[string]any{}}} {
		if _, err := Redis(bad); err == nil {
			t.Errorf("accepted %v", bad)
		}
	}
}

func TestRedisMultipleDestinationKeys(t *testing.T) {
	for _, input := range []any{
		"copy inventory:source inventory:destination",
		"mset inventory:source 1 inventory:destination 2",
		jsontext.Value(`["COPY","inventory:source","inventory:destination"]`),
		[]any{"MSET", "inventory:source", json.Number("1"), "inventory:destination", json.Number("2")},
	} {
		facts, err := Redis(input)
		if err != nil || !slices.Equal(facts.KeyPatterns, []string{"inventory:source", "inventory:destination"}) {
			t.Errorf("%v => %v (%v)", input, facts.KeyPatterns, err)
		}
	}
}
