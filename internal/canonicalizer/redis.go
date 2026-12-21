package canonicalizer

import (
	"encoding/json"
	"encoding/json/jsontext"
	jsonv2 "encoding/json/v2"
	"fmt"
	"slices"
	"strings"
	"unicode"
)

// RedisFacts describe one Redis command. JSON names are the OPA
// input.facts.redis contract.
type RedisFacts struct {
	Command     string   `json:"command"`    // upper-case verb, e.g. CONFIG
	Subcommand  string   `json:"subcommand"` // upper-case, e.g. SET for CONFIG SET
	KeyPatterns []string `json:"keyPatterns"`
	Args        int      `json:"args"`
	IsWrite     bool     `json:"isWrite"`
	// IsAdmin: changes server state, replication, persistence, users,
	// scripts or modules (read-only introspection such as INFO is not admin).
	IsAdmin bool `json:"isAdmin"`
	// IsBlocking: can stall the single Redis main thread or hold the
	// connection (KEYS, SAVE, DEBUG, blocking pops, MONITOR, ...).
	IsBlocking     bool `json:"isBlocking"`
	HasWildcardKey bool `json:"hasWildcardKey"`
}

// containers are commands whose first argument is a subcommand.
var containers = set("CONFIG", "CLIENT", "CLUSTER", "SCRIPT", "FUNCTION", "ACL", "MODULE", "DEBUG", "MEMORY", "SLOWLOG",
	"LATENCY", "OBJECT", "XINFO", "XGROUP", "COMMAND", "PUBSUB")

// redisReads is the strict whitelist of commands that only read data.
// Every command not listed here (new server commands, module commands,
// typos) counts as a write: the classification fails closed.
var redisReads = set(
	"GET", "MGET", "GETRANGE", "SUBSTR", "STRLEN", "EXISTS", "TYPE", "TTL", "PTTL", "EXPIRETIME", "PEXPIRETIME",
	"KEYS", "SCAN", "RANDOMKEY", "DBSIZE", "DUMP", "TOUCH", "LCS",
	"HGET", "HMGET", "HGETALL", "HKEYS", "HVALS", "HLEN", "HEXISTS", "HSTRLEN", "HSCAN", "HRANDFIELD", "HTTL",
	"HPTTL", "HEXPIRETIME", "HPEXPIRETIME",
	"LINDEX", "LLEN", "LRANGE", "LPOS",
	"SMEMBERS", "SISMEMBER", "SMISMEMBER", "SCARD", "SRANDMEMBER", "SSCAN", "SINTER", "SINTERCARD", "SUNION", "SDIFF",
	"ZCARD", "ZCOUNT", "ZLEXCOUNT", "ZRANGE", "ZRANGEBYSCORE", "ZRANGEBYLEX", "ZREVRANGE", "ZREVRANGEBYSCORE",
	"ZREVRANGEBYLEX", "ZRANK", "ZREVRANK", "ZSCORE", "ZMSCORE", "ZSCAN", "ZRANDMEMBER", "ZINTER", "ZUNION", "ZDIFF",
	"ZINTERCARD",
	"XRANGE", "XREVRANGE", "XLEN", "XREAD", "XPENDING",
	"GETBIT", "BITCOUNT", "BITPOS", "BITFIELD_RO",
	"PFCOUNT",
	"GEOPOS", "GEODIST", "GEOHASH", "GEOSEARCH", "GEORADIUS_RO", "GEORADIUSBYMEMBER_RO",
	"INFO", "PING", "ECHO", "TIME", "LASTSAVE", "ROLE", "LOLWUT",
	"SUBSCRIBE", "PSUBSCRIBE", "SSUBSCRIBE", "UNSUBSCRIBE", "PUNSUBSCRIBE", "SUNSUBSCRIBE",
)

var redisAdmin = set(
	"FLUSHALL",
	"FLUSHDB",
	"SWAPDB",
	"SHUTDOWN",
	"SLAVEOF",
	"REPLICAOF",
	"FAILOVER",
	"SAVE",
	"BGSAVE",
	"BGREWRITEAOF",
	"MONITOR",
	"SYNC",
	"PSYNC",
	"MIGRATE",
	"RESTORE",
	"EVAL",
	"EVALSHA",
	"EVAL_RO",
	"EVALSHA_RO",
	"FCALL",
	"FCALL_RO",
)

// readOnlyAdmin are subcommands of container commands that only read.
var readOnlyAdmin = set(
	"CLIENT LIST",
	"CLIENT INFO",
	"CLIENT GETNAME",
	"CLIENT ID",
	"CLUSTER INFO",
	"CLUSTER NODES",
	"CLUSTER SLOTS",
	"CLUSTER SHARDS",
	"CLUSTER MYID",
	"CLUSTER KEYSLOT",
	"CLUSTER COUNTKEYSINSLOT",
	"SCRIPT EXISTS",
	"FUNCTION LIST",
	"FUNCTION STATS",
	"ACL WHOAMI",
	"ACL CAT",
	"MODULE LIST",
	"MEMORY USAGE",
	"MEMORY STATS",
	"MEMORY DOCTOR",
	"SLOWLOG LEN",
	"LATENCY LATEST",
	"LATENCY HISTORY",
	"LATENCY DOCTOR",
	"OBJECT ENCODING",
	"OBJECT FREQ",
	"OBJECT IDLETIME",
	"OBJECT REFCOUNT",
	"XINFO STREAM",
	"XINFO GROUPS",
	"XINFO CONSUMERS",
	"COMMAND COUNT",
	"COMMAND INFO",
	"COMMAND DOCS",
	"PUBSUB CHANNELS",
	"PUBSUB NUMSUB",
	"PUBSUB NUMPAT",
	"PUBSUB SHARDCHANNELS",
)

var redisBlocking = set(
	"KEYS",
	"SAVE",
	"MONITOR",
	"SYNC",
	"PSYNC",
	"WAIT",
	"WAITAOF",
	"SHUTDOWN",
	"FLUSHALL",
	"FLUSHDB",
	"BLPOP",
	"BRPOP",
	"BLMOVE",
	"BLMPOP",
	"BRPOPLPUSH",
	"BZPOPMIN",
	"BZPOPMAX",
	"BZMPOP",
	"SUBSCRIBE",
	"PSUBSCRIBE",
	"SSUBSCRIBE",
	"DEBUG",
	"EVAL",
	"EVALSHA",
	"FCALL",
)

// keyless commands take no key arguments.
var keyless = set("INFO", "PING", "ECHO", "TIME", "DBSIZE", "SELECT", "AUTH", "HELLO", "RANDOMKEY", "LASTSAVE", "ROLE",
	"WAIT", "WAITAOF", "READONLY", "READWRITE", "RESET", "QUIT", "MULTI", "EXEC", "DISCARD", "UNWATCH", "LOLWUT",
	"SUBSCRIBE", "PSUBSCRIBE", "SSUBSCRIBE", "UNSUBSCRIBE", "PUNSUBSCRIBE", "PUBLISH", "SPUBLISH", "SCAN")

// multiKey commands take only keys as arguments.
var multiKey = set("DEL", "UNLINK", "EXISTS", "MGET", "TOUCH", "WATCH", "SINTER", "SUNION", "SDIFF", "PFCOUNT")

var twoKeyRedis = set("RENAME", "RENAMENX", "COPY", "SMOVE", "LMOVE", "RPOPLPUSH", "BRPOPLPUSH", "BLMOVE")

func set(items ...string) map[string]bool {
	out := make(map[string]bool, len(items))
	for _, item := range items {
		out[item] = true
	}
	return out
}

// Redis canonicalizes one command given as a redis-cli style string or a
// list of arguments. Several commands in one argument are rejected.
func Redis(value any) (RedisFacts, error) { return RedisWith(value, nil) }

// RedisWith is Redis with extra read-only commands ("JSON.GET",
// "CLIENT LIST") on top of the built-in whitelist.
func RedisWith(value any, readOnly []string) (RedisFacts, error) {
	facts := RedisFacts{KeyPatterns: []string{}}
	args, err := redisArgs(value)
	if err != nil {
		return facts, err
	}
	if len(args) == 0 || args[0] == "" {
		return facts, illegal("Redis command is empty")
	}
	facts.Command = strings.ToUpper(args[0])
	rest := args[1:]
	if containers[facts.Command] && len(rest) > 0 {
		facts.Subcommand = strings.ToUpper(rest[0])
		rest = rest[1:]
	}
	facts.Args = len(rest)
	full := strings.TrimSpace(facts.Command + " " + facts.Subcommand)
	// Subcommands not known to be read-only count as admin: fail closed.
	facts.IsAdmin = redisAdmin[facts.Command] || containers[facts.Command] && !readOnlyAdmin[full]
	extra := slices.ContainsFunc(readOnly, func(c string) bool { return strings.EqualFold(strings.TrimSpace(c), full) })
	read := redisReads[facts.Command] && !containers[facts.Command] || readOnlyAdmin[full] || extra
	facts.IsWrite = facts.IsAdmin && !extra || !read
	facts.IsBlocking = redisBlocking[facts.Command] || facts.Command == "CLIENT" && facts.Subcommand == "PAUSE"
	if (facts.Command == "XREAD" || facts.Command == "XREADGROUP") &&
		slices.ContainsFunc(rest, func(a string) bool { return strings.EqualFold(a, "BLOCK") }) {
		facts.IsBlocking = true
	}
	if facts.Command == "XREADGROUP" {
		facts.IsWrite = true
	}
	switch {
	case facts.Command == "KEYS" && len(rest) > 0:
		facts.KeyPatterns = append(facts.KeyPatterns, rest[0])
	case facts.Command == "SCAN" || facts.Command == "HSCAN" || facts.Command == "SSCAN" || facts.Command == "ZSCAN":
		for i := 0; i+1 < len(rest); i++ {
			if strings.EqualFold(rest[i], "MATCH") {
				facts.KeyPatterns = append(facts.KeyPatterns, rest[i+1])
			}
		}
		if facts.Command != "SCAN" && len(rest) > 0 {
			facts.KeyPatterns = append(facts.KeyPatterns, rest[0])
		}
	case facts.Command == "MSET" || facts.Command == "MSETNX":
		for i := 0; i < len(rest); i += 2 {
			facts.KeyPatterns = append(facts.KeyPatterns, rest[i])
		}
	case twoKeyRedis[facts.Command]:
		facts.KeyPatterns = append(facts.KeyPatterns, rest[:min(2, len(rest))]...)
	case multiKey[facts.Command]:
		facts.KeyPatterns = append(facts.KeyPatterns, rest...)
	case !containers[facts.Command] && !redisAdmin[facts.Command] && !keyless[facts.Command] && len(rest) > 0:
		facts.KeyPatterns = append(facts.KeyPatterns, rest[0])
	}
	facts.HasWildcardKey = slices.ContainsFunc(
		facts.KeyPatterns,
		func(k string) bool { return strings.ContainsAny(k, "*?[") },
	)
	return facts, nil
}

func redisArgs(value any) ([]string, error) {
	switch v := value.(type) {
	case jsontext.Value:
		var decoded any
		if err := jsonv2.Unmarshal(v, &decoded); err != nil {
			return nil, illegal("Redis arguments must be valid JSON")
		}
		return redisArgs(decoded)
	case []any:
		out := make([]string, 0, len(v))
		for _, item := range v {
			switch t := item.(type) {
			case string:
				if strings.ContainsAny(t, "\r\n\x00") {
					return nil, illegal("Redis arguments must not contain line breaks or NUL bytes")
				}
				out = append(out, t)
			case float64, int, int64, bool, json.Number:
				out = append(out, fmt.Sprint(t))
			default:
				return nil, illegal("Redis arguments must be strings or numbers")
			}
		}
		return out, nil
	case []string:
		for _, t := range v {
			if strings.ContainsAny(t, "\r\n\x00") {
				return nil, illegal("Redis arguments must not contain line breaks or NUL bytes")
			}
		}
		return v, nil
	case string:
		return splitRedis(v)
	}
	return nil, illegal("Redis command must be a string or a list of arguments")
}

// splitRedis splits like redis-cli: whitespace separates arguments, double
// quotes allow escapes, single quotes are literal. Line breaks would start a
// second command and are rejected.
func splitRedis(s string) ([]string, error) {
	if strings.ContainsAny(s, "\r\n\x00") {
		return nil, illegal("exactly one Redis command is allowed")
	}
	var args []string
	var current strings.Builder
	inArg := false
	var quote rune
	escaped := false
	for _, r := range s {
		switch {
		case quote == '"' && escaped:
			current.WriteRune(r)
			escaped = false
		case quote == '"' && r == '\\':
			escaped = true
		case quote != 0 && r == quote:
			quote = 0
		case quote != 0:
			current.WriteRune(r)
		case r == '"' || r == '\'':
			quote, inArg = r, true
		case unicode.IsSpace(r):
			if inArg {
				args = append(args, current.String())
				current.Reset()
				inArg = false
			}
		default:
			current.WriteRune(r)
			inArg = true
		}
	}
	if quote != 0 {
		return nil, illegal("Redis command has an unterminated quote")
	}
	if inArg {
		args = append(args, current.String())
	}
	return args, nil
}
