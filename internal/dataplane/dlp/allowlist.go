package dlp

import (
	"fmt"
	"regexp"
	"strings"
)

type compiledAllowlist struct {
	keys, stopwords map[string]bool
	paths           []string
	patterns        []*regexp.Regexp
}

func compileAllowlist(a Allowlist) (compiledAllowlist, error) {
	out := compiledAllowlist{keys: make(map[string]bool), stopwords: make(map[string]bool), paths: append([]string(nil), a.Paths...)}
	for _, key := range a.Keys {
		out.keys[normalized(key)] = true
	}
	for _, word := range a.Stopwords {
		out.stopwords[strings.ToLower(word)] = true
	}
	for _, p := range a.Patterns {
		re, err := regexp.Compile(p)
		if err != nil {
			return out, fmt.Errorf("invalid DLP allowlist pattern")
		}
		out.patterns = append(out.patterns, re)
	}
	return out, nil
}

func normalized(key string) string {
	if key == "" {
		return ""
	}
	for i := 0; i < len(key); i++ {
		c := key[i]
		if !((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9')) {
			return strings.Join(splitIdentifier(key), "")
		}
	}
	return key
}

func (a compiledAllowlist) allows(path, key, value string) bool {
	if a.allowsContext(path, key) || len(a.stopwords) > 0 && a.stopwords[strings.ToLower(value)] {
		return true
	}
	for _, p := range a.patterns {
		if p.MatchString(value) {
			return true
		}
	}
	return false
}

func globPath(pattern, path string) bool {
	p, s, star, retry := 0, 0, -1, 0
	for s < len(path) {
		if p == len(pattern) && (path[s] == '.' || path[s] == '[') {
			return true
		}
		if p < len(pattern) && pattern[p] == '*' {
			star, retry = p, s
			p++
			continue
		}
		if p < len(pattern) && pattern[p] == path[s] {
			p++
			s++
			continue
		}
		if star < 0 {
			return false
		}
		retry++
		s = retry
		p = star + 1
	}
	for p < len(pattern) && pattern[p] == '*' {
		p++
	}
	return p == len(pattern)
}

func (a compiledAllowlist) allowsContext(path, key string) bool {
	if len(a.keys) == 0 && len(a.paths) == 0 {
		return false
	}
	if len(a.keys) > 0 && key != "" && a.keys[normalized(key)] {
		return true
	}
	for _, p := range a.paths {
		if globPath(p, path) {
			return true
		}
	}
	return false
}
