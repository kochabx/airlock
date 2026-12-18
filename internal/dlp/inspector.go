package dlp

import (
	"sort"
	"strings"
)

type ScanContext struct {
	Text, Path, Key string
	Before, After   string
	fields          []fieldSpan
}

type Inspector interface {
	ID() string
	Inspect(*ScanContext, []Finding) []Finding
}

type NodeInspector interface {
	ID() string
	InspectNode(path, key string, value any, out []Finding) []Finding
}

type folds struct {
	text, lower string
	ready       bool
}

func (f *folds) folded() string {
	if !f.ready {
		f.lower = strings.ToLower(f.text)
		if !isASCII(f.text) {
			f.lower = strings.NewReplacer("ſ", "s", "K", "k").Replace(f.lower)
		}
		f.ready = true
	}
	return f.lower
}

func isASCII(s string) bool {
	for i := range len(s) {
		if s[i] >= 128 {
			return false
		}
	}
	return true
}

func lowerByte(c byte) byte {
	if c >= 'A' && c <= 'Z' {
		return c + 'a' - 'A'
	}
	return c
}

type acNode struct {
	next  [256]int
	fail  int
	rules []int
}

type automaton []acNode

func buildAutomaton(rules []compiledRule) automaton {
	nodes := automaton{{}}
	for i, rule := range rules {
		for _, word := range rule.Keywords {
			word = (&folds{text: word}).folded()
			node := 0
			for j := range len(word) {
				c := lowerByte(word[j])
				if nodes[node].next[c] == 0 {
					nodes[node].next[c] = len(nodes)
					nodes = append(nodes, acNode{})
				}
				node = nodes[node].next[c]
			}
			nodes[node].rules = append(nodes[node].rules, i)
		}
	}
	var queue []int
	for _, next := range nodes[0].next {
		if next != 0 {
			queue = append(queue, next)
		}
	}
	for head := 0; head < len(queue); head++ {
		i := queue[head]
		for c, next := range nodes[i].next {
			fallback := nodes[nodes[i].fail].next[c]
			if next == 0 {
				nodes[i].next[c] = fallback
				continue
			}
			nodes[next].fail = fallback
			nodes[next].rules = append(nodes[next].rules, nodes[fallback].rules...)
			queue = append(queue, next)
		}
	}
	return nodes
}

func (a automaton) scan(text string, mask []uint64) int {
	node, run, longest := 0, 0, 0
	for i := range len(text) {
		c := text[i]
		if c >= '0' && c <= '9' {
			run++
			longest = max(longest, run)
		} else {
			run = 0
		}
		node = a[node].next[lowerByte(c)]
		for _, rule := range a[node].rules {
			mask[rule/64] |= 1 << uint(rule%64)
		}
	}
	return longest
}

type fieldSpan struct {
	key        string
	start, end int
}

func (ctx ScanContext) fieldAt(start, end int) (string, string) {
	i := sort.Search(len(ctx.fields), func(i int) bool { return ctx.fields[i].end >= end })
	if i < len(ctx.fields) && ctx.fields[i].start <= start {
		field := ctx.fields[i].key
		return childPath(ctx.Path, field), field
	}
	return ctx.Path, ctx.Key
}
