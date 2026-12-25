package canonicalizer

import (
	"slices"
	"testing"
)

func TestPromQLFacts(t *testing.T) {
	for _, tc := range []struct {
		query     string
		unbounded bool
		scoped    bool
		rangeSec  int64
		depth     int
		names     []string
	}{
		{`{__name__=~".+"}[30d]`, true, false, 30 * 86400, 0, []string{}},
		{`count({job=~".+"})`, true, false, 0, 0, []string{}},
		{`sum by (pod) (rate(container_cpu_usage_seconds_total{namespace="orders", pod=~"web-.*"}[5m]))`, false, true, 300, 0, []string{"container_cpu_usage_seconds_total"}},
		{`max_over_time(rate(http_requests_total{service="api"}[5m])[1h:1m])`, false, true, 3600, 1, []string{"http_requests_total"}},
		{`max_over_time(max_over_time(up{job="x"}[5m])[1d:5m])[7d:1h]`, false, true, 7 * 86400, 2, []string{"up"}},
		{`sum(up)`, false, false, 0, 0, []string{"up"}},
		{`{__name__="up", namespace!="kube-system"}`, false, false, 0, 0, []string{"up"}},
		{`vector(1)`, false, true, 0, 0, []string{}},
	} {
		f, err := PromQL(tc.query, nil)
		if err != nil {
			t.Errorf("%s: %v", tc.query, err)
			continue
		}
		if f.UnboundedRegex != tc.unbounded || f.HasRequiredLabels != tc.scoped || f.MaxRangeSeconds != tc.rangeSec || f.SubqueryDepth != tc.depth || !slices.Equal(f.MetricNames, tc.names) {
			t.Errorf("%s: got %+v", tc.query, f)
		}
	}
	if f, _ := PromQL(`up{cluster="eu"}`, []string{"cluster"}); !f.HasRequiredLabels {
		t.Error("configured required labels ignored")
	}
	// Prometheus itself refuses selectors that can match the empty set; so do we.
	for _, bad := range []string{`rate(up[5m]`, ``, `up{a=}`, `{__name__=~".*"}[30d]`} {
		if _, err := PromQL(bad, nil); err == nil {
			t.Errorf("accepted %q", bad)
		}
	}
}

func TestLogQLFacts(t *testing.T) {
	f, err := LogQL(`sum by (level) (count_over_time({namespace="orders", app="web"} |= "error" | json | line_format "{{.msg}} [x]" [15m]))`, nil)
	if err != nil || f.Selectors != 1 || !f.HasRequiredLabels || f.UnboundedRegex || f.MaxRangeSeconds != 900 {
		t.Fatalf("scoped LogQL facts wrong: %+v %v", f, err)
	}
	f, err = LogQL(`count_over_time({job=~".*"}[30d])`, nil)
	if err != nil || !f.UnboundedRegex || f.HasRequiredLabels || f.MaxRangeSeconds != 30*86400 {
		t.Fatalf("unbounded LogQL facts wrong: %+v %v", f, err)
	}
	for _, bad := range []string{`|= "x"`, `{app="x"`, `{app="x"} |= "unterminated`, `count_over_time({app="x"}[5x])`} {
		if _, err := LogQL(bad, nil); err == nil {
			t.Errorf("accepted %q", bad)
		}
	}
}

func TestQueryBypasses(t *testing.T) {
	for _, re := range []string{".*", "(.+)", `[\s\S]*`, "(?s:.)*", "a|.*", "^.*$", ".*.*", "(?:.)+"} {
		if !broadRegex(re) {
			t.Errorf("%q not broad", re)
		}
	}
	for _, re := range []string{"api.*", "a|b", "orders-[0-9]+"} {
		if broadRegex(re) {
			t.Errorf("%q wrongly broad", re)
		}
	}
	// A quote inside a comment must not hide the real selector.
	facts, err := LogQL("{namespace=\"app\"} # it's fine\n|= \"x\"", nil)
	if err != nil || !facts.HasRequiredLabels {
		t.Fatalf("comment broke parsing: %+v %v", facts, err)
	}
	facts, err = LogQL(`max_over_time((count_over_time({app="a"}[1m]))[1h:1m])[1d:1h]`, nil)
	if err != nil || facts.SubqueryDepth < 2 {
		t.Fatalf("nested LogQL subqueries understated: %+v %v", facts, err)
	}
}
