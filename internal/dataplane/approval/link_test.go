package approval

import "testing"

func TestReviewLink(t *testing.T) {
	const id = "0190b4c8-0000-7000-8000-000000000001"
	for base, want := range map[string]string{
		"https://gw.example:9443/ui/":                  "https://gw.example:9443/ui/?plan=" + id,
		"https://gw.example:9443/ui":                   "https://gw.example:9443/ui?plan=" + id,
		"https://gw.example/ui/?tab=approvals":         "https://gw.example/ui/?plan=" + id + "&tab=approvals",
		"https://gw.example/ui/?plan=old&lang=zh":      "https://gw.example/ui/?lang=zh&plan=" + id,
		"https://gw.example/ui/#top":                   "https://gw.example/ui/?plan=" + id + "#top",
		"https://portal.example/review?a=1&b=two+word": "https://portal.example/review?a=1&b=two+word&plan=" + id,
		"":                 "",
		"http://[::1:bad/": "",
	} {
		if got := ReviewLink(base, id); got != want {
			t.Errorf("ReviewLink(%q) = %q, want %q", base, got, want)
		}
	}
}
