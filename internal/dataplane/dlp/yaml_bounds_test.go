package dlp

import "testing"

func TestYAMLStreamAliasBombWithheld(t *testing.T) {
	e, err := Compile(Config{})
	if err != nil {
		t.Fatal(err)
	}
	// Small YAML document with exponential anchor expansion (4^9 = 262,144 nodes).
	bomb := `
a0: &a0 ["x", "x", "x", "x"]
a1: &a1 [*a0, *a0, *a0, *a0]
a2: &a2 [*a1, *a1, *a1, *a1]
a3: &a3 [*a2, *a2, *a2, *a2]
a4: &a4 [*a3, *a3, *a3, *a3]
a5: &a5 [*a4, *a4, *a4, *a4]
a6: &a6 [*a5, *a5, *a5, *a5]
a7: &a7 [*a6, *a6, *a6, *a6]
a8: &a8 [*a7, *a7, *a7, *a7]
`
	out, rep := e.ScanDocument(bomb, Options{Profile: "default"})
	if !rep.Withheld {
		t.Fatalf("expected Withheld=true for YAML alias bomb, got out=%q rep=%+v", out, rep)
	}
	if out != "[redacted:withheld]" {
		t.Fatalf("expected [redacted:withheld], got %q", out)
	}
}
