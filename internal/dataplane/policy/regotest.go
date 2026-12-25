package policy

import (
	"context"
	"fmt"
	"strings"

	"github.com/open-policy-agent/opa/v1/tester"
)

// RunTests runs every OPA test rule found under paths and returns a report.
// It fails when any test fails or when no test was found.
func RunTests(ctx context.Context, paths ...string) (string, error) {
	results, err := tester.Run(ctx, paths...)
	if err != nil {
		return "", err
	}
	var report strings.Builder
	failed := 0
	for _, r := range results {
		status := "PASS"
		if r.Fail || r.Error != nil {
			status = "FAIL"
			failed++
		}
		fmt.Fprintf(&report, "%s %s.%s\n", status, r.Package, r.Name)
		if r.Error != nil {
			fmt.Fprintf(&report, "  error: %v\n", r.Error)
		}
	}
	fmt.Fprintf(&report, "%d passed, %d failed\n", len(results)-failed, failed)
	switch {
	case len(results) == 0:
		return report.String(), fmt.Errorf("no policy tests found")
	case failed > 0:
		return report.String(), fmt.Errorf("%d policy tests failed", failed)
	}
	return report.String(), nil
}
