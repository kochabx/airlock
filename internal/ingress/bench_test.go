package ingress

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"airlock/internal/approval"
	"airlock/internal/audit"
	"airlock/internal/broker/plans"
	"airlock/internal/storage/planstore"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"airlock/internal/broker"
)

// BenchmarkReviewRoute measures the Gin entry: authentication, CSRF check,
// rate limit, ShouldBindUri and the JSON response for GET /approvals/:id.
func BenchmarkReviewRoute(b *testing.B) {
	ps := planstore.NewMemory()
	plan, _ := ps.Create(b.Context(), plans.Plan{Owner: "agent", NeedsApproval: true, Expires: time.Now().Add(time.Hour)})
	h := HTTP{
		Reviewer: Tokens{"alice": {Subject: "alice", Roles: []string{broker.RoleApprover}}}, Server: mcp.NewServer(&mcp.Implementation{Name: "b", Version: "1"}, nil),
		Plans: approval.Desk{Store: ps}, Audit: &audit.JSONL{Writer: io.Discard}, Limits: RateLimits{Review: 1e9},
	}.Handler()
	for b.Loop() {
		req := httptest.NewRequest(http.MethodGet, "/approvals/"+plan.ID, strings.NewReader(""))
		req.Header.Set("Authorization", "Bearer alice")
		w := httptest.NewRecorder()
		h.ServeHTTP(w, req)
		if w.Code != http.StatusOK {
			b.Fatal(w.Code)
		}
	}
}
