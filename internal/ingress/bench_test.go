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
	"github.com/modelcontextprotocol/go-sdk/mcp"

	"airlock/internal/broker"
)

// BenchmarkReviewRoute measures the Gin entry: authentication, CSRF check,
// rate limit, ShouldBindUri and the JSON response for GET /approvals/:id.
func BenchmarkReviewRoute(b *testing.B) {
	plans := approval.NewMemory()
	plan, _ := plans.Create(b.Context(), approval.Plan{Owner: "agent", NeedsApproval: true, Expires: time.Now().Add(time.Hour)})
	h := HTTP{
		Reviewer: Tokens{"alice": {Subject: "alice", Roles: []string{broker.RoleApprover}}}, Server: mcp.NewServer(&mcp.Implementation{Name: "b", Version: "1"}, nil),
		Plans: approval.Desk{Store: plans}, Audit: &audit.JSONL{Writer: io.Discard}, Limits: RateLimits{Review: 1e9},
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
