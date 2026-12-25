package admin_test

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/kochabx/airlock/internal/broker/controlplane"
	"github.com/kochabx/airlock/internal/broker/iam"
	"github.com/kochabx/airlock/internal/ingress/admin"
	"github.com/kochabx/airlock/internal/ingress/httpserver"
)

type stubBatchCatalog struct {
	approved []string
	rejected []string
	failOn   string
}

func (s *stubBatchCatalog) ListTools(context.Context, string, controlplane.ToolState) ([]controlplane.ToolRecord, error) {
	return nil, nil
}
func (s *stubBatchCatalog) GetTool(context.Context, string, string) (controlplane.ToolRecord, error) {
	return controlplane.ToolRecord{}, nil
}
func (s *stubBatchCatalog) ListVariants(context.Context, string, string) ([]controlplane.ToolVariant, error) {
	return nil, nil
}
func (s *stubBatchCatalog) UpsertToolSpec(context.Context, string, string, controlplane.ToolSpec, string, int64) (controlplane.ToolRecord, error) {
	return controlplane.ToolRecord{}, nil
}
func (s *stubBatchCatalog) ApproveTool(_ context.Context, upstream, downstream, sha string, _ *controlplane.ToolSpec, _ string, _ int64) (controlplane.ToolRecord, error) {
	key := upstream + "/" + downstream
	if key == s.failOn {
		return controlplane.ToolRecord{}, errors.New("mock approve failure")
	}
	s.approved = append(s.approved, key)
	return controlplane.ToolRecord{
		Upstream:       upstream,
		Downstream:     downstream,
		ExposedName:    upstream + "." + downstream,
		State:          controlplane.ToolActive,
		ApprovedSHA256: sha,
		Version:        2,
	}, nil
}
func (s *stubBatchCatalog) BatchApproveTools(ctx context.Context, items []controlplane.BatchToolItem, actor string) ([]controlplane.ToolRecord, []controlplane.BatchToolFailure, error) {
	approved := make([]controlplane.ToolRecord, 0, len(items))
	failed := make([]controlplane.BatchToolFailure, 0)
	for _, item := range items {
		rec, err := s.ApproveTool(ctx, item.Upstream, item.Downstream, item.SHA256, nil, actor, item.Version)
		if err != nil {
			failed = append(failed, controlplane.BatchToolFailure{
				Upstream:   item.Upstream,
				Downstream: item.Downstream,
				Error:      err.Error(),
			})
			continue
		}
		approved = append(approved, rec)
	}
	return approved, failed, nil
}
func (s *stubBatchCatalog) DisableTool(context.Context, string, string, string, int64) (controlplane.ToolRecord, error) {
	return controlplane.ToolRecord{}, nil
}
func (s *stubBatchCatalog) RejectTool(_ context.Context, upstream, downstream, _ string, _ int64) (controlplane.ToolRecord, error) {
	key := upstream + "/" + downstream
	if key == s.failOn {
		return controlplane.ToolRecord{}, errors.New("mock reject failure")
	}
	s.rejected = append(s.rejected, key)
	return controlplane.ToolRecord{
		Upstream:    upstream,
		Downstream:  downstream,
		ExposedName: upstream + "." + downstream,
		State:       controlplane.ToolRejected,
		Version:     2,
	}, nil
}
func (s *stubBatchCatalog) BatchRejectTools(ctx context.Context, items []controlplane.BatchToolItem, actor string) ([]controlplane.ToolRecord, []controlplane.BatchToolFailure, error) {
	rejected := make([]controlplane.ToolRecord, 0, len(items))
	failed := make([]controlplane.BatchToolFailure, 0)
	for _, item := range items {
		rec, err := s.RejectTool(ctx, item.Upstream, item.Downstream, actor, item.Version)
		if err != nil {
			failed = append(failed, controlplane.BatchToolFailure{
				Upstream:   item.Upstream,
				Downstream: item.Downstream,
				Error:      err.Error(),
			})
			continue
		}
		rejected = append(rejected, rec)
	}
	return rejected, failed, nil
}
func (s *stubBatchCatalog) PutVariant(context.Context, controlplane.ToolVariant, string, int64) (controlplane.ToolVariant, error) {
	return controlplane.ToolVariant{}, nil
}
func (s *stubBatchCatalog) DeleteVariant(context.Context, string, string, int64) error { return nil }
func (s *stubBatchCatalog) ListResources(context.Context) ([]controlplane.ResourceRecord, error) {
	return nil, nil
}
func (s *stubBatchCatalog) PutResource(context.Context, controlplane.ResourceRecord, string, int64) (controlplane.ResourceRecord, error) {
	return controlplane.ResourceRecord{}, nil
}
func (s *stubBatchCatalog) DeleteResource(context.Context, string, int64) error { return nil }
func (s *stubBatchCatalog) ListPrompts(context.Context) ([]controlplane.PromptRecord, error) {
	return nil, nil
}
func (s *stubBatchCatalog) PutPrompt(context.Context, controlplane.PromptRecord, string, int64) (controlplane.PromptRecord, error) {
	return controlplane.PromptRecord{}, nil
}
func (s *stubBatchCatalog) DeletePrompt(context.Context, string, int64) error { return nil }

func newBatchCatalogTestHandler(cat *stubBatchCatalog, guard *testChangeGuard) http.Handler {
	gin.SetMode(gin.TestMode)
	return httpserver.Server{
		Admin: httpserver.AdminPlaneConfig{Mount: func(e *gin.Engine, rt *httpserver.Runtime) {
			admin.Mount(e, rt, admin.Config{
				AdminAuth:   httpserver.Tokens{"admin": {Subject: "root", SystemRoles: []string{iam.RoleAdmin}}},
				Admin:       stubAdminAPI{},
				Catalog:     cat,
				ChangeGuard: guard,
			})
		}},
	}.Handler()
}

func TestBatchApproveAndRejectCatalogTools(t *testing.T) {
	cat := &stubBatchCatalog{failOn: "k8s/broken"}
	guard := &testChangeGuard{
		store:   &memAdminChangeStore{},
		hmacKey: []byte("0123456789abcdef0123456789abcdef"),
	}
	h := newBatchCatalogTestHandler(cat, guard)

	// Empty items -> 400
	rec := doAdminReq(t, h, http.MethodPost, "/admin/tools/approve", `{"items":[]}`, "", "")
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("empty batch approve status = %d, want 400: %s", rec.Code, rec.Body.String())
	}

	// Batch approve -> 428 challenge, then sign and retry -> 200 with partial failure reported
	body := `{"items":[{"upstream":"grafana","downstream":"list_datasources","sha256":"abc","version":1},{"upstream":"k8s","downstream":"broken","version":1}]}`
	rec = doAdminReq(t, h, http.MethodPost, "/admin/tools/approve", body, "", "")
	if rec.Code != http.StatusPreconditionRequired {
		t.Fatalf("unsigned batch approve status = %d, want 428: %s", rec.Code, rec.Body.String())
	}
	var chg controlplane.ChangeChallenge
	if err := json.Unmarshal(rec.Body.Bytes(), &chg); err != nil {
		t.Fatal(err)
	}
	intent, err := guard.store.GetChange(t.Context(), chg.ChangeID)
	if err != nil {
		t.Fatal(err)
	}
	sig := intent.ID + "." + controlplane.SignHMAC(guard.hmacKey, intent)

	rec = doAdminReq(t, h, http.MethodPost, "/admin/tools/approve", body, "", sig)
	if rec.Code != http.StatusOK {
		t.Fatalf("signed batch approve status = %d, want 200: %s", rec.Code, rec.Body.String())
	}
	var approveResp struct {
		Approved []controlplane.ToolRecord `json:"approved"`
		Failed   []struct {
			Upstream   string `json:"upstream"`
			Downstream string `json:"downstream"`
			Error      string `json:"error"`
		} `json:"failed"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &approveResp); err != nil {
		t.Fatal(err)
	}
	if len(approveResp.Approved) != 1 || approveResp.Approved[0].ExposedName != "grafana.list_datasources" {
		t.Fatalf("unexpected approved list: %+v", approveResp.Approved)
	}
	if len(approveResp.Failed) != 1 || approveResp.Failed[0].Downstream != "broken" {
		t.Fatalf("unexpected failed list: %+v", approveResp.Failed)
	}

	// Batch reject
	rejectBody := `{"items":[{"upstream":"grafana","downstream":"query_prometheus","version":1}]}`
	rec = doAdminReq(t, h, http.MethodPost, "/admin/tools/reject", rejectBody, "", "")
	if rec.Code != http.StatusOK {
		t.Fatalf("batch reject status = %d, want 200: %s", rec.Code, rec.Body.String())
	}
	if len(cat.rejected) != 1 || cat.rejected[0] != "grafana/query_prometheus" {
		t.Fatalf("unexpected rejected: %+v", cat.rejected)
	}
}
