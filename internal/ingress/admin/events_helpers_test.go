package admin

import (
	"context"
	"fmt"
	"net/http"

	"github.com/gin-gonic/gin"
	"github.com/kochabx/airlock/internal/broker"
	"github.com/kochabx/airlock/internal/broker/controlplane"
	"github.com/kochabx/airlock/internal/ingress/httpserver"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

type fakeAdmin struct{}

func (fakeAdmin) Snapshot(context.Context) map[string]any { return map[string]any{"version": "v1"} }
func (fakeAdmin) Status(context.Context) any              { return map[string]any{"upstreams": []any{}} }
func (fakeAdmin) ResumeUpstream(_ context.Context, server string) error {
	if server != "k8s" {
		return fmt.Errorf("%w: %s", broker.ErrUnknownUpstream, server)
	}
	return nil
}
func (fakeAdmin) Sync(_ context.Context, _ bool) (string, controlplane.SyncStatus, error) {
	return "v1", controlplane.SyncStatus{State: controlplane.SyncPending}, nil
}

type Tokens = httpserver.Tokens

type HTTP struct {
	Agent     broker.AuthN
	Server    *mcp.Server
	Reviewer  broker.AuthN
	AdminAuth broker.AuthN
	Pending   *controlplane.PendingHub
	Admin     AdminAPI
	Audit     broker.AuditSink
}

func (h HTTP) Handler() http.Handler {
	return httpserver.Server{
		Data: httpserver.DataPlaneConfig{
			Agent:  h.Agent,
			Server: h.Server,
		},
		Admin: httpserver.AdminPlaneConfig{
			Mount: func(engine *gin.Engine, rt *httpserver.Runtime) {
				Mount(engine, rt, Config{
					Reviewer:  h.Reviewer,
					AdminAuth: h.AdminAuth,
					Pending:   h.Pending,
					Admin:     h.Admin,
				})
			},
		},
		Shared: httpserver.SharedInfraConfig{
			Audit: h.Audit,
		},
	}.Handler()
}
