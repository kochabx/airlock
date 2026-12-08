package ingress

import (
	"context"
	"net/http"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/kochabx/airlock/internal/broker"
	"github.com/modelcontextprotocol/go-sdk/jsonrpc"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

const (
	mcpSessionHeader   = "Mcp-Session-Id"
	mcpSessionStoreKey = "airlock.mcpSessionStore"
)

// The stateless SDK transport generates and returns its ID on initialize.
// Only successful, authenticated initializations may register that ID.
func registerMCPSession(ctx context.Context, req mcp.Request) error {
	extra := req.GetExtra()
	if extra == nil || extra.TokenInfo == nil || extra.Header.Get(mcpSessionHeader) != "" {
		return nil
	}
	store, _ := extra.TokenInfo.Extra[mcpSessionStoreKey].(broker.MCPSessionStore)
	if store == nil {
		return nil
	}
	p, _ := extra.TokenInfo.Extra[principalKey].(broker.Principal)
	id := req.GetSession().ID()
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	if err := store.RegisterMCP(ctx, p.Subject, id); err != nil {
		return &jsonrpc.Error{Code: jsonrpc.CodeInternalError, Message: "MCP session store unavailable"}
	}
	return nil
}

func (h *HTTP) applyMCPSession(c *gin.Context, principal *broker.Principal) bool {
	id := c.GetHeader(mcpSessionHeader)
	if h.MCPSessions == nil || id == "" || (c.Request.Method != http.MethodPost && c.Request.Method != http.MethodDelete) {
		return true
	}
	if !sessionValue.MatchString(id) {
		c.Status(http.StatusNotFound)
		return false
	}

	ctx, cancel := context.WithTimeout(c.Request.Context(), 2*time.Second)
	defer cancel()
	use := h.MCPSessions.TouchMCP
	if c.Request.Method == http.MethodDelete {
		use = h.MCPSessions.DeleteMCP
	}
	found, err := use(ctx, principal.Subject, id)
	if err != nil {
		c.Status(http.StatusServiceUnavailable)
		return false
	}
	if !found {
		c.Status(http.StatusNotFound)
		return false
	}
	// A dedicated namespace prevents custom headers from selecting a
	// server-issued session by reproducing its ID.
	if principal.EphemeralSession {
		principal.SessionID = principal.Subject + "/mcp/" + id
		principal.EphemeralSession = false
	}
	return true
}
