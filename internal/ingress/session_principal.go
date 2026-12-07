package ingress

import (
	"github.com/kochabx/airlock/internal/broker"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// stdio serves one local client per Server and has no protocol session ID.
func (s *Server) sessionPrincipal(request any) broker.Principal {
	p := s.principal(request)
	if p.SessionID != "" || p.EphemeralSession {
		return p
	}
	var session *mcp.ServerSession
	switch request := request.(type) {
	case *mcp.CallToolRequest:
		session = request.Session
	case *mcp.ListToolsRequest:
		session = request.Session
	case *mcp.ReadResourceRequest:
		session = request.Session
	case *mcp.GetPromptRequest:
		session = request.Session
	}
	if session != nil {
		p.SessionID = session.ID()
		if p.SessionID == "" {
			p.SessionID = s.stdioSessionID
		}
	}
	return p
}
