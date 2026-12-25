package mcp

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json/v2"
	"fmt"
	"maps"
	"slices"
	"strconv"
	"strings"

	"github.com/kochabx/airlock/internal/broker"
	"github.com/kochabx/airlock/internal/broker/protocol"
	"github.com/modelcontextprotocol/go-sdk/jsonrpc"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// optimizedListPageSize is the number of tools returned per tools/list page.
const optimizedListPageSize = 100

// gatewayMetaTools are always listed (subject to the service-account rule in toolVisible).
var gatewayMetaTools = map[string]bool{
	SearchToolsTool:        true,
	CallToolTool:           true,
	broker.ExecutePlanTool: true,
	broker.PlanStatusTool:  true,
	RequestAccessTool:      true,
	AccessOptionsTool:      true,
}

// compositeIndex maps composite plan names to plans for O(1) lookup.
func (s *Server) compositeIndex() map[string]protocol.Composite {
	plans := s.compositePlans()
	index := make(map[string]protocol.Composite, len(plans))
	for _, plan := range plans {
		index[plan.Name] = plan
	}
	return index
}

// toolVisible decides whether a tool appears in tools/list for a principal.
// Both the optimized and the plain tools/list paths use it so they cannot drift.
func (s *Server) toolVisible(
	ctx context.Context,
	p broker.Principal,
	name string,
	active map[string]bool,
	plans map[string]protocol.Composite,
) bool {
	if p.AccountKind == broker.AccountKindService && (name == RequestAccessTool || name == AccessOptionsTool) {
		return false
	}
	if gatewayMetaTools[name] {
		return true
	}
	if name == ReadArtifactTool && s.artifactsEnabled() {
		return true
	}
	if plan, ok := plans[name]; ok {
		return s.compositeVisible(ctx, p, plan)
	}
	if s.Search != nil && !s.Search.listed(name) && !active[name] {
		return false // found through gateway.search_tools instead
	}
	_, err := s.current().Resolve(ctx, p, broker.KindTool, name)
	return err == nil
}

func invalidCursor(message string) error {
	return &jsonrpc.Error{Code: jsonrpc.CodeInvalidParams, Message: message}
}

// toolListing is the immutable, name-sorted tool snapshot published by Sync.
// version fingerprints every descriptor, so it changes with the catalog and
// is the same on every replica serving the same binding.
type toolListing struct {
	tools           []*mcp.Tool
	version         string
	plans           map[string]protocol.Composite
	settingsVersion string
}

// addTool registers a tool with the SDK and records it for the snapshot that
// Sync publishes. Callers hold s.mu.
func (s *Server) addTool(tool *mcp.Tool) {
	s.MCP.AddTool(tool, s.callTool)
	s.registry[tool.Name] = tool
}

// publishListing stores the sorted snapshot of the tools the current Sync
// registered. Callers hold s.mu.
func (s *Server) publishListing() {
	tools := make([]*mcp.Tool, 0, len(s.registry))
	for _, tool := range s.registry {
		tools = append(tools, tool)
	}
	slices.SortFunc(tools, func(a, b *mcp.Tool) int { return strings.Compare(a.Name, b.Name) })
	hash := sha256.New()
	for _, tool := range tools {
		raw, err := json.Marshal(tool, json.Deterministic(true))
		if err != nil {
			// Unserializable descriptors cannot be listed either; fall back
			// to the name so the version still moves with the binding.
			raw = []byte(tool.Name)
		}
		hash.Write(raw)
		hash.Write([]byte{0})
	}
	s.listing.Store(&toolListing{
		tools:           tools,
		version:         hex.EncodeToString(hash.Sum(nil)),
		plans:           s.compositeIndex(),
		settingsVersion: s.settings().version,
	})
}

// viewVersion identifies what one caller sees of a listing: the catalog
// snapshot, the principal's permission-relevant attributes and the tools the
// session activated. A cursor from another view is refused, so a client
// never stitches pages of two different views together.
func viewVersion(listing *toolListing, p broker.Principal, active map[string]bool) (string, error) {
	h := sha256.New()
	var lenBuf [8]byte
	writeInt := func(n int) {
		binary.LittleEndian.PutUint64(lenBuf[:], uint64(n))
		h.Write(lenBuf[:])
	}
	writeStr := func(s string) {
		writeInt(len(s))
		h.Write([]byte(s))
	}
	writeStr(listing.version)
	writeStr(p.Subject)
	writeStr(string(p.AccountKind))
	writeStr(p.Agent)
	writeInt(len(p.Roles))
	for _, r := range p.Roles {
		writeStr(r)
	}
	writeInt(len(p.AllowedScopes))
	if len(p.AllowedScopes) > 0 {
		for _, k := range slices.Sorted(maps.Keys(p.AllowedScopes)) {
			writeStr(k)
			vals := p.AllowedScopes[k]
			writeInt(len(vals))
			for _, v := range vals {
				writeStr(v)
			}
		}
	}
	writeInt(len(active))
	if len(active) > 0 {
		for _, k := range slices.Sorted(maps.Keys(active)) {
			writeStr(k)
		}
	}
	var sum [sha256.Size]byte
	h.Sum(sum[:0])
	return hex.EncodeToString(sum[:]), nil
}

func encodeCursor(version string, index int) string {
	return base64.RawURLEncoding.EncodeToString(fmt.Appendf(nil, "%s:%d", version, index))
}

// decodeCursor returns the snapshot index a cursor resumes at.
func decodeCursor(cursor, version string, size int) (int, error) {
	decoded, err := base64.RawURLEncoding.DecodeString(cursor)
	if err != nil {
		return 0, invalidCursor("invalid tools cursor")
	}
	cursorVersion, position, ok := strings.Cut(string(decoded), ":")
	if !ok {
		return 0, invalidCursor("invalid tools cursor")
	}
	if cursorVersion != version {
		return 0, invalidCursor("tool catalog changed; restart tools/list")
	}
	index, err := strconv.Atoi(position)
	if err != nil || index < 0 || index >= size {
		return 0, invalidCursor("invalid tools cursor")
	}
	return index, nil
}

// optimizedList pages through the sorted snapshot published by Sync. The
// cursor carries the view version and the next snapshot index, so each page
// checks visibility only from that index until the page is full: a complete
// listing resolves each tool about once instead of once per page.
func (s *Server) optimizedList(ctx context.Context, request *mcp.ListToolsRequest) (mcp.Result, error) {
	listing := s.listing.Load()
	principal := s.sessionPrincipal(request)
	active := s.activated(ctx, principal)
	version, err := viewVersion(listing, principal, active)
	if err != nil {
		return nil, fmt.Errorf("tool view version: %w", err)
	}
	offset := 0
	if request.Params != nil && request.Params.Cursor != "" {
		if offset, err = decodeCursor(request.Params.Cursor, version, len(listing.tools)); err != nil {
			return nil, err
		}
	}
	plans := listing.plans
	if plans == nil || listing.settingsVersion != s.settings().version {
		plans = s.compositeIndex()
	}
	page := &mcp.ListToolsResult{Tools: []*mcp.Tool{}}
	for i := offset; i < len(listing.tools); i++ {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		tool := listing.tools[i]
		if !s.toolVisible(ctx, principal, tool.Name, active, plans) {
			continue
		}
		if len(page.Tools) == optimizedListPageSize {
			page.NextCursor = encodeCursor(version, i)
			break
		}
		page.Tools = append(page.Tools, tool)
	}
	return page, nil
}
