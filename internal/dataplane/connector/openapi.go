package connector

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"maps"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/kochabx/airlock/internal/broker"
	"github.com/kochabx/airlock/internal/broker/netguard"

	"github.com/modelcontextprotocol/go-sdk/mcp"
	"go.yaml.in/yaml/v3"
)

// transport openapi serves the operations an OpenAPI 3 document declares,
// and that the configuration lists, as virtual MCP tools. The tools live in
// an in-process MCP server reached over an in-memory transport, so discovery,
// review, pinning, drift detection and every call take exactly the path of
// any other MCP server.
//
// Hardening: operations are denied unless listed; input schemas are closed;
// only GET and HEAD may be declared read-only, and the read path refuses
// anything else; requests go only to the configured base URL, never follow
// redirects, and dial no link-local or cloud metadata address (nor loopback
// and cloud metadata addresses), checked on the address
// actually connected to so DNS rebinding cannot get around it.

// OpenAPI configures transport openapi.
type OpenAPI struct {
	SpecFile string
	SpecData []byte
	// SHA256 pins the document; a different file is refused.
	SHA256     string
	Operations []OpenAPIOperation
}

// OpenAPIOperation exposes one operation: ID is an operationId or
// "METHOD /path"; Name overrides the tool name (default the operationId).
type OpenAPIOperation struct {
	ID, Name string
	ReadOnly bool
}

// Limits on what a document may contain.
const (
	maxSpecBytes    = 8 << 20
	maxRefDepth     = 32
	maxErrorExcerpt = 4096
	leaseMetaKey    = "io.airlock/lease"
)

var (
	toolNamePattern = regexp.MustCompile(`^[A-Za-z0-9_.-]{1,64}$`)
	// ErrBlockedAddress is a dial the SSRF guard refused.
	ErrBlockedAddress = netguard.ErrBlockedAddress
	httpMethods       = []string{"get", "put", "post", "delete", "patch", "head", "options"}
	reservedHeaders   = []string{
		"Authorization", "Cookie", "Host", "Content-Length", "Content-Type", "Transfer-Encoding", "Proxy-Authorization",
	}
	pathParamPattern = regexp.MustCompile(`\{([^}]*)\}`)
)

// openapiOp is one exposed operation.
type openapiOp struct {
	tool     *mcp.Tool
	method   string
	path     string
	params   []openapiParam
	body     bool
	readOnly bool
}

type openapiParam struct {
	name, in string
	array    bool
}

// openapiServer is the in-process MCP server for one upstream.
type openapiServer struct {
	server *mcp.Server
	ops    map[string]*openapiOp
	base   *url.URL
	client *http.Client
	leases *leaseTable
}

// OpenAPITools loads cfg's document and returns the tools it exposes, for
// `airlock check`.
func OpenAPITools(cfg *OpenAPI) ([]*mcp.Tool, error) {
	ops, err := loadOpenAPI(cfg)
	if err != nil {
		return nil, err
	}
	tools := make([]*mcp.Tool, 0, len(ops))
	for _, name := range slices.Sorted(maps.Keys(ops)) {
		tools = append(tools, ops[name].tool)
	}
	return tools, nil
}

// loadOpenAPI reads, verifies and maps the document.
func loadOpenAPI(cfg *OpenAPI) (map[string]*openapiOp, error) {
	if cfg == nil {
		return nil, errors.New("transport openapi needs openapi settings")
	}
	label := cfg.SpecFile
	var raw []byte
	if len(cfg.SpecData) > 0 {
		if len(cfg.SpecData) > maxSpecBytes {
			return nil, fmt.Errorf("inline openapi spec exceeds %d bytes", maxSpecBytes)
		}
		raw = cfg.SpecData
		if label == "" {
			label = "inline-openapi"
		}
	} else {
		file, err := os.Open(cfg.SpecFile)
		if err != nil {
			return nil, err
		}
		defer file.Close()
		var errRead error
		raw, errRead = io.ReadAll(io.LimitReader(file, maxSpecBytes+1))
		if errRead != nil {
			return nil, errRead
		}
		if len(raw) > maxSpecBytes {
			return nil, fmt.Errorf("%s exceeds %d bytes", cfg.SpecFile, maxSpecBytes)
		}
	}
	if cfg.SHA256 != "" {
		sum := sha256.Sum256(raw)
		got := hex.EncodeToString(sum[:])
		if subtle.ConstantTimeCompare([]byte(got), []byte(strings.ToLower(cfg.SHA256))) != 1 {
			return nil, fmt.Errorf("%s: sha256 %s does not match the pinned %s", label, got, cfg.SHA256)
		}
	}
	var doc map[string]any
	if err := yaml.Unmarshal(raw, &doc); err != nil {
		return nil, fmt.Errorf("%s: %w", label, err)
	}
	if v, _ := doc["openapi"].(string); !strings.HasPrefix(v, "3.") {
		return nil, fmt.Errorf("%s: only OpenAPI 3.x documents are supported", label)
	}
	spec := &openapiDoc{root: doc}
	if err := spec.indexOperations(); err != nil {
		return nil, fmt.Errorf("%s: index operations: %w", label, err)
	}
	ops := map[string]*openapiOp{}
	for _, want := range cfg.Operations {
		op, err := spec.operation(want)
		if err != nil {
			return nil, fmt.Errorf("%s: operation %q: %w", cfg.SpecFile, want.ID, err)
		}
		if ops[op.tool.Name] != nil {
			return nil, fmt.Errorf("%s: tool name %q used twice", cfg.SpecFile, op.tool.Name)
		}
		ops[op.tool.Name] = op
	}
	return ops, nil
}

// newOpenAPIServer builds the in-process MCP server for settings.
func newOpenAPIServer(ctx context.Context, settings Upstream, resolve func(context.Context, string) (string,
	error), leases *leaseTable) (*openapiServer, error) {
	ops, err := loadOpenAPI(settings.OpenAPI)
	if err != nil {
		return nil, err
	}
	base, err := url.Parse(settings.Endpoint)
	if err != nil || (base.Scheme != "https" && base.Scheme != "http") || base.Host == "" {
		return nil, fmt.Errorf("invalid base URL %q", settings.Endpoint)
	}
	if settings.Timeout <= 0 {
		settings.Timeout = int(openapiTimeout / time.Second)
	}
	client, err := newHTTPClient(ctx, settings, resolve, netguard.TransportOptions{})
	if err != nil {
		return nil, err
	}
	o := &openapiServer{ops: ops, base: base, client: client, leases: leases}
	o.server = mcp.NewServer(&mcp.Implementation{Name: "airlock-openapi", Version: "1"}, nil)
	for _, name := range slices.Sorted(maps.Keys(ops)) {
		o.server.AddTool(ops[name].tool, o.handler(ops[name]))
	}
	return o, nil
}

// GuardedDialer refuses link-local, multicast, unspecified and cloud
// metadata addresses, and loopback and private ones unless allowPrivate.
// The check runs on the resolved address being connected to.
func GuardedDialer(allowPrivate bool) func(ctx context.Context, network, addr string) (net.Conn, error) {
	return netguard.GuardedDialContext(allowPrivate)
}

// BlockedAddress reports whether the guard refuses ip.
// It is netguard.Blocked, which also covers 0.0.0.0/8 and NAT64.
func BlockedAddress(ip net.IP, allowPrivate bool) bool {
	addr, ok := netip.AddrFromSlice(ip)
	return !ok || netguard.Blocked(addr, allowPrivate)
}

// Connect opens a fresh in-memory session to the server.
func (o *openapiServer) Connect(ctx context.Context) (mcp.Connection, error) {
	client, server := mcp.NewInMemoryTransports()
	// The server session must not inherit the dialing caller's context:
	// it would carry that caller's credential into every later call.
	//nolint:contextcheck // in-memory transport connect has no parent request context
	if _, err := o.server.Connect(context.Background(), server, nil); err != nil {
		return nil, err
	}
	return client.Connect(ctx)
}

// readOnly reports whether tool may be served by a read call.
func (o *openapiServer) readOnly(tool string) bool {
	op := o.ops[tool]
	return op != nil && op.readOnly
}

// leaseTable hands a call's credential to the in-process server by an
// unguessable token in the request's _meta: the in-memory transport does
// not carry the caller's context, and the credential never enters a message.
type leaseTable struct{ m sync.Map }

func (t *leaseTable) put(c credential) (token string, release func()) {
	b := make([]byte, 16)
	_, _ = rand.Read(b)
	token = hex.EncodeToString(b)
	t.m.Store(token, c)
	return token, func() { t.m.Delete(token) }
}

func (t *leaseTable) get(token string) (credential, bool) {
	v, ok := t.m.Load(token)
	if !ok {
		return credential{}, false
	}
	c, ok := v.(credential)
	return c, ok
}

// withOpenAPILease moves the call's credential from ctx into params.
func (s *MCP) withOpenAPILease(ctx context.Context, params *mcp.CallToolParams) func() {
	c, ok := ctx.Value(credentialKey{}).(credential)
	if !ok || s.Settings.Transport != broker.TransportOpenAPI {
		return func() {}
	}
	token, release := s.leases.put(c)
	if params.Meta == nil {
		params.Meta = mcp.Meta{}
	}
	params.Meta[leaseMetaKey] = token
	return release
}

// openapiTimeout bounds one OpenAPI request when the upstream sets none.
const openapiTimeout = 30 * time.Second

// openAPI caches the server after its credentials and transport are ready.
func (s *MCP) openAPI(ctx context.Context) (*openapiServer, error) {
	s.openapiMu.Lock()
	defer s.openapiMu.Unlock()
	if s.openapiSrv != nil {
		return s.openapiSrv, nil
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	srv, err := newOpenAPIServer(ctx, s.Settings, s.ResolveCredential, &s.leases)
	if err != nil {
		return nil, err
	}
	s.openapiSrv = srv
	s.openapiClient.Store(srv.client)
	return srv, nil
}

// openAPIReadGuard refuses a read call to an operation not declared
// read-only: an exposure rule cannot turn a POST into a read.
func (s *MCP) openAPIReadGuard(ctx context.Context, call *broker.Call) error {
	if s.Settings.Transport != broker.TransportOpenAPI || call.Kind == broker.KindResource || call.Kind == broker.KindPrompt {
		return nil
	}
	srv, err := s.openAPI(ctx)
	if err != nil {
		return err
	}
	if srv.readOnly(call.Binding.Downstream) {
		return nil
	}
	return &broker.Rejection{
		Outcome: broker.OutcomeRejected,
		Reason:  "openapi_not_read_only",
		Message: "this OpenAPI operation is not declared readOnly; expose it with access: write",
	}
}
