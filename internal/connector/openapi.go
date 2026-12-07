package connector

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json/v2"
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
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/kochabx/airlock/internal/broker"
	"github.com/kochabx/airlock/internal/broker/netguard"

	"github.com/modelcontextprotocol/go-sdk/jsonrpc"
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
// or private ones unless allowPrivateNetwork is set), checked on the address
// actually connected to so DNS rebinding cannot get around it.

// OpenAPI configures transport openapi.
type OpenAPI struct {
	SpecFile string
	// SHA256 pins the document; a different file is refused.
	SHA256              string
	AllowPrivateNetwork bool
	Operations          []OpenAPIOperation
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
	ErrBlockedAddress = errors.New("address blocked by the openapi network guard")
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
	file, err := os.Open(cfg.SpecFile)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	raw, err := io.ReadAll(io.LimitReader(file, maxSpecBytes+1))
	if err != nil {
		return nil, err
	}
	if len(raw) > maxSpecBytes {
		return nil, fmt.Errorf("%s exceeds %d bytes", cfg.SpecFile, maxSpecBytes)
	}
	if cfg.SHA256 != "" {
		sum := sha256.Sum256(raw)
		got := hex.EncodeToString(sum[:])
		if subtle.ConstantTimeCompare([]byte(got), []byte(strings.ToLower(cfg.SHA256))) != 1 {
			return nil, fmt.Errorf("%s: sha256 %s does not match the pinned %s", cfg.SpecFile, got, cfg.SHA256)
		}
	}
	var doc map[string]any
	if err := yaml.Unmarshal(raw, &doc); err != nil {
		return nil, fmt.Errorf("%s: %w", cfg.SpecFile, err)
	}
	if v, _ := doc["openapi"].(string); !strings.HasPrefix(v, "3.") {
		return nil, fmt.Errorf("%s: only OpenAPI 3.x documents are supported", cfg.SpecFile)
	}
	spec := &openapiDoc{root: doc}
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

type openapiDoc struct{ root map[string]any }

// find locates the configured operation in the document.
func (d *openapiDoc) find(id string) (method, path string, item, op map[string]any, err error) {
	paths, _ := d.root["paths"].(map[string]any)
	if m, p, ok := strings.Cut(id, " "); ok {
		method, path = strings.ToLower(m), p
		item, _ = paths[path].(map[string]any)
		if item, err = d.deref(item); err != nil {
			return "", "", nil, nil, err
		}
		op, _ = item[method].(map[string]any)
		if op == nil {
			return "", "", nil, nil, errors.New("not in the document")
		}
		return method, path, item, op, nil
	}
	for _, p := range slices.Sorted(maps.Keys(paths)) {
		candidate, _ := paths[p].(map[string]any)
		if candidate, err = d.deref(candidate); err != nil {
			return "", "", nil, nil, err
		}
		for _, m := range httpMethods {
			o, _ := candidate[m].(map[string]any)
			if o != nil && o["operationId"] == id {
				if op != nil {
					return "", "", nil, nil, errors.New("operationId is not unique")
				}
				method, path, item, op = m, p, candidate, o
			}
		}
	}
	if op == nil {
		return "", "", nil, nil, errors.New("not in the document")
	}
	return method, path, item, op, nil
}

func (d *openapiDoc) operation(want OpenAPIOperation) (*openapiOp, error) {
	method, path, item, op, err := d.find(want.ID)
	if err != nil {
		return nil, err
	}
	upper := strings.ToUpper(method)
	if want.ReadOnly && upper != http.MethodGet && upper != http.MethodHead {
		return nil, fmt.Errorf("%s cannot be read-only; only GET and HEAD can", upper)
	}
	name := want.Name
	if name == "" {
		name, _ = op["operationId"].(string)
	}
	if !toolNamePattern.MatchString(name) {
		return nil, fmt.Errorf("tool name %q is invalid; set name: to [A-Za-z0-9_.-]{1,64}", name)
	}
	out := &openapiOp{method: upper, path: path, readOnly: want.ReadOnly}
	properties := map[string]any{}
	required := []string{}
	if err := d.compileParameters(item, op, path, out, properties, &required); err != nil {
		return nil, err
	}
	if err := d.compileRequestBody(op, out, properties, &required); err != nil {
		return nil, err
	}
	input := map[string]any{"type": "object", "properties": properties, "additionalProperties": false}
	if len(required) > 0 {
		input["required"] = required
	}
	summary, _ := op["summary"].(string)
	description, _ := op["description"].(string)
	text := strings.TrimSpace(upper + " " + path + "\n\n" + strings.TrimSpace(summary+"\n\n"+description))
	annotations := &mcp.ToolAnnotations{ReadOnlyHint: want.ReadOnly}
	if !want.ReadOnly {
		destructive := upper == http.MethodDelete
		annotations.DestructiveHint = &destructive
	}
	annotations.IdempotentHint = upper != http.MethodPost && upper != http.MethodPatch
	open := false
	annotations.OpenWorldHint = &open
	out.tool = &mcp.Tool{Name: name, Description: text, InputSchema: input, Annotations: annotations}
	return out, nil
}

func (d *openapiDoc) compileParameters(
	item, op map[string]any,
	path string,
	out *openapiOp,
	properties map[string]any,
	required *[]string,
) error {
	// Operation parameters override path-item ones with the same name and location.
	declared := map[string]map[string]any{}
	var order []string
	for _, holder := range []map[string]any{item, op} {
		list, _ := holder["parameters"].([]any)
		for _, raw := range list {
			p, err := d.resolve(raw, 0)
			if err != nil {
				return err
			}
			param, _ := p.(map[string]any)
			pname, _ := param["name"].(string)
			in, _ := param["in"].(string)
			key := in + "\x00" + pname
			if _, seen := declared[key]; !seen {
				order = append(order, key)
			}
			declared[key] = param
		}
	}
	for _, key := range order {
		if err := compileParameter(declared[key], out, properties, required); err != nil {
			return err
		}
	}
	for _, segment := range pathParamPattern.FindAllStringSubmatch(path, -1) {
		if !slices.ContainsFunc(out.params, func(p openapiParam) bool { return p.in == "path" && p.name == segment[1] }) {
			return fmt.Errorf("path parameter %s is not declared", segment[1])
		}
	}
	return nil
}

func compileParameter(param map[string]any, out *openapiOp, properties map[string]any, required *[]string) error {
	pname, _ := param["name"].(string)
	in, _ := param["in"].(string)
	switch in {
	case "path", "query":
	case "header":
		if slices.ContainsFunc(reservedHeaders, func(h string) bool { return strings.EqualFold(h, pname) }) {
			return fmt.Errorf("header parameter %s is reserved", pname)
		}
	default:
		return fmt.Errorf("parameter %s: location %q is not supported", pname, in)
	}
	if pname == "" || pname == "body" || properties[pname] != nil {
		return fmt.Errorf("parameter name %q is empty, reserved or used twice", pname)
	}
	schema, _ := param["schema"].(map[string]any)
	if schema == nil {
		return fmt.Errorf("parameter %s needs a schema (content is not supported)", pname)
	}
	schema = closeSchema(schema)
	if desc, ok := param["description"].(string); ok && schema["description"] == nil {
		schema["description"] = desc
	}
	properties[pname] = schema
	isArray := schema["type"] == "array"
	if isArray && in != "query" {
		return fmt.Errorf("parameter %s: arrays are supported in the query only", pname)
	}
	if typ, _ := schema["type"].(string); typ == "object" {
		return fmt.Errorf("parameter %s: object parameters are not supported", pname)
	}
	if req, _ := param["required"].(bool); req || in == "path" {
		*required = append(*required, pname)
	}
	out.params = append(out.params, openapiParam{name: pname, in: in, array: isArray})
	return nil
}

func (d *openapiDoc) compileRequestBody(op map[string]any, out *openapiOp, properties map[string]any, required *[]string) error {
	rawBody, ok := op["requestBody"]
	if !ok {
		return nil
	}
	b, err := d.resolve(rawBody, 0)
	if err != nil {
		return err
	}
	body, _ := b.(map[string]any)
	content, _ := body["content"].(map[string]any)
	var schema map[string]any
	for _, media := range slices.Sorted(maps.Keys(content)) {
		base, _, _ := strings.Cut(media, ";")
		if base == "application/json" || strings.HasSuffix(base, "+json") {
			m, _ := content[media].(map[string]any)
			schema, _ = m["schema"].(map[string]any)
			if schema == nil {
				schema = map[string]any{}
			}
			break
		}
	}
	if schema == nil {
		return errors.New("only JSON request bodies are supported")
	}
	schema = closeSchema(schema)
	if desc, ok := body["description"].(string); ok && schema["description"] == nil {
		schema["description"] = desc
	}
	properties["body"] = schema
	if req, _ := body["required"].(bool); req {
		*required = append(*required, "body")
	}
	out.body = true
	return nil
}

// deref follows a $ref on a path item.
func (d *openapiDoc) deref(item map[string]any) (map[string]any, error) {
	if item == nil {
		return nil, nil
	}
	v, err := d.resolve(item, 0)
	if err != nil {
		return nil, err
	}
	out, _ := v.(map[string]any)
	return out, nil
}

// resolve returns a copy of v with every local $ref inlined. Remote
// references are refused: the pinned document must be self-contained.
func (d *openapiDoc) resolve(v any, depth int) (any, error) {
	if depth > maxRefDepth {
		return nil, errors.New("$ref nesting too deep or cyclic")
	}
	switch v := v.(type) {
	case map[string]any:
		if ref, ok := v["$ref"].(string); ok {
			target, err := d.pointer(ref)
			if err != nil {
				return nil, err
			}
			return d.resolve(target, depth+1)
		}
		out := make(map[string]any, len(v))
		for k, child := range v {
			r, err := d.resolve(child, depth+1)
			if err != nil {
				return nil, err
			}
			out[k] = r
		}
		return out, nil
	case []any:
		out := make([]any, len(v))
		for i, child := range v {
			r, err := d.resolve(child, depth+1)
			if err != nil {
				return nil, err
			}
			out[i] = r
		}
		return out, nil
	}
	return v, nil
}

func (d *openapiDoc) pointer(ref string) (any, error) {
	if !strings.HasPrefix(ref, "#/") {
		return nil, fmt.Errorf("$ref %s: only references within the document are supported", ref)
	}
	var cur any = d.root
	for part := range strings.SplitSeq(ref[2:], "/") {
		part = strings.ReplaceAll(strings.ReplaceAll(part, "~1", "/"), "~0", "~")
		m, ok := cur.(map[string]any)
		if !ok || m[part] == nil {
			return nil, fmt.Errorf("$ref %s does not resolve", ref)
		}
		cur = m[part]
	}
	return cur, nil
}

// openapiOnly are OpenAPI schema keywords JSON Schema does not know.
var openapiOnly = []string{"nullable", "discriminator", "xml", "externalDocs", "example", "readOnly", "writeOnly", "deprecated"}

// closeSchema turns an OpenAPI schema into a JSON Schema in which every
// object that lists its properties admits no others, unless it says so.
func closeSchema(s map[string]any) map[string]any {
	out := make(map[string]any, len(s))
	for k, v := range s {
		if !slices.Contains(openapiOnly, k) {
			out[k] = v
		}
	}
	if nullable, _ := s["nullable"].(bool); nullable {
		if typ, ok := s["type"].(string); ok {
			out["type"] = []any{typ, "null"}
		}
	}
	if props, ok := s["properties"].(map[string]any); ok {
		closed := make(map[string]any, len(props))
		for name, p := range props {
			if m, ok := p.(map[string]any); ok {
				closed[name] = closeSchema(m)
			} else {
				closed[name] = p
			}
		}
		out["properties"] = closed
		if _, set := s["additionalProperties"]; !set {
			out["additionalProperties"] = false
		}
	}
	for _, key := range []string{"items", "not"} {
		if m, ok := s[key].(map[string]any); ok {
			out[key] = closeSchema(m)
		}
	}
	if m, ok := s["additionalProperties"].(map[string]any); ok {
		out["additionalProperties"] = closeSchema(m)
	}
	for _, key := range []string{"allOf", "anyOf", "oneOf"} {
		if list, ok := s[key].([]any); ok {
			closed := make([]any, len(list))
			for i, item := range list {
				if m, ok := item.(map[string]any); ok {
					// Composed parts are open: closing each would reject the
					// properties the other parts declare.
					m = closeSchema(m)
					if _, set := item.(map[string]any)["additionalProperties"]; !set {
						delete(m, "additionalProperties")
					}
					closed[i] = m
				} else {
					closed[i] = item
				}
			}
			out[key] = closed
		}
	}
	return out
}

// newOpenAPIServer builds the in-process MCP server for settings.
func newOpenAPIServer(settings Upstream, provider SecretProvider, leases *leaseTable) (*openapiServer, error) {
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
	client, err := HTTPClient(settings, provider)
	if err != nil {
		return nil, err
	}
	h := client.Transport.(headerTransport)
	h.next.Proxy = nil // the guard must see the address actually dialed
	h.next.DialContext = GuardedDialer(settings.OpenAPI.AllowPrivateNetwork)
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
	d := &net.Dialer{Timeout: 10 * time.Second, KeepAlive: 30 * time.Second}
	d.Control = func(_, address string, _ syscall.RawConn) error {
		host, _, err := net.SplitHostPort(address)
		if err != nil {
			return err
		}
		if BlockedAddress(net.ParseIP(host), allowPrivate) {
			return fmt.Errorf("%w: %s", ErrBlockedAddress, host)
		}
		return nil
	}
	return d.DialContext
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

func toolError(format string, args ...any) *mcp.CallToolResult {
	return &mcp.CallToolResult{IsError: true, Content: []mcp.Content{&mcp.TextContent{Text: fmt.Sprintf(format, args...)}}}
}

// handler performs one operation. A malformed call is a tool error the
// caller can correct; a failure to reach the API or a 5xx is a transport
// error that counts against the circuit breaker.
func (o *openapiServer) handler(op *openapiOp) mcp.ToolHandler {
	return func(ctx context.Context, req *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		args := map[string]any{}
		if len(req.Params.Arguments) > 0 {
			if err := json.Unmarshal(req.Params.Arguments, &args); err != nil {
				return toolError("arguments must be a JSON object"), nil
			}
		}
		target, header, body, msg := o.request(op, args)
		if msg != "" {
			return toolError("%s", msg), nil
		}
		var reader io.Reader
		if body != nil {
			reader = bytes.NewReader(body)
		}
		httpReq, err := http.NewRequestWithContext(ctx, op.method, target.String(), reader)
		if err != nil {
			return toolError("invalid request: %v", err), nil
		}
		httpReq.Header = header
		// Only this call's own lease may authenticate it.
		httpReq = httpReq.WithContext(context.WithValue(ctx, credentialKey{}, nil))
		if token, _ := req.Params.Meta[leaseMetaKey].(string); token != "" {
			if c, ok := o.leases.get(token); ok {
				httpReq = httpReq.WithContext(context.WithValue(ctx, credentialKey{}, c))
			}
		}
		resp, err := o.client.Do(httpReq)
		if err != nil {
			return nil, &jsonrpc.Error{Code: jsonRPCTransportRejected, Message: "openapi request failed: " + err.Error()}
		}
		defer resp.Body.Close()
		data, err := io.ReadAll(resp.Body)
		if errors.Is(err, ErrResponseTooLarge) {
			return toolError("response exceeds maxResponseBytes"), nil
		}
		if err != nil {
			return nil, &jsonrpc.Error{Code: jsonRPCTransportRejected, Message: "openapi response failed: " + err.Error()}
		}
		switch {
		case resp.StatusCode >= 500:
			return nil, &jsonrpc.Error{Code: jsonRPCTransportRejected, Message: "openapi upstream answered " + resp.Status}
		case resp.StatusCode >= 300 && resp.StatusCode < 400:
			return toolError("HTTP %d: redirects are not followed", resp.StatusCode), nil
		case resp.StatusCode >= 400:
			return toolError("HTTP %d: %s", resp.StatusCode, excerpt(data)), nil
		}
		result := &mcp.CallToolResult{Content: []mcp.Content{&mcp.TextContent{Text: string(data)}}}
		if op.method == http.MethodHead || len(data) == 0 {
			result.Content = []mcp.Content{&mcp.TextContent{Text: "HTTP " + strconv.Itoa(resp.StatusCode)}}
		}
		var structured map[string]any
		if json.Unmarshal(data, &structured) == nil {
			result.StructuredContent = structured
		}
		return result, nil
	}
}

func excerpt(data []byte) string {
	if len(data) > maxErrorExcerpt {
		data = data[:maxErrorExcerpt]
	}
	return strings.ToValidUTF8(string(data), "")
}

// request builds the URL, headers and body from args, or explains what is
// wrong with them.
func (o *openapiServer) request(op *openapiOp, args map[string]any) (*url.URL, http.Header, []byte, string) {
	known := map[string]bool{}
	path := op.path
	query := url.Values{}
	header := http.Header{}
	header.Set("Accept", "application/json")
	for _, p := range op.params {
		known[p.name] = true
		value, ok := args[p.name]
		if !ok || value == nil {
			if p.in == "path" {
				return nil, nil, nil, "missing path parameter " + p.name
			}
			continue
		}
		var values []string
		if list, isList := value.([]any); isList && p.array {
			for _, item := range list {
				s, ok := scalar(item)
				if !ok {
					return nil, nil, nil, "parameter " + p.name + " must hold scalars"
				}
				values = append(values, s)
			}
		} else {
			s, ok := scalar(value)
			if !ok {
				return nil, nil, nil, "parameter " + p.name + " must be a string, number or boolean"
			}
			values = []string{s}
		}
		switch p.in {
		case "path":
			s := values[0]
			if s == "" || s == "." || s == ".." {
				return nil, nil, nil, "path parameter " + p.name + " is empty or a dot segment"
			}
			path = strings.ReplaceAll(path, "{"+p.name+"}", url.PathEscape(s))
		case "query":
			query[p.name] = values
		case "header":
			if strings.ContainsAny(values[0], "\r\n") {
				return nil, nil, nil, "header parameter " + p.name + " contains a line break"
			}
			header.Set(p.name, values[0])
		}
	}
	var body []byte
	if op.body {
		known["body"] = true
		if v, ok := args["body"]; ok {
			var err error
			if body, err = json.Marshal(v); err != nil {
				return nil, nil, nil, "body is not JSON"
			}
			header.Set("Content-Type", "application/json")
		}
	}
	for name := range args {
		if !known[name] {
			return nil, nil, nil, "unknown argument " + name
		}
	}
	target := *o.base
	target.RawPath = strings.TrimSuffix(o.base.EscapedPath(), "/") + path
	unescaped, err := url.PathUnescape(target.RawPath)
	if err != nil {
		return nil, nil, nil, "invalid path"
	}
	target.Path = unescaped
	target.RawQuery = query.Encode()
	target.Fragment = ""
	return &target, header, body, ""
}

func scalar(v any) (string, bool) {
	switch v := v.(type) {
	case string:
		return v, true
	case bool:
		return strconv.FormatBool(v), true
	case float64:
		return strconv.FormatFloat(v, 'f', -1, 64), true
	case int64:
		return strconv.FormatInt(v, 10), true
	}
	return "", false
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

// openAPI returns the upstream's in-process server, built once.
func (s *MCP) openAPI() (*openapiServer, error) {
	s.openapiOnce.Do(func() {
		s.openapiSrv, s.openapiErr = newOpenAPIServer(s.Settings, s.Secrets, &s.leases)
		if s.openapiSrv != nil {
			s.openapiClient.Store(s.openapiSrv.client)
		}
	})
	return s.openapiSrv, s.openapiErr
}

// openAPIReadGuard refuses a read call to an operation not declared
// read-only: an exposure rule cannot turn a POST into a read.
func (s *MCP) openAPIReadGuard(call *broker.Call) error {
	if s.Settings.Transport != broker.TransportOpenAPI || call.Kind == broker.KindResource || call.Kind == broker.KindPrompt {
		return nil
	}
	srv, err := s.openAPI()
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
