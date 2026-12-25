package connector

import (
	"bytes"
	"context"
	"encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"

	"github.com/modelcontextprotocol/go-sdk/jsonrpc"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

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
