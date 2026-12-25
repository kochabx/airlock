package connector

import (
	"errors"
	"fmt"
	"maps"
	"net/http"
	"slices"
	"strings"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

type operationLocation struct {
	method, path    string
	item, operation map[string]any
}

type openapiDoc struct {
	root           map[string]any
	opByID         map[string][]operationLocation
	opByMethodPath map[string]operationLocation
}

func (d *openapiDoc) indexOperations() error {
	d.opByID = map[string][]operationLocation{}
	d.opByMethodPath = map[string]operationLocation{}
	paths, _ := d.root["paths"].(map[string]any)
	for _, path := range slices.Sorted(maps.Keys(paths)) {
		item, _ := paths[path].(map[string]any)
		item, err := d.deref(item)
		if err != nil {
			return err
		}
		for _, method := range httpMethods {
			op, _ := item[method].(map[string]any)
			if op == nil {
				continue
			}
			loc := operationLocation{method, path, item, op}
			d.opByMethodPath[method+" "+path] = loc
			if id, ok := op["operationId"].(string); ok && id != "" {
				d.opByID[id] = append(d.opByID[id], loc)
			}
		}
	}
	return nil
}

func (d *openapiDoc) find(id string) (string, string, map[string]any, map[string]any, error) {
	var loc operationLocation
	if m, p, ok := strings.Cut(id, " "); ok {
		loc = d.opByMethodPath[strings.ToLower(m)+" "+p]
	} else {
		found := d.opByID[id]
		if len(found) > 1 {
			return "", "", nil, nil, errors.New("operationId is not unique")
		}
		if len(found) == 1 {
			loc = found[0]
		}
	}
	if loc.operation == nil {
		return "", "", nil, nil, errors.New("not in the document")
	}
	return loc.method, loc.path, loc.item, loc.operation, nil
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
