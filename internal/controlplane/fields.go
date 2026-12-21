package controlplane

import (
	"reflect"
	"strings"
	"sync"

	brokercp "github.com/kochabx/airlock/internal/broker/controlplane"
)

// FieldMeta describes a JSON field. Wildcards represent container elements.
type FieldMeta struct {
	Path     string `json:"path"`
	Hot      bool   `json:"hot"`
	DB       bool   `json:"db"`
	Security bool   `json:"security"`
}

type configField struct {
	FieldMeta
	auditPath        string
	indexPath        []int
	envKey, envAlias string
	envMatchers      []string
	children         []*configField
	element          *configField
}

var configFields = sync.OnceValue(func() *configField {
	root := describeType(reflect.TypeFor[Config](), FieldMeta{}, "")
	root.describeEnv("AIRLOCK")
	return root
})

func describeType(t reflect.Type, meta FieldMeta, auditPath string) *configField {
	n := &configField{FieldMeta: meta, auditPath: auditPath}
	for t.Kind() == reflect.Pointer {
		t = t.Elem()
	}
	switch {
	case t == secretType:
	case t.Kind() == reflect.Struct:
		for i := range t.NumField() {
			f := t.Field(i)
			if !f.IsExported() {
				continue
			}
			name, _, _ := strings.Cut(f.Tag.Get("json"), ",")
			inherited := meta
			path := auditPath
			reload, hasReload := f.Tag.Lookup("reload")
			source, hasSource := f.Tag.Lookup("source")
			audit, hasAudit := f.Tag.Lookup("audit")
			if name == "-" {
				if hasReload || hasSource || hasAudit {
					panic("reload tags on hidden field " + f.Name)
				}
				continue
			}
			embeddedType := f.Type
			if embeddedType.Kind() == reflect.Pointer {
				embeddedType = embeddedType.Elem()
			}
			inline := f.Anonymous && name == "" && embeddedType.Kind() == reflect.Struct
			if !inline {
				if name == "" {
					name = f.Name
				}
				inherited.Path = joinField(meta.Path, name)
			}
			inherited, path = fieldTags(inherited, path, reload, source, audit, hasReload, hasSource, hasAudit)
			child := describeType(f.Type, inherited, path)
			if inline {
				for _, field := range child.children {
					field.indexPath = append([]int{i}, field.indexPath...)
					n.children = append(n.children, field)
				}
			} else {
				child.indexPath = []int{i}
				child.envAlias = f.Tag.Get("env")
				n.children = append(n.children, child)
			}
		}
	case t.Kind() == reflect.Map || t.Kind() == reflect.Slice || t.Kind() == reflect.Array:
		meta.Path = joinField(meta.Path, "*")
		meta.Security = false
		n.element = describeType(t.Elem(), meta, auditPath)
	}
	return n
}

func fieldTags(meta FieldMeta, path, reload, source, audit string, hasReload, hasSource, hasAudit bool) (FieldMeta, string) {
	if hasReload {
		if reload != "hot" {
			panic("invalid reload tag on " + meta.Path)
		}
		meta.Hot = true
	}
	if hasSource {
		if source != brokercp.SourceDB {
			panic("invalid source tag on " + meta.Path)
		}
		meta.DB = true
	}
	if hasAudit {
		if audit != "security" {
			panic("invalid audit tag on " + meta.Path)
		}
		path = meta.Path
	}
	meta.Security = hasAudit
	return meta, path
}

func joinField(path, field string) string {
	if path == "" {
		return field
	}
	return path + "." + field
}

func ConfigFields() []FieldMeta {
	var out []FieldMeta
	var walk func(*configField)
	walk = func(n *configField) {
		if n.Path != "" {
			out = append(out, n.FieldMeta)
		}
		for _, child := range n.children {
			walk(child)
		}
		if n.element != nil && len(n.element.children) > 0 {
			walk(n.element)
		}
	}
	walk(configFields())
	return out
}

func (n *configField) describeEnv(prefix string) {
	if len(n.children) == 0 {
		n.envKey = prefix
		n.envMatchers = []string{prefix}
		if n.envAlias != "" {
			n.envMatchers = append(n.envMatchers, n.envAlias)
		}
		return
	}
	for _, child := range n.children {
		child.describeEnv(prefix + "_" + camelToUpperSnake(childName(child.Path)))
		n.envMatchers = append(n.envMatchers, child.envMatchers...)
	}
}

func (n *configField) field(v reflect.Value) reflect.Value {
	for _, i := range n.indexPath {
		for v.Kind() == reflect.Pointer {
			v = v.Elem()
		}
		if !v.IsValid() {
			break
		}
		v = v.Field(i)
	}
	return v
}
