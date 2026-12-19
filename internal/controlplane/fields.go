package controlplane

import (
	"reflect"
	"strings"
	"sync"
)

type ReloadMode string

const (
	Hot     ReloadMode = "hot"
	Restart ReloadMode = "restart"
)

// FieldMeta describes a JSON field. Wildcards represent container elements.
type FieldMeta struct {
	Path     string     `json:"path"`
	Reload   ReloadMode `json:"reload"`
	DB       bool       `json:"db"`
	Security bool       `json:"security"`
}

type configField struct {
	FieldMeta
	auditPath string
	index     int
	children  []*configField
	element   *configField
}

var configFields = sync.OnceValue(func() *configField {
	return describeType(reflect.TypeFor[Config](), FieldMeta{Reload: Restart}, "")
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
			if name == "" {
				name = f.Name
			}
			inherited.Path = joinField(meta.Path, name)
			if hasReload {
				inherited.Reload = ReloadMode(reload)
				if inherited.Reload != Hot && inherited.Reload != Restart {
					panic("invalid reload tag on " + inherited.Path)
				}
			}
			if hasSource {
				if source != "db" {
					panic("invalid source tag on " + inherited.Path)
				}
				inherited.DB = true
			}
			if hasAudit {
				if audit != "security" {
					panic("invalid audit tag on " + inherited.Path)
				}
				path = inherited.Path
			}
			inherited.Security = hasAudit
			child := describeType(f.Type, inherited, path)
			child.index = i
			n.children = append(n.children, child)
		}
	case t.Kind() == reflect.Map || t.Kind() == reflect.Slice || t.Kind() == reflect.Array:
		meta.Path = joinField(meta.Path, "*")
		meta.Security = false
		n.element = describeType(t.Elem(), meta, auditPath)
	}
	return n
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
