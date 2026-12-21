package controlplane

import (
	"fmt"
	"reflect"
	"slices"
	"strconv"
	"strings"
)

type Change struct {
	FieldMeta
	Old        any    `json:"old"`
	New        any    `json:"new"`
	AuditField string `json:"auditField,omitempty"`
	Secret     bool   `json:"secret,omitempty"`
}

func Diff(cur, next Config) []Change {
	var changes []Change
	configFields().diff(reflect.ValueOf(cur), reflect.ValueOf(next), "", &changes)
	return changes
}

func (n *configField) diff(a, b reflect.Value, path string, changes *[]Change) {
	if reflect.DeepEqual(fieldValue(a), fieldValue(b)) {
		return
	}
	add := func(a, b any) {
		meta := n.FieldMeta
		meta.Path, meta.Security = path, n.auditPath != ""
		*changes = append(*changes, Change{FieldMeta: meta, Old: a, New: b, AuditField: n.auditPath})
	}
	for a.Kind() == reflect.Pointer || b.Kind() == reflect.Pointer {
		if a.Kind() == reflect.Pointer {
			a = a.Elem()
		}
		if b.Kind() == reflect.Pointer {
			b = b.Elem()
		}
	}
	if len(n.children) > 0 {
		presenceChanged := a.IsValid() != b.IsValid()
		oldPresence, newPresence := present(a), present(b)
		if !a.IsValid() {
			a = reflect.Zero(b.Type())
		}
		if !b.IsValid() {
			b = reflect.Zero(a.Type())
		}
		before := len(*changes)
		for _, child := range n.children {
			child.diff(child.field(a), child.field(b), joinField(path, childName(child.Path)), changes)
		}
		if presenceChanged && (!n.Hot || before == len(*changes)) {
			add(oldPresence, newPresence)
		}
		return
	}
	if n.element != nil {
		if a.IsValid() && b.IsValid() && a.Len() == 0 && b.Len() == 0 {
			return
		}
		switch {
		case a.Kind() == reflect.Map || b.Kind() == reflect.Map:
			n.diffMap(a, b, path, changes)
			return
		case len(n.element.children) > 0 && (a.IsValid() || b.IsValid()):
			for i := range max(fieldLen(a), fieldLen(b)) {
				n.element.diff(indexField(a, i), indexField(b, i), joinField(path, strconv.Itoa(i)), changes)
			}
			return
		}
	}
	if a.IsValid() && a.Type() == secretType || b.IsValid() && b.Type() == secretType {
		add(Redacted, Redacted)
		(*changes)[len(*changes)-1].Secret = true
		return
	}
	add(fieldValue(a), fieldValue(b))
}

func (n *configField) diffMap(a, b reflect.Value, path string, changes *[]Change) {
	keys := map[string]reflect.Value{}
	for _, m := range []reflect.Value{a, b} {
		if m.IsValid() {
			for _, k := range m.MapKeys() {
				keys[fmt.Sprint(k.Interface())] = k
			}
		}
	}
	names := make([]string, 0, len(keys))
	for name := range keys {
		names = append(names, name)
	}
	slices.Sort(names)
	for _, name := range names {
		key := keys[name]
		n.element.diff(mapField(a, key), mapField(b, key), joinField(path, name), changes)
	}
}

func childName(path string) string {
	return path[strings.LastIndexByte(path, '.')+1:]
}

func fieldValue(v reflect.Value) any {
	if !v.IsValid() {
		return nil
	}
	return v.Interface()
}

func present(v reflect.Value) any {
	if v.IsValid() {
		return "present"
	}
	return nil
}

func mapField(v, k reflect.Value) reflect.Value {
	if !v.IsValid() {
		return v
	}
	return v.MapIndex(k)
}

func fieldLen(v reflect.Value) int {
	if !v.IsValid() {
		return 0
	}
	return v.Len()
}

func indexField(v reflect.Value, i int) reflect.Value {
	if i >= fieldLen(v) {
		return reflect.Value{}
	}
	return v.Index(i)
}

type ReloadError struct {
	RestartFields []string
	OverlayFields []string
}

func (e *ReloadError) Error() string {
	var messages []string
	if len(e.RestartFields) > 0 {
		messages = append(messages, "these settings changed and require a restart: "+strings.Join(e.RestartFields, ", "))
	}
	if len(e.OverlayFields) > 0 {
		messages = append(messages, "database overlay changed file-only settings: "+strings.Join(e.OverlayFields, ", "))
	}
	return strings.Join(messages, "; ")
}

func CheckReload(cur, next Config, fromOverlay []Change) error {
	return CheckChanges(Diff(cur, next), fromOverlay)
}

func CheckChanges(changes, fromOverlay []Change) error {
	rejection := &ReloadError{}
	for _, c := range changes {
		if !c.Hot {
			rejection.RestartFields = append(rejection.RestartFields, c.Path)
		}
	}
	for _, c := range fromOverlay {
		if !c.DB || !c.Hot {
			rejection.OverlayFields = append(rejection.OverlayFields, c.Path)
		}
	}
	if len(rejection.RestartFields)+len(rejection.OverlayFields) != 0 {
		return rejection
	}
	return nil
}

// CloneConfig detaches configuration data before handing it to an overlay.
func CloneConfig(cfg Config) Config {
	return cloneField(reflect.ValueOf(cfg)).Interface().(Config)
}

func cloneField(v reflect.Value) reflect.Value {
	switch v.Kind() {
	case reflect.Pointer:
		if !v.IsNil() {
			out := reflect.New(v.Type().Elem())
			out.Elem().Set(cloneField(v.Elem()))
			return out
		}
	case reflect.Interface:
		if !v.IsNil() {
			out := reflect.New(v.Type()).Elem()
			out.Set(cloneField(v.Elem()))
			return out
		}
	case reflect.Struct:
		out := reflect.New(v.Type()).Elem()
		out.Set(v)
		for i := range v.NumField() {
			if v.Type().Field(i).IsExported() {
				out.Field(i).Set(cloneField(v.Field(i)))
			}
		}
		return out
	case reflect.Map:
		if !v.IsNil() {
			out := reflect.MakeMapWithSize(v.Type(), v.Len())
			for it := v.MapRange(); it.Next(); {
				out.SetMapIndex(it.Key(), cloneField(it.Value()))
			}
			return out
		}
	case reflect.Slice:
		if !v.IsNil() {
			out := reflect.MakeSlice(v.Type(), v.Len(), v.Len())
			for i := range v.Len() {
				out.Index(i).Set(cloneField(v.Index(i)))
			}
			return out
		}
	case reflect.Array:
		out := reflect.New(v.Type()).Elem()
		for i := range v.Len() {
			out.Index(i).Set(cloneField(v.Index(i)))
		}
		return out
	default: // Scalar and opaque values are copied by value.
	}
	return v
}

// Direction describes a change to a default-on security switch.
func (c Change) Direction() string {
	if c.AuditField != "policy.guardrails" && c.AuditField != "approval.defaultRequireApproval" {
		return ""
	}
	before, beforeSet := c.Old.(bool)
	after, afterSet := c.New.(bool)
	before, after = before || !beforeSet, after || !afterSet
	switch {
	case before && !after:
		return "relaxed"
	case !before && after:
		return "tightened"
	default:
		return "unchanged"
	}
}
