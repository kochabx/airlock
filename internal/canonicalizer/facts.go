package canonicalizer

import (
	"fmt"
	"reflect"
	"strings"
	"sync"
)

// toMap converts parsed facts to the JSON-shaped value policy reads
// (map[string]any, []any, string, bool, float64, nil), exactly as a JSON
// round trip would, without encoding: struct fields by their json name
// (omitempty honored), nil slices and maps as empty ones.
func toMap(value any) (map[string]any, error) {
	out, err := jsonValue(reflect.ValueOf(value))
	if err != nil {
		return nil, err
	}
	m, ok := out.(map[string]any)
	if !ok {
		return nil, fmt.Errorf("facts of type %T are not an object", value)
	}
	return m, nil
}

type jsonField struct {
	index     int
	name      string
	omitEmpty bool
}

var fieldCache sync.Map // reflect.Type -> []jsonField

func fieldsOf(t reflect.Type) []jsonField {
	if cached, ok := fieldCache.Load(t); ok {
		return cached.([]jsonField)
	}
	var fields []jsonField
	for i := range t.NumField() {
		f := t.Field(i)
		if !f.IsExported() {
			continue
		}
		name, opts, _ := strings.Cut(f.Tag.Get("json"), ",")
		if name == "-" && opts == "" {
			continue
		}
		if name == "" {
			name = f.Name
		}
		fields = append(fields, jsonField{index: i, name: name,
			omitEmpty: strings.Contains(","+opts+",", ",omitempty,") || strings.Contains(","+opts+",", ",omitzero,")})
	}
	fieldCache.Store(t, fields)
	return fields
}

func empty(v reflect.Value) bool {
	switch v.Kind() {
	case reflect.String, reflect.Slice, reflect.Map, reflect.Array:
		return v.Len() == 0
	case reflect.Pointer, reflect.Interface:
		return v.IsNil()
	}
	return v.IsZero()
}

func jsonValue(v reflect.Value) (any, error) {
	switch v.Kind() {
	case reflect.Invalid:
		return nil, nil
	case reflect.Pointer, reflect.Interface:
		if v.IsNil() {
			return nil, nil
		}
		return jsonValue(v.Elem())
	case reflect.Struct:
		fields := fieldsOf(v.Type())
		out := make(map[string]any, len(fields))
		for _, f := range fields {
			field := v.Field(f.index)
			if f.omitEmpty && empty(field) {
				continue
			}
			value, err := jsonValue(field)
			if err != nil {
				return nil, err
			}
			out[f.name] = value
		}
		return out, nil
	case reflect.Map:
		if v.Type().Key().Kind() != reflect.String {
			return nil, fmt.Errorf("facts map key %s is not a string", v.Type().Key())
		}
		out := make(map[string]any, v.Len())
		for iter := v.MapRange(); iter.Next(); {
			value, err := jsonValue(iter.Value())
			if err != nil {
				return nil, err
			}
			out[iter.Key().String()] = value
		}
		return out, nil
	case reflect.Slice, reflect.Array:
		out := make([]any, v.Len())
		for i := range v.Len() {
			value, err := jsonValue(v.Index(i))
			if err != nil {
				return nil, err
			}
			out[i] = value
		}
		return out, nil
	case reflect.String:
		return v.String(), nil
	case reflect.Bool:
		return v.Bool(), nil
	case reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64:
		return float64(v.Int()), nil
	case reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64:
		return float64(v.Uint()), nil
	case reflect.Float32, reflect.Float64:
		return v.Float(), nil
	}
	return nil, fmt.Errorf("facts value of kind %s cannot be policy input", v.Kind())
}
