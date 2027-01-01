package schema

import (
	"reflect"
	"strings"
)

// Field is one row of the human-readable view of a schema.
type Field struct {
	Path        string `json:"path"`
	Type        string `json:"type"`
	Required    bool   `json:"required"`
	Description string `json:"description,omitempty"`
}

// Fields flattens a schema into rows: nested objects appear as
// "attributes.launcher.pin_kind", arrays of objects as "evidence[].basis".
func Fields(d Doc) []Field {
	var out []Field
	walkFields(d.Type, "", &out, map[reflect.Type]bool{})
	return out
}

func walkFields(t reflect.Type, prefix string, out *[]Field, seen map[reflect.Type]bool) {
	if seen[t] {
		return
	}
	seen[t] = true
	defer delete(seen, t)
	for i := 0; i < t.NumField(); i++ {
		f := t.Field(i)
		tag := f.Tag.Get("json")
		if !f.IsExported() || tag == "-" {
			continue
		}
		name, opts, _ := strings.Cut(tag, ",")
		path := prefix + name
		ft := f.Type
		if ft.Kind() == reflect.Pointer {
			ft = ft.Elem()
		}
		desc := f.Tag.Get("doc")
		if vals := enumOf(ft); vals != nil {
			desc = strings.TrimSpace(desc + " Values: " + strings.Join(vals, ", ") + ".")
		}
		*out = append(*out, Field{Path: path, Type: typeName(ft), Required: !strings.Contains(opts, "omitempty") && !strings.Contains(opts, "omitzero"), Description: desc})
		switch {
		case ft.Kind() == reflect.Struct && ft != timeType:
			walkFields(ft, path+".", out, seen)
		case ft.Kind() == reflect.Slice && ft.Elem().Kind() == reflect.Struct && ft != rawType:
			walkFields(ft.Elem(), path+"[].", out, seen)
		}
	}
}

func enumOf(t reflect.Type) []string {
	if t.Kind() == reflect.Slice {
		t = t.Elem()
	}
	return enums[t]
}

func typeName(t reflect.Type) string {
	if _, ok := enums[t]; ok {
		return "enum"
	}
	switch {
	case t == timeType:
		return "timestamp"
	case t == rawType:
		return "json"
	}
	switch t.Kind() {
	case reflect.String:
		return "string"
	case reflect.Bool:
		return "bool"
	case reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64, reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64:
		return "integer"
	case reflect.Float32, reflect.Float64:
		return "number"
	case reflect.Slice:
		if t.Elem().Kind() == reflect.Struct {
			return "list of objects"
		}
		return "list of " + typeName(t.Elem())
	case reflect.Map:
		return "map"
	case reflect.Struct:
		return "object"
	}
	return t.String()
}
