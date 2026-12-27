// Package schema generates JSON Schema draft 2020-12 documents from Go JSON types.
package schema

import (
	"encoding/json"
	"fmt"
	"reflect"
	"sort"
	"strings"
	"unicode"
)

const Draft202012 = "https://json-schema.org/draft/2020-12/schema"

// Document is represented with ordered-independent maps; encoding/json sorts keys.
type Document map[string]any

type builder struct {
	defs       map[string]any
	visited    map[reflect.Type]bool
	referenced map[string]bool
}

// Generate reflects over v and returns a complete draft 2020-12 schema.
func Generate(name, id string, v any) (Document, error) {
	if v == nil {
		return nil, fmt.Errorf("schema %q has nil type", name)
	}
	b := &builder{
		defs:       map[string]any{},
		visited:    map[reflect.Type]bool{},
		referenced: map[string]bool{},
	}
	root := b.schema(reflect.TypeOf(v))
	doc := Document{
		"$schema": Draft202012,
		"$id":     id,
		"title":   name,
	}
	for key, value := range root {
		doc[key] = value
	}
	if len(b.defs) > 0 {
		doc["$defs"] = b.defs
	}
	return doc, nil
}

func (b *builder) schema(t reflect.Type) Document {
	for t.Kind() == reflect.Pointer {
		t = t.Elem()
	}
	if t.Kind() == reflect.Interface {
		return Document{}
	}
	switch t.Kind() {
	case reflect.Struct:
		return b.structSchema(t)
	case reflect.Slice, reflect.Array:
		return Document{"type": "array", "items": b.schema(t.Elem())}
	case reflect.Map:
		return Document{"type": "object", "additionalProperties": b.schema(t.Elem())}
	case reflect.String:
		return Document{"type": "string"}
	case reflect.Bool:
		return Document{"type": "boolean"}
	case reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64:
		return Document{"type": "integer"}
	case reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64:
		return Document{"type": "integer", "minimum": 0}
	case reflect.Float32, reflect.Float64:
		return Document{"type": "number"}
	default:
		return Document{}
	}
}

func (b *builder) structSchema(t reflect.Type) Document {
	name := definitionName(t)
	if b.visited[t] {
		b.referenced[name] = true
		return Document{"$ref": "#/$defs/" + escapeRef(name)}
	}
	if t.PkgPath() != "" {
		b.visited[t] = true
		defer func() { delete(b.visited, t) }()
	}

	properties := Document{}
	required := []string{}
	for i := 0; i < t.NumField(); i++ {
		field := t.Field(i)
		if field.PkgPath != "" {
			continue
		}
		if field.Anonymous {
			embedded := field.Type
			optional := false
			for embedded.Kind() == reflect.Pointer {
				optional = true
				embedded = embedded.Elem()
			}
			if embedded.Kind() == reflect.Struct {
				embeddedSchema := b.schema(embedded)
				for key, value := range embeddedSchema["properties"].(Document) {
					properties[key] = value
				}
				if fields, ok := embeddedSchema["required"].([]string); ok && !optional {
					required = append(required, fields...)
				}
				continue
			}
		}
		name, omitEmpty, skip := jsonName(field)
		if skip {
			continue
		}
		property := b.schema(field.Type)
		applyTag(property, field.Tag.Get("jsonschema"))
		properties[name] = property
		if !omitEmpty && field.Type.Kind() != reflect.Pointer {
			required = append(required, name)
		}
	}
	sort.Strings(required)
	object := Document{"type": "object", "properties": properties, "additionalProperties": false}
	if len(required) > 0 {
		object["required"] = required
	}
	if b.referenced[name] {
		b.defs[name] = object
	}
	return object
}

func jsonName(field reflect.StructField) (name string, omitEmpty, skip bool) {
	tag := field.Tag.Get("json")
	parts := strings.Split(tag, ",")
	name = parts[0]
	if name == "-" {
		return "", false, true
	}
	if name == "" {
		name = field.Name
	}
	for _, option := range parts[1:] {
		omitEmpty = omitEmpty || option == "omitempty"
	}
	return name, omitEmpty, false
}

func applyTag(schema Document, raw string) {
	for _, entry := range strings.Split(raw, ",") {
		key, value, ok := strings.Cut(entry, "=")
		if !ok {
			continue
		}
		switch key {
		case "description":
			schema["description"] = value
		case "enum":
			values := strings.Split(value, "|")
			schema["enum"] = values
		case "format":
			schema["format"] = value
		}
	}
}

func definitionName(t reflect.Type) string {
	name := t.Name()
	if name == "" {
		name = "anonymous"
	}
	pkg := t.PkgPath()
	if slash := strings.LastIndexByte(pkg, '/'); slash >= 0 {
		pkg = pkg[slash+1:]
	}
	if pkg != "" {
		return pkg + "." + name
	}
	return name
}

func escapeRef(value string) string {
	return strings.Map(func(r rune) rune {
		if unicode.IsLetter(r) || unicode.IsDigit(r) || r == '-' || r == '_' || r == '.' {
			return r
		}
		return '_'
	}, value)
}

// Bytes returns stable, pretty-printed JSON with a trailing newline.
func Bytes(doc Document) ([]byte, error) {
	data, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		return nil, err
	}
	return append(data, '\n'), nil
}
