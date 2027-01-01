// Copyright © by Jeff Foley 2017-2026. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
// SPDX-License-Identifier: Apache-2.0

package graph

import (
	"encoding"
	"encoding/json"
	"reflect"
	"strconv"
	"strings"
	"sync"
)

// ContentString returns the first non-empty string or number content field.
// The lenses ask it several times of each of the thousands of assets they go
// through, so the fields of a stored asset are read as they are. Content of
// any other form is read through its JSON.
func ContentString(a Asset, keys ...string) string {
	v := reflect.ValueOf(a.Content)
	for v.Kind() == reflect.Pointer && !v.IsNil() {
		v = v.Elem()
	}
	if v.Kind() != reflect.Struct {
		return jsonString(a.Content, keys)
	}

	fields := jsonFields(v.Type())
	if fields == nil {
		return jsonString(a.Content, keys)
	}
	for _, key := range keys {
		f, ok := fields[key]
		if !ok {
			continue
		}
		if !f.plain {
			return jsonString(a.Content, keys)
		}
		if s := fieldString(v.Field(f.at)); s != "" {
			return s
		}
	}
	return ""
}

// fieldString is a plain field as its JSON string or number, empty when it
// is empty, zero, or neither.
func fieldString(f reflect.Value) string {
	switch {
	case f.Kind() == reflect.String:
		return f.String()
	case f.CanInt() && f.Int() != 0:
		return strconv.FormatInt(f.Int(), 10)
	case f.CanUint() && f.Uint() != 0:
		return strconv.FormatUint(f.Uint(), 10)
	}
	return ""
}

// contentField is where a struct keeps a JSON field, and whether it is
// written as the field stands: text, a whole number, or what is neither.
type contentField struct {
	at    int
	plain bool
}

// contentFields keeps jsonFields by type.
var contentFields sync.Map

// jsonFields maps the JSON names of a struct's fields to their places, or is
// nil when the type writes its own JSON or embeds another.
func jsonFields(t reflect.Type) map[string]contentField {
	if kept, ok := contentFields.Load(t); ok {
		return kept.(map[string]contentField)
	}

	fields := map[string]contentField{}
	if writesItself(t) {
		fields = nil
	}
	for i := 0; i < t.NumField() && fields != nil; i++ {
		f := t.Field(i)
		name, options, _ := strings.Cut(f.Tag.Get("json"), ",")
		switch {
		case f.Anonymous || strings.Contains(options, "string"):
			fields = nil
		case !f.IsExported() || name == "-":
		case name == "":
			fields[f.Name] = contentField{at: i, plain: plainField(f.Type)}
		default:
			fields[name] = contentField{at: i, plain: plainField(f.Type)}
		}
	}
	contentFields.Store(t, fields)
	return fields
}

func plainField(t reflect.Type) bool {
	switch t.Kind() {
	case reflect.Struct, reflect.Pointer, reflect.Interface, reflect.Float32, reflect.Float64:
		return false
	}
	return !writesItself(t)
}

// writesItself reports whether a type has its own way into JSON.
func writesItself(t reflect.Type) bool {
	for _, own := range []reflect.Type{reflect.TypeFor[json.Marshaler](), reflect.TypeFor[encoding.TextMarshaler]()} {
		if t.Implements(own) || reflect.PointerTo(t).Implements(own) {
			return true
		}
	}
	return false
}

// jsonString is ContentString for content of any form.
func jsonString(content any, keys []string) string {
	data, err := json.Marshal(content)
	if err != nil {
		return ""
	}

	var fields map[string]json.RawMessage
	if json.Unmarshal(data, &fields) != nil {
		return ""
	}
	for _, key := range keys {
		raw, ok := fields[key]
		if !ok {
			continue
		}

		var s string
		if json.Unmarshal(raw, &s) == nil && s != "" {
			return s
		}

		var n json.Number
		if json.Unmarshal(raw, &n) == nil && n != "" && n != "0" {
			return n.String()
		}
	}

	return ""
}
