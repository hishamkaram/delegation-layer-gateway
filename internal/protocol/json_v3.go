package protocol

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"reflect"
	"strings"
	"unicode/utf8"
)

// DecodeStrictVersion retains the frozen legacy scanner. V3 follows the
// concrete DTO schema so valid Native map keys remain data, while struct field
// names stay canonical. Opaque JSON is checked again by its typed consumer.
func DecodeStrictVersion[T any](data []byte, target *T, limit, version int) error {
	if !SupportedWireVersion(version) {
		return ErrInvalid
	}
	if version != WireVersion3 {
		return DecodeStrict(data, target, limit)
	}
	if len(data) == 0 || len(data) > limit || !utf8.Valid(data) || !validUnicodeEscapes(data) {
		return ErrInvalid
	}
	check := json.NewDecoder(bytes.NewReader(data))
	check.UseNumber()
	if checkV3Value(check, 0, reflect.TypeFor[T]()) != nil {
		return ErrInvalid
	}
	if _, err := check.Token(); !errors.Is(err, io.EOF) {
		return ErrInvalid
	}
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if decoder.Decode(target) != nil {
		return ErrInvalid
	}
	return nil
}

func jsonSchema(t reflect.Type) reflect.Type {
	for t != nil && t.Kind() == reflect.Pointer {
		t = t.Elem()
	}
	if t == reflect.TypeFor[json.RawMessage]() || t != nil && t.Kind() == reflect.Interface {
		return nil
	}
	return t
}

func checkV3Value(decoder *json.Decoder, depth int, schema reflect.Type) error {
	if depth > 24 {
		return ErrInvalid
	}
	token, err := decoder.Token()
	if err != nil {
		return ErrInvalid
	}
	delimiter, compound := token.(json.Delim)
	if !compound {
		return nil
	}
	schema = jsonSchema(schema)
	switch delimiter {
	case '{':
		if err = checkV3Object(decoder, depth, schema); err != nil {
			return err
		}
	case '[':
		if err = checkV3Array(decoder, depth, schema); err != nil {
			return err
		}
	default:
		return ErrInvalid
	}
	end, err := decoder.Token()
	if err != nil || delimiter == '{' && end != json.Delim('}') || delimiter == '[' && end != json.Delim(']') {
		return ErrInvalid
	}
	return nil
}

func checkV3Array(decoder *json.Decoder, depth int, schema reflect.Type) error {
	var element reflect.Type
	if schema != nil && (schema.Kind() == reflect.Slice || schema.Kind() == reflect.Array) {
		element = schema.Elem()
	}
	for decoder.More() {
		if err := checkV3Value(decoder, depth+1, element); err != nil {
			return err
		}
	}
	return nil
}

func checkV3Object(decoder *json.Decoder, depth int, schema reflect.Type) error {
	seen := make(map[string]bool)
	for decoder.More() {
		token, err := decoder.Token()
		if err != nil {
			return ErrInvalid
		}
		key, ok := token.(string)
		if !ok || seen[key] {
			return ErrInvalid
		}
		seen[key] = true
		if schema != nil && schema.Kind() == reflect.Struct && !fieldName(key) {
			return ErrInvalid
		}
		child := jsonChildSchema(schema, key)
		if err = checkV3Value(decoder, depth+1, child); err != nil {
			return err
		}
	}
	return nil
}

func jsonChildSchema(schema reflect.Type, key string) reflect.Type {
	if schema == nil {
		return nil
	}
	if schema.Kind() == reflect.Map {
		return schema.Elem()
	}
	if schema.Kind() != reflect.Struct {
		return nil
	}
	for i := 0; i < schema.NumField(); i++ {
		field := schema.Field(i)
		tag := strings.Split(field.Tag.Get("json"), ",")[0]
		if tag == "-" {
			continue
		}
		if tag == key {
			return field.Type
		}
		if field.Anonymous && tag == "" {
			if nested := jsonChildSchema(jsonSchema(field.Type), key); nested != nil {
				return nested
			}
		}
	}
	return nil
}
