package srereadonly

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"
)

// instanceSchema validates JSON documents against the draft 2020-12 keywords
// these published schemas actually use. An unrecognized keyword fails the
// test instead of being ignored. Patterns are compiled as RE2, which covers
// the expressions in api/schemas.
type instanceSchema struct {
	file string
	root map[string]any
	node map[string]any
}

type schemaLoader struct {
	files map[string]map[string]any
	regex map[string]*regexp.Regexp
}

func decodeJSONUseNumber(data []byte) (any, error) {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	var value any
	if err := dec.Decode(&value); err != nil {
		return nil, err
	}
	if err := dec.Decode(new(any)); !errors.Is(err, io.EOF) {
		return nil, errors.New("trailing JSON content")
	}
	return value, nil
}

func (l *schemaLoader) compile(path string) (instanceSchema, error) {
	abs, err := filepath.Abs(path)
	if err != nil {
		return instanceSchema{}, err
	}
	root, err := l.loadFile(abs)
	if err != nil {
		return instanceSchema{}, err
	}
	return instanceSchema{file: abs, root: root, node: root}, nil
}

func (l *schemaLoader) loadFile(abs string) (map[string]any, error) {
	if root, ok := l.files[abs]; ok {
		return root, nil
	}
	data, err := os.ReadFile(abs)
	if err != nil {
		return nil, err
	}
	value, err := decodeJSONUseNumber(data)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", abs, err)
	}
	root, ok := value.(map[string]any)
	if !ok {
		return nil, fmt.Errorf("%s: schema root must be an object", abs)
	}
	if l.files == nil {
		l.files = map[string]map[string]any{}
	}
	l.files[abs] = root
	return root, nil
}

func (l *schemaLoader) validate(schema instanceSchema, value any, path string) error {
	node := schema.node
	for keyword := range node {
		if !knownSchemaKeyword(keyword) {
			return fmt.Errorf("%s: unsupported schema keyword %q", schema.file, keyword)
		}
	}
	if ref, ok := node["$ref"].(string); ok {
		resolved, err := l.resolve(schema, ref)
		if err != nil {
			return err
		}
		if err := l.validate(resolved, value, path); err != nil {
			return err
		}
	}
	if rawType, ok := node["type"]; ok {
		typeName, ok := rawType.(string)
		if !ok {
			return fmt.Errorf("%s: unsupported type schema %T", path, rawType)
		}
		if err := validateType(typeName, value, path); err != nil {
			return err
		}
	}
	if raw, ok := node["const"]; ok && !jsonEqual(raw, value) {
		return fmt.Errorf("%s: const mismatch", path)
	}
	if raw, ok := node["enum"]; ok {
		options, ok := raw.([]any)
		if !ok {
			return fmt.Errorf("%s: enum must be an array", path)
		}
		matched := false
		for _, option := range options {
			if jsonEqual(option, value) {
				matched = true
				break
			}
		}
		if !matched {
			return fmt.Errorf("%s: value not in enum", path)
		}
	}
	if raw, ok := node["pattern"]; ok {
		pattern, ok := raw.(string)
		if !ok {
			return fmt.Errorf("%s: pattern must be a string", path)
		}
		text, ok := value.(string)
		if !ok {
			return fmt.Errorf("%s: pattern applies to strings", path)
		}
		re, err := l.compilePattern(pattern)
		if err != nil {
			return err
		}
		if !re.MatchString(text) {
			return fmt.Errorf("%s: pattern mismatch", path)
		}
	}
	if err := validateStringBounds(node, value, path); err != nil {
		return err
	}
	if err := validateNumericBounds(node, value, path); err != nil {
		return err
	}
	if raw, ok := node["format"]; ok {
		format, ok := raw.(string)
		if !ok || format != "date-time" {
			return fmt.Errorf("%s: unsupported format %v", path, raw)
		}
		text, ok := value.(string)
		if !ok {
			return fmt.Errorf("%s: date-time must be a string", path)
		}
		if _, err := time.Parse(time.RFC3339Nano, text); err != nil {
			return fmt.Errorf("%s: invalid date-time", path)
		}
	}
	if raw, ok := node["additionalProperties"]; ok {
		allowed, ok := raw.(bool)
		if !ok || allowed {
			return fmt.Errorf("%s: only additionalProperties false is supported", path)
		}
		object, ok := value.(map[string]any)
		if ok {
			properties, _ := node["properties"].(map[string]any)
			for key := range object {
				if _, exists := properties[key]; !exists {
					return fmt.Errorf("%s: unexpected property %s", path, key)
				}
			}
		}
	}
	if raw, ok := node["required"]; ok {
		names, ok := raw.([]any)
		if !ok {
			return fmt.Errorf("%s: required must be an array", path)
		}
		object, ok := value.(map[string]any)
		if !ok {
			return fmt.Errorf("%s: required object missing", path)
		}
		for _, name := range names {
			key, ok := name.(string)
			if !ok {
				return fmt.Errorf("%s: required entry must be a string", path)
			}
			if _, exists := object[key]; !exists {
				return fmt.Errorf("%s: missing required property %s", path, key)
			}
		}
	}
	if raw, ok := node["properties"]; ok {
		properties, ok := raw.(map[string]any)
		if !ok {
			return fmt.Errorf("%s: properties must be an object", path)
		}
		object, ok := value.(map[string]any)
		if ok {
			for key, child := range object {
				property, exists := properties[key]
				if !exists {
					continue
				}
				childSchema, ok := property.(map[string]any)
				if !ok {
					return fmt.Errorf("%s.%s: property schema must be an object", path, key)
				}
				next := path + "." + key
				if path == "" {
					next = key
				}
				if err := l.validate(instanceSchema{file: schema.file, root: schema.root, node: childSchema}, child, next); err != nil {
					return err
				}
			}
		}
	}
	if raw, ok := node["items"]; ok {
		itemSchema, ok := raw.(map[string]any)
		if !ok {
			return fmt.Errorf("%s: items schema must be an object", path)
		}
		items, ok := value.([]any)
		if ok {
			if rawMax, exists := node["maxItems"]; exists {
				maxItems, err := schemaInteger(rawMax)
				if err != nil {
					return fmt.Errorf("%s: maxItems: %w", path, err)
				}
				if int64(len(items)) > maxItems {
					return fmt.Errorf("%s: maxItems exceeded", path)
				}
			}
			if rawMin, exists := node["minItems"]; exists {
				minItems, err := schemaInteger(rawMin)
				if err != nil {
					return fmt.Errorf("%s: minItems: %w", path, err)
				}
				if int64(len(items)) < minItems {
					return fmt.Errorf("%s: minItems not met", path)
				}
			}
			if unique, _ := node["uniqueItems"].(bool); unique {
				seen := map[string]struct{}{}
				for _, item := range items {
					encoded, err := json.Marshal(item)
					if err != nil {
						return err
					}
					if _, exists := seen[string(encoded)]; exists {
						return fmt.Errorf("%s: duplicate item", path)
					}
					seen[string(encoded)] = struct{}{}
				}
			}
			for i, item := range items {
				if err := l.validate(instanceSchema{file: schema.file, root: schema.root, node: itemSchema}, item, fmt.Sprintf("%s[%d]", path, i)); err != nil {
					return err
				}
			}
		}
	} else if _, exists := node["minItems"]; exists || node["maxItems"] != nil || node["uniqueItems"] != nil {
		return fmt.Errorf("%s: array bounds without items are unsupported", path)
	}
	return nil
}

func (l *schemaLoader) resolve(schema instanceSchema, ref string) (instanceSchema, error) {
	file := schema.file
	root := schema.root
	pointer := ref
	if cut, ok := strings.CutPrefix(ref, "#"); ok {
		pointer = cut
	} else {
		filePart, fragment, _ := strings.Cut(ref, "#")
		next := filepath.Clean(filepath.Join(filepath.Dir(schema.file), filePart))
		loaded, err := l.loadFile(next)
		if err != nil {
			return instanceSchema{}, err
		}
		file = next
		root = loaded
		pointer = fragment
	}
	node := root
	if pointer != "" {
		if !strings.HasPrefix(pointer, "/") {
			return instanceSchema{}, fmt.Errorf("%s: unsupported schema ref %q", schema.file, ref)
		}
		for _, part := range strings.Split(pointer[1:], "/") {
			part = strings.NewReplacer("~1", "/", "~0", "~").Replace(part)
			child, ok := node[part].(map[string]any)
			if !ok {
				return instanceSchema{}, fmt.Errorf("%s: schema ref %q not found", schema.file, ref)
			}
			node = child
		}
	}
	return instanceSchema{file: file, root: root, node: node}, nil
}

func (l *schemaLoader) compilePattern(pattern string) (*regexp.Regexp, error) {
	if re, ok := l.regex[pattern]; ok {
		return re, nil
	}
	re, err := regexp.Compile(pattern)
	if err != nil {
		return nil, err
	}
	if l.regex == nil {
		l.regex = map[string]*regexp.Regexp{}
	}
	l.regex[pattern] = re
	return re, nil
}

func knownSchemaKeyword(keyword string) bool {
	switch keyword {
	case "$schema", "$id", "$ref", "$defs", "$comment", "title", "description",
		"type", "additionalProperties", "required", "properties", "const", "enum",
		"pattern", "minLength", "maxLength", "minimum", "maximum", "maxItems",
		"minItems", "format", "items", "uniqueItems":
		return true
	default:
		return false
	}
}

func validateType(typeName string, value any, path string) error {
	switch typeName {
	case "object":
		if _, ok := value.(map[string]any); !ok {
			return fmt.Errorf("%s: expected object", path)
		}
	case "array":
		if _, ok := value.([]any); !ok {
			return fmt.Errorf("%s: expected array", path)
		}
	case "string":
		if _, ok := value.(string); !ok {
			return fmt.Errorf("%s: expected string", path)
		}
	case "boolean":
		if _, ok := value.(bool); !ok {
			return fmt.Errorf("%s: expected boolean", path)
		}
	case "integer":
		if _, err := schemaInteger(value); err != nil {
			return fmt.Errorf("%s: expected integer", path)
		}
	default:
		return fmt.Errorf("%s: unsupported type %q", path, typeName)
	}
	return nil
}

func validateStringBounds(node map[string]any, value any, path string) error {
	text, ok := value.(string)
	if !ok {
		if _, hasMin := node["minLength"]; hasMin {
			return fmt.Errorf("%s: minLength applies to strings", path)
		}
		if _, hasMax := node["maxLength"]; hasMax {
			return fmt.Errorf("%s: maxLength applies to strings", path)
		}
		return nil
	}
	length := utf8.RuneCountInString(text)
	if raw, ok := node["minLength"]; ok {
		bound, err := schemaInteger(raw)
		if err != nil {
			return fmt.Errorf("%s: minLength: %w", path, err)
		}
		if int64(length) < bound {
			return fmt.Errorf("%s: shorter than minLength", path)
		}
	}
	if raw, ok := node["maxLength"]; ok {
		bound, err := schemaInteger(raw)
		if err != nil {
			return fmt.Errorf("%s: maxLength: %w", path, err)
		}
		if int64(length) > bound {
			return fmt.Errorf("%s: longer than maxLength", path)
		}
	}
	return nil
}

func validateNumericBounds(node map[string]any, value any, path string) error {
	if _, hasMin := node["minimum"]; !hasMin {
		if _, hasMax := node["maximum"]; !hasMax {
			return nil
		}
	}
	number, err := schemaInteger(value)
	if err != nil {
		return fmt.Errorf("%s: numeric bound on non-integer", path)
	}
	if raw, ok := node["minimum"]; ok {
		bound, err := schemaInteger(raw)
		if err != nil {
			return fmt.Errorf("%s: minimum: %w", path, err)
		}
		if number < bound {
			return fmt.Errorf("%s: below minimum", path)
		}
	}
	if raw, ok := node["maximum"]; ok {
		bound, err := schemaInteger(raw)
		if err != nil {
			return fmt.Errorf("%s: maximum: %w", path, err)
		}
		if number > bound {
			return fmt.Errorf("%s: above maximum", path)
		}
	}
	return nil
}

func schemaInteger(value any) (int64, error) {
	number, ok := value.(json.Number)
	if !ok {
		return 0, errors.New("not a JSON number")
	}
	parsed, err := number.Int64()
	if err != nil {
		return 0, err
	}
	if number.String() != strconv.FormatInt(parsed, 10) {
		return 0, errors.New("not a canonical integer")
	}
	return parsed, nil
}

func jsonEqual(left, right any) bool {
	leftJSON, leftErr := json.Marshal(left)
	rightJSON, rightErr := json.Marshal(right)
	return leftErr == nil && rightErr == nil && bytes.Equal(leftJSON, rightJSON)
}
