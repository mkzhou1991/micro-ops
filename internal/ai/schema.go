package ai

import (
	"encoding/json"
	"fmt"
	"math"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"unicode/utf8"
)

// validateArgs implements the small JSON-Schema subset used by the closed
// tool registry. Unknown parameters, wrong types, missing required fields and
// out-of-range values are rejected before a handler is ever invoked.
func validateArgs(schema map[string]any, args map[string]any) error {
	if schema == nil {
		return nil
	}
	if args == nil {
		args = map[string]any{}
	}
	return validateSchemaValue("$", schema, args)
}

func validateSchemaValue(path string, schema map[string]any, v any) error {
	if schema == nil {
		return nil
	}
	if v == nil {
		if nullable, _ := schema["nullable"].(bool); nullable {
			return nil
		}
		return fmt.Errorf("%s: 不能为 null", path)
	}
	if typ, ok := schema["type"]; ok && !schemaTypeMatches(typ, v) {
		return fmt.Errorf("%s: 类型不正确，期望 %v", path, typ)
	}
	if enum, ok := schema["enum"]; ok && !schemaEnumMatches(enum, v) {
		return fmt.Errorf("%s: 值不在允许范围内", path)
	}
	switch t := v.(type) {
	case map[string]any:
		return validateObjectSchema(path, schema, t)
	case string:
		n := utf8.RuneCountInString(t)
		if min, ok := schemaInt(schema, "minLength"); ok && n < min {
			return fmt.Errorf("%s: 长度不能小于 %d", path, min)
		}
		if max, ok := schemaInt(schema, "maxLength"); ok && n > max {
			return fmt.Errorf("%s: 长度不能超过 %d", path, max)
		}
		if pattern, ok := schema["pattern"].(string); ok && pattern != "" {
			re, err := regexp.Compile(pattern)
			if err != nil {
				return fmt.Errorf("%s: pattern schema invalid", path)
			}
			if !re.MatchString(t) {
				return fmt.Errorf("%s: 格式不正确", path)
			}
		}
	case bool:
		// nothing further
	default:
		if f, ok := schemaNumber(v); ok {
			if math.IsNaN(f) || math.IsInf(f, 0) {
				return fmt.Errorf("%s: 数值必须有限", path)
			}
			if min, ok := schemaFloat(schema, "minimum"); ok && f < min {
				return fmt.Errorf("%s: 不能小于 %v", path, min)
			}
			if max, ok := schemaFloat(schema, "maximum"); ok && f > max {
				return fmt.Errorf("%s: 不能大于 %v", path, max)
			}
		}
		if arr, ok := schemaArray(v); ok {
			if min, ok := schemaInt(schema, "minItems"); ok && len(arr) < min {
				return fmt.Errorf("%s: 元素数量不能少于 %d", path, min)
			}
			if max, ok := schemaInt(schema, "maxItems"); ok && len(arr) > max {
				return fmt.Errorf("%s: 元素数量不能超过 %d", path, max)
			}
			if itemSchema, ok := schema["items"].(map[string]any); ok {
				for i, item := range arr {
					if err := validateSchemaValue(fmt.Sprintf("%s[%d]", path, i), itemSchema, item); err != nil {
						return err
					}
				}
			}
		}
	}
	return nil
}

func validateObjectSchema(path string, schema map[string]any, m map[string]any) error {
	props, _ := schema["properties"].(map[string]any)
	if required, ok := schemaStringSlice(schema["required"]); ok {
		for _, key := range required {
			val, exists := m[key]
			if !exists || val == nil {
				return fmt.Errorf("%s.%s: 缺少必填参数", path, key)
			}
		}
	}
	additional := true
	if ap, ok := schema["additionalProperties"].(bool); ok {
		additional = ap
	}
	for key, val := range m {
		if props != nil {
			if raw, exists := props[key]; exists {
				if ps, ok := raw.(map[string]any); ok {
					if err := validateSchemaValue(path+"."+key, ps, val); err != nil {
						return err
					}
				}
				continue
			}
		}
		if !additional {
			return fmt.Errorf("%s.%s: 未知参数", path, key)
		}
	}
	return nil
}

func schemaTypeMatches(typ any, v any) bool {
	switch t := typ.(type) {
	case string:
		return schemaTypeMatchesOne(t, v)
	case []any:
		for _, item := range t {
			if s, ok := item.(string); ok && schemaTypeMatchesOne(s, v) {
				return true
			}
		}
		return false
	case []string:
		for _, s := range t {
			if schemaTypeMatchesOne(s, v) {
				return true
			}
		}
		return false
	default:
		return true
	}
}

func schemaTypeMatchesOne(typ string, v any) bool {
	switch typ {
	case "object":
		_, ok := v.(map[string]any)
		return ok
	case "array":
		_, ok := schemaArray(v)
		return ok
	case "string":
		_, ok := v.(string)
		return ok
	case "boolean":
		_, ok := v.(bool)
		return ok
	case "integer":
		n, ok := schemaNumber(v)
		return ok && math.Trunc(n) == n
	case "number":
		_, ok := schemaNumber(v)
		return ok
	case "null":
		return v == nil
	default:
		return true
	}
}

func schemaNumber(v any) (float64, bool) {
	switch t := v.(type) {
	case float64:
		return t, true
	case float32:
		return float64(t), true
	case int:
		return float64(t), true
	case int8:
		return float64(t), true
	case int16:
		return float64(t), true
	case int32:
		return float64(t), true
	case int64:
		return float64(t), true
	case uint:
		return float64(t), true
	case uint8:
		return float64(t), true
	case uint16:
		return float64(t), true
	case uint32:
		return float64(t), true
	case uint64:
		return float64(t), true
	case json.Number:
		f, err := t.Float64()
		return f, err == nil
	default:
		return 0, false
	}
}

func schemaArray(v any) ([]any, bool) {
	switch t := v.(type) {
	case []any:
		return t, true
	case []string:
		out := make([]any, len(t))
		for i := range t {
			out[i] = t[i]
		}
		return out, true
	case []int:
		out := make([]any, len(t))
		for i := range t {
			out[i] = t[i]
		}
		return out, true
	default:
		return nil, false
	}
}

func schemaInt(schema map[string]any, key string) (int, bool) {
	n, ok := schemaNumber(schema[key])
	if !ok {
		return 0, false
	}
	return int(n), true
}

func schemaFloat(schema map[string]any, key string) (float64, bool) {
	return schemaNumber(schema[key])
}

func schemaStringSlice(v any) ([]string, bool) {
	switch t := v.(type) {
	case []string:
		return t, true
	case []any:
		out := make([]string, 0, len(t))
		for _, item := range t {
			s, ok := item.(string)
			if !ok {
				return nil, false
			}
			out = append(out, s)
		}
		return out, true
	default:
		return nil, false
	}
}

func schemaEnumMatches(enum any, v any) bool {
	values, ok := schemaArray(enum)
	if !ok {
		return true
	}
	for _, item := range values {
		switch ev := item.(type) {
		case string:
			if s, ok := v.(string); ok && s == ev {
				return true
			}
		default:
			if a, ok := schemaNumber(item); ok {
				if b, ok := schemaNumber(v); ok && a == b {
					return true
				}
			}
		}
	}
	return false
}

func argValue(args map[string]any, key string) (any, bool) {
	v, ok := args[key]
	if !ok || v == nil {
		return nil, false
	}
	return v, true
}

func argString(args map[string]any, key string) string {
	v, ok := args[key]
	if !ok {
		return ""
	}
	s, _ := v.(string)
	return s
}

func argOptString(args map[string]any, key string) (string, bool) {
	v, ok := args[key]
	if !ok || v == nil {
		return "", false
	}
	s, ok := v.(string)
	return s, ok
}

func argInt(args map[string]any, key string, def int) int {
	v, ok := args[key]
	if !ok {
		return def
	}
	if n, ok := schemaNumber(v); ok {
		return int(n)
	}
	if s, ok := v.(string); ok {
		if n, err := strconv.Atoi(strings.TrimSpace(s)); err == nil {
			return n
		}
	}
	return def
}

func argBool(args map[string]any, key string, def bool) bool {
	v, ok := args[key]
	if !ok {
		return def
	}
	if b, ok := v.(bool); ok {
		return b
	}
	return def
}

func argStringSlice(args map[string]any, key string) []string {
	v, ok := args[key]
	if !ok {
		return nil
	}
	if out, ok := schemaStringSlice(v); ok {
		return out
	}
	return nil
}

func sortedKeys(m map[string]bool) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}
