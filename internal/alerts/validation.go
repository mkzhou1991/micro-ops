package alerts

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"strings"
)

func decodeStrictJSON(data []byte, dst any) error {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		return err
	}
	if err := dec.Decode(&struct{}{}); err != io.EOF {
		return errors.New("unexpected trailing JSON data")
	}
	return nil
}

func isJSONEmpty(raw json.RawMessage) bool {
	t := bytes.TrimSpace(raw)
	return len(t) == 0 || bytes.Equal(t, []byte("null"))
}

// rulePatch is the accepted request body for POST/PATCH /alert-rules. Pointer
// fields distinguish "omitted" from "explicitly set" on PATCH.
type rulePatch struct {
	Name            *string         `json:"name"`
	Type            *string         `json:"type"`
	TargetJSON      json.RawMessage `json:"target_json"`
	ConditionJSON   json.RawMessage `json:"condition_json"`
	ForSeconds      *int            `json:"for_seconds"`
	IntervalSeconds *int            `json:"interval_seconds"`
	Severity        *string         `json:"severity"`
	ChannelsJSON    json.RawMessage `json:"channels_json"`
	Enabled         *bool           `json:"enabled"`
}

type normalizedRule struct {
	Name            string
	Type            string
	TargetJSON      json.RawMessage
	ConditionJSON   json.RawMessage
	ForSeconds      int
	IntervalSeconds int
	Severity        string
	ChannelsJSON    json.RawMessage
	Enabled         bool
}

func defaultNormalizedRule() normalizedRule {
	return normalizedRule{
		TargetJSON:      json.RawMessage(`{}`),
		ConditionJSON:   json.RawMessage(`{}`),
		IntervalSeconds: 10,
		ChannelsJSON:    json.RawMessage(`[]`),
		Enabled:         true,
	}
}

// applyRulePatch merges a patch onto the current normalized rule and validates
// the complete result. cur is ignored when creating a new rule.
func applyRulePatch(cur normalizedRule, patch rulePatch) (normalizedRule, error) {
	out := cur
	if patch.Name != nil {
		out.Name = strings.TrimSpace(*patch.Name)
	}
	if patch.Type != nil {
		out.Type = strings.TrimSpace(*patch.Type)
	}
	if patch.Severity != nil {
		out.Severity = strings.TrimSpace(*patch.Severity)
	}
	if patch.ForSeconds != nil {
		out.ForSeconds = *patch.ForSeconds
	}
	if patch.IntervalSeconds != nil {
		out.IntervalSeconds = *patch.IntervalSeconds
	}
	if patch.Enabled != nil {
		out.Enabled = *patch.Enabled
	}

	if out.Name == "" {
		return out, errors.New("name 不能为空")
	}
	if len(out.Name) > 128 {
		return out, errors.New("name 长度不能超过 128")
	}
	if !validRuleTypes[out.Type] {
		return out, errors.New("type 必须为 metric、offline、probe 或 cert")
	}
	if !validSeverities[out.Severity] {
		return out, errors.New("severity 必须为 critical、warning 或 info")
	}
	if out.ForSeconds < 0 || out.ForSeconds > 3600 {
		return out, errors.New("for_seconds 必须在 0-3600 之间")
	}
	if out.IntervalSeconds < 5 {
		return out, errors.New("interval_seconds 不能小于 5")
	}

	// target_json: omitted keeps the current value (defaults to {}).
	if len(bytes.TrimSpace(patch.TargetJSON)) > 0 {
		normalized, err := normalizeTargetJSON(patch.TargetJSON)
		if err != nil {
			return out, err
		}
		out.TargetJSON = normalized
	} else if isJSONEmpty(out.TargetJSON) {
		out.TargetJSON = json.RawMessage(`{}`)
	} else if _, err := normalizeTargetJSON(out.TargetJSON); err != nil {
		return out, err
	}

	// condition_json: omitted keeps current; default {} for a new rule.
	if len(bytes.TrimSpace(patch.ConditionJSON)) > 0 {
		normalized, err := normalizeConditionJSON(out.Type, patch.ConditionJSON)
		if err != nil {
			return out, err
		}
		out.ConditionJSON = normalized
	} else if isJSONEmpty(out.ConditionJSON) {
		normalized, err := normalizeConditionJSON(out.Type, json.RawMessage(`{}`))
		if err != nil {
			return out, err
		}
		out.ConditionJSON = normalized
	} else if _, err := normalizeConditionJSON(out.Type, out.ConditionJSON); err != nil {
		return out, err
	}

	// channels_json: omitted keeps current; default [] for a new rule.
	if len(bytes.TrimSpace(patch.ChannelsJSON)) > 0 {
		normalized, err := normalizeChannelsJSON(patch.ChannelsJSON)
		if err != nil {
			return out, err
		}
		out.ChannelsJSON = normalized
	} else if isJSONEmpty(out.ChannelsJSON) {
		out.ChannelsJSON = json.RawMessage(`[]`)
	} else if _, err := normalizeChannelsJSON(out.ChannelsJSON); err != nil {
		return out, err
	}
	return out, nil
}

func normalizedRuleFromRow(r Rule) (normalizedRule, error) {
	target := rawJSONOr(r.TargetJSON, "{}")
	cond := rawJSONOr(r.ConditionJSON, "{}")
	channels := rawJSONOr(r.ChannelsJSON, "[]")
	return normalizedRule{
		Name: r.Name, Type: r.Type,
		TargetJSON: target, ConditionJSON: cond,
		ForSeconds: r.ForSeconds, IntervalSeconds: r.IntervalSeconds,
		Severity: r.Severity, ChannelsJSON: channels, Enabled: r.Enabled,
	}, nil
}

type targetWire struct {
	HostIDs  []string `json:"host_ids"`
	GroupIDs []string `json:"group_ids"`
	Env      string   `json:"env"`
}

func normalizeTargetJSON(raw json.RawMessage) (json.RawMessage, error) {
	if isJSONEmpty(raw) {
		return json.RawMessage(`{}`), nil
	}
	var wire targetWire
	if err := decodeStrictJSON(raw, &wire); err != nil {
		return nil, fmt.Errorf("target_json 格式错误: %v", err)
	}
	if len(wire.HostIDs) > 500 || len(wire.GroupIDs) > 500 {
		return nil, errors.New("target_json 列表不能超过 500 项")
	}
	hostIDs := dedupeTrimmed(wire.HostIDs, 128)
	groupIDs := dedupeTrimmed(wire.GroupIDs, 128)
	if hostIDs == nil || groupIDs == nil {
		return nil, errors.New("target_json 列表项不能为空")
	}
	env := strings.TrimSpace(wire.Env)
	if len(env) > 64 {
		return nil, errors.New("target_json.env 长度不能超过 64")
	}
	if len(hostIDs) == 0 && len(groupIDs) == 0 && env == "" {
		return json.RawMessage(`{}`), nil
	}
	out := RuleTarget{HostIDs: hostIDs, GroupIDs: groupIDs, Env: env}
	b, err := json.Marshal(out)
	if err != nil {
		return nil, err
	}
	return json.RawMessage(b), nil
}

// dedupeTrimmed trims each item and rejects empty/oversized entries. It
// preserves order and returns a non-nil slice when the input is empty.
func dedupeTrimmed(in []string, maxLen int) []string {
	out := make([]string, 0, len(in))
	seen := map[string]bool{}
	for _, raw := range in {
		v := strings.TrimSpace(raw)
		if v == "" || len(v) > maxLen {
			return nil
		}
		if seen[v] {
			continue
		}
		seen[v] = true
		out = append(out, v)
	}
	return out
}

func normalizeConditionJSON(ruleType string, raw json.RawMessage) (json.RawMessage, error) {
	if isJSONEmpty(raw) {
		raw = json.RawMessage(`{}`)
	}
	switch ruleType {
	case ruleTypeMetric:
		var wire struct {
			Metric    *string  `json:"metric"`
			Operator  *string  `json:"operator"`
			Threshold *float64 `json:"threshold"`
		}
		if err := decodeStrictJSON(raw, &wire); err != nil {
			return nil, fmt.Errorf("condition_json 格式错误: %v", err)
		}
		if wire.Metric == nil {
			return nil, errors.New("condition_json.metric 不能为空，必须为指标目录中可告警的 key 或指标名")
		}
		metricKey, ok := alertMetricKey(*wire.Metric)
		if !ok {
			return nil, errors.New("condition_json.metric 必须为指标目录中可告警的 key 或指标名（累计计数器不可直接阈值告警）")
		}
		if wire.Operator == nil || !validOperators[*wire.Operator] {
			return nil, errors.New("condition_json.operator 必须为 >、>=、< 或 <=")
		}
		if wire.Threshold == nil || math.IsNaN(*wire.Threshold) || math.IsInf(*wire.Threshold, 0) {
			return nil, errors.New("condition_json.threshold 必须为有效数字")
		}
		b, err := json.Marshal(MetricCondition{Metric: metricKey, Operator: *wire.Operator, Threshold: *wire.Threshold})
		if err != nil {
			return nil, err
		}
		return json.RawMessage(b), nil
	case ruleTypeOffline:
		var wire struct{}
		if err := decodeStrictJSON(raw, &wire); err != nil {
			return nil, fmt.Errorf("offline 规则的 condition_json 必须为 {}: %v", err)
		}
		return json.RawMessage(`{}`), nil
	case ruleTypeProbe:
		var wire struct {
			ConsecutiveFailures *int `json:"consecutive_failures"`
		}
		if err := decodeStrictJSON(raw, &wire); err != nil {
			return nil, fmt.Errorf("condition_json 格式错误: %v", err)
		}
		if wire.ConsecutiveFailures == nil || *wire.ConsecutiveFailures < 1 || *wire.ConsecutiveFailures > 1000 {
			return nil, errors.New("condition_json.consecutive_failures 必须在 1-1000 之间")
		}
		b, err := json.Marshal(struct {
			ConsecutiveFailures int `json:"consecutive_failures"`
		}{*wire.ConsecutiveFailures})
		if err != nil {
			return nil, err
		}
		return json.RawMessage(b), nil
	case ruleTypeCert:
		var wire struct {
			Days *int `json:"days"`
		}
		if err := decodeStrictJSON(raw, &wire); err != nil {
			return nil, fmt.Errorf("condition_json 格式错误: %v", err)
		}
		if wire.Days == nil || *wire.Days < 1 || *wire.Days > 3650 {
			return nil, errors.New("condition_json.days 必须在 1-3650 之间")
		}
		b, err := json.Marshal(struct {
			Days int `json:"days"`
		}{*wire.Days})
		if err != nil {
			return nil, err
		}
		return json.RawMessage(b), nil
	default:
		return nil, errors.New("不支持的规则类型")
	}
}

func normalizeChannelsJSON(raw json.RawMessage) (json.RawMessage, error) {
	if isJSONEmpty(raw) {
		return json.RawMessage(`[]`), nil
	}
	var ids []string
	if err := decodeStrictJSON(raw, &ids); err != nil {
		return nil, fmt.Errorf("channels_json 必须为渠道 ID 数组: %v", err)
	}
	if len(ids) > 64 {
		return nil, errors.New("channels_json 不能超过 64 个渠道")
	}
	out := make([]string, 0, len(ids))
	seen := map[string]bool{}
	for _, rawID := range ids {
		id := strings.TrimSpace(rawID)
		if id == "" || len(id) > 128 {
			return nil, errors.New("channels_json 包含非法渠道 ID")
		}
		if seen[id] {
			continue
		}
		seen[id] = true
		out = append(out, id)
	}
	b, err := json.Marshal(out)
	if err != nil {
		return nil, err
	}
	return json.RawMessage(b), nil
}

func parseRuleTarget(raw json.RawMessage) RuleTarget {
	var t RuleTarget
	if isJSONEmpty(raw) {
		return t
	}
	_ = json.Unmarshal(raw, &t)
	return t
}

func parseRuleCondition(ruleType string, raw json.RawMessage) MetricCondition {
	if ruleType != ruleTypeMetric {
		return MetricCondition{}
	}
	var c MetricCondition
	_ = json.Unmarshal(raw, &c)
	return c
}

func parseProbeThreshold(raw json.RawMessage) int {
	var wire struct {
		ConsecutiveFailures int `json:"consecutive_failures"`
	}
	_ = json.Unmarshal(raw, &wire)
	if wire.ConsecutiveFailures < 1 {
		return 1
	}
	return wire.ConsecutiveFailures
}

func parseCertDays(raw json.RawMessage) int {
	var wire struct {
		Days int `json:"days"`
	}
	_ = json.Unmarshal(raw, &wire)
	if wire.Days < 1 {
		return 1
	}
	return wire.Days
}

func parseChannelIDs(raw json.RawMessage) []string {
	var ids []string
	_ = json.Unmarshal(raw, &ids)
	out := make([]string, 0, len(ids))
	seen := map[string]bool{}
	for _, id := range ids {
		id = strings.TrimSpace(id)
		if id == "" || seen[id] {
			continue
		}
		seen[id] = true
		out = append(out, id)
	}
	return out
}
