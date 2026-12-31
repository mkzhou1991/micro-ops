// Package actions implements the closed registry of controlled host actions,
// preview/confirm/job execution pipeline, job query/cancel APIs, SSE event hub
// and builtin runbook endpoints.
package actions

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/mkzhou1991/micro-ops/internal/auth"
)

const (
	RiskL1 = "L1"
	RiskL2 = "L2"
)

// ActionDefinition is one entry of the code-defined closed action whitelist.
// The registry is intentionally not backed by the database and never accepts
// arbitrary command/script/exec/delete/signal types.
type ActionDefinition struct {
	Type           string
	Version        int
	Title          string
	Description    string
	RiskLevel      string
	Permissions    []string
	Capability     string
	Timeout        time.Duration
	Cancelable     bool
	ReadOnly       bool
	ValidateParams func(raw map[string]any) (map[string]any, error)
}

// ValidationError carries the API error code for a rejected action request.
type ValidationError struct {
	Code    string
	Message string
}

func (e *ValidationError) Error() string { return e.Message }

func newValidationError(code, format string, args ...any) *ValidationError {
	if code == "" {
		code = "validation_failed"
	}
	return &ValidationError{Code: code, Message: fmt.Sprintf(format, args...)}
}

var (
	unitRE           = regexp.MustCompile(`^[A-Za-z0-9_.@-]{1,128}$`)
	containerIDRE    = regexp.MustCompile(`^[a-f0-9]{12,64}$`)
	safeIDRE         = regexp.MustCompile(`^[A-Za-z0-9_.:-]{1,128}$`)
	idempotencyKeyRE = regexp.MustCompile(`^[A-Za-z0-9_.:-]{8,128}$`)

	cleanupKinds = map[string]bool{"journald": true, "apt_cache": true, "dnf_cache": true}
	aclModes     = map[string]bool{"open": true, "local_only": true, "allowlist": true, "denylist": true}
)

// registry is the complete closed set of executable actions.
var registry = map[string]*ActionDefinition{
	"diagnostics.collect": {
		Type: "diagnostics.collect", Version: 1, Title: "只读诊断采集",
		Description: "只读采集主机诊断与运行状态，不修改任何配置。",
		RiskLevel:   RiskL1, Permissions: []string{auth.PermActionsL1}, Capability: "",
		Timeout: 20 * time.Second, Cancelable: true, ReadOnly: true, ValidateParams: validateDiagnostics,
	},
	"service.restart": {
		Type: "service.restart", Version: 1, Title: "重启服务",
		Description: "重启受控的 systemd 服务单元，由 helper 本地白名单二次校验。",
		RiskLevel:   RiskL2, Permissions: []string{auth.PermActionsL2, auth.PermServiceManage},
		Capability: "service.manage", Timeout: 30 * time.Second, Cancelable: true, ValidateParams: validateServiceRestart,
	},
	"container.restart": {
		Type: "container.restart", Version: 1, Title: "重启容器",
		Description: "重启受控容器，由 helper 本地策略与容器 ID 校验。",
		RiskLevel:   RiskL2, Permissions: []string{auth.PermActionsL2, auth.PermContainerManage},
		Capability: "container.manage", Timeout: 30 * time.Second, Cancelable: true, ValidateParams: validateContainerRestart,
	},
	"safe_cleanup": {
		Type: "safe_cleanup", Version: 1, Title: "安全清理（固定模板）",
		Description: "仅支持 journald / apt_cache / dnf_cache 固定模板清理，先预览再确认。",
		RiskLevel:   RiskL2, Permissions: []string{auth.PermActionsL2},
		Capability: "disk.cleanup", Timeout: 120 * time.Second, Cancelable: true, ValidateParams: validateSafeCleanup,
	},
	"process.signal": {
		Type: "process.signal", Version: 1, Title: "终止受控进程（SIGTERM）",
		Description: "仅向非保护进程发送 SIGTERM；helper 校验 pid + start_time 与保护名单。",
		RiskLevel:   RiskL2, Permissions: []string{auth.PermActionsL2, auth.PermServiceManage},
		Capability: "service.manage", Timeout: 30 * time.Second, Cancelable: true, ValidateParams: validateProcessSignal,
	},
	"port.acl.apply": {
		Type: "port.acl.apply", Version: 1, Title: "端口访问策略（仅 drop）",
		Description: "按端口配置 open/local_only/allowlist/denylist，仅向 nftables 专用表叠加 drop 规则。",
		RiskLevel:   RiskL2, Permissions: []string{auth.PermActionsL2, auth.PermPortACLManage},
		Capability: "port.acl", Timeout: 30 * time.Second, Cancelable: true, ValidateParams: validatePortACLApply,
	},
}

// LookupAction returns a registered action definition.
func LookupAction(actionType string) (*ActionDefinition, bool) {
	def, ok := registry[actionType]
	return def, ok
}

// ValidateActionRequest resolves a closed-registry action and validates its
// params. Unknown action types (including raw exec/shell/sigkill requests)
// return a ValidationError with code unsupported_action.
func ValidateActionRequest(actionType string, raw map[string]any) (*ActionDefinition, map[string]any, error) {
	def, ok := LookupAction(actionType)
	if !ok {
		return nil, nil, newValidationError("unsupported_action", "不支持的动作类型")
	}
	if raw == nil {
		raw = map[string]any{}
	}
	params, err := def.ValidateParams(raw)
	if err != nil {
		return def, nil, err
	}
	return def, params, nil
}

// ActionTypes returns the sorted closed action whitelist.
func ActionTypes() []string {
	out := make([]string, 0, len(registry))
	for t := range registry {
		out = append(out, t)
	}
	sort.Strings(out)
	return out
}

// MissingPermissions returns every permission required by def that p lacks.
func MissingPermissions(def *ActionDefinition, p *auth.Principal) []string {
	if def == nil {
		return nil
	}
	var missing []string
	for _, perm := range def.Permissions {
		if p == nil || !p.Can(perm) {
			missing = append(missing, perm)
		}
	}
	return missing
}

func checkAllowedFields(raw map[string]any, allowed ...string) error {
	set := make(map[string]bool, len(allowed))
	for _, k := range allowed {
		set[k] = true
	}
	var unknown []string
	for k := range raw {
		if !set[k] {
			unknown = append(unknown, k)
		}
	}
	if len(unknown) > 0 {
		sort.Strings(unknown)
		return newValidationError("validation_failed", "包含不允许的字段: %s", strings.Join(unknown, ", "))
	}
	return nil
}

func asInt64(v any) (int64, bool) {
	const two63 = 9223372036854775808.0
	switch n := v.(type) {
	case json.Number:
		s := strings.TrimSpace(string(n))
		if s == "" || strings.ContainsAny(s, ".eE") {
			return 0, false
		}
		x, err := strconv.ParseInt(s, 10, 64)
		return x, err == nil
	case int:
		return int64(n), true
	case int8:
		return int64(n), true
	case int16:
		return int64(n), true
	case int32:
		return int64(n), true
	case int64:
		return n, true
	case uint:
		if uint64(n) > math.MaxInt64 {
			return 0, false
		}
		return int64(n), true
	case uint8:
		return int64(n), true
	case uint16:
		return int64(n), true
	case uint32:
		return int64(n), true
	case uint64:
		if n > math.MaxInt64 {
			return 0, false
		}
		return int64(n), true
	case float64:
		if math.IsNaN(n) || math.IsInf(n, 0) || math.Trunc(n) != n || n < -two63 || n >= two63 {
			return 0, false
		}
		return int64(n), true
	case float32:
		return asInt64(float64(n))
	default:
		return 0, false
	}
}

func validateDiagnostics(raw map[string]any) (map[string]any, error) {
	if err := checkAllowedFields(raw); err != nil {
		return nil, err
	}
	return map[string]any{}, nil
}

func validateServiceRestart(raw map[string]any) (map[string]any, error) {
	if err := checkAllowedFields(raw, "unit"); err != nil {
		return nil, err
	}
	unit, ok := raw["unit"].(string)
	if !ok || !unitRE.MatchString(unit) {
		return nil, newValidationError("validation_failed", "unit 必须匹配 ^[A-Za-z0-9_.@-]{1,128}$")
	}
	return map[string]any{"unit": unit}, nil
}

func validateContainerRestart(raw map[string]any) (map[string]any, error) {
	if err := checkAllowedFields(raw, "container_id"); err != nil {
		return nil, err
	}
	id, ok := raw["container_id"].(string)
	if !ok || !containerIDRE.MatchString(id) {
		return nil, newValidationError("validation_failed", "container_id 必须匹配 ^[a-f0-9]{12,64}$")
	}
	return map[string]any{"container_id": id}, nil
}

func validateSafeCleanup(raw map[string]any) (map[string]any, error) {
	if err := checkAllowedFields(raw, "kind", "days"); err != nil {
		return nil, err
	}
	kind, ok := raw["kind"].(string)
	if !ok || !cleanupKinds[kind] {
		return nil, newValidationError("validation_failed", "kind 仅支持 journald、apt_cache、dnf_cache")
	}
	days := int64(7)
	if v, exists := raw["days"]; exists {
		n, ok := asInt64(v)
		if !ok || n < 1 || n > 30 {
			return nil, newValidationError("validation_failed", "days 必须为 1..30 的整数")
		}
		days = n
	}
	return map[string]any{"kind": kind, "days": days}, nil
}

func validateProcessSignal(raw map[string]any) (map[string]any, error) {
	if _, exists := raw["signal"]; exists {
		return nil, newValidationError("validation_failed", "process.signal 仅允许 SIGTERM，不接受 signal 参数")
	}
	if err := checkAllowedFields(raw, "pid", "start_time"); err != nil {
		return nil, err
	}
	pid, ok := asInt64(raw["pid"])
	if !ok || pid <= 1 {
		return nil, newValidationError("validation_failed", "pid 必须为大于 1 的整数")
	}
	startTime, ok := asInt64(raw["start_time"])
	if !ok || startTime <= 0 {
		return nil, newValidationError("validation_failed", "start_time 必须为大于 0 的整数")
	}
	return map[string]any{"pid": pid, "start_time": startTime}, nil
}

func parseGroupIDList(raw map[string]any, key string) ([]string, error) {
	v, exists := raw[key]
	if !exists || v == nil {
		return []string{}, nil
	}
	var items []string
	switch t := v.(type) {
	case []string:
		items = t
	case []any:
		for _, it := range t {
			s, ok := it.(string)
			if !ok {
				return nil, newValidationError("validation_failed", "%s 必须为字符串数组", key)
			}
			items = append(items, s)
		}
	default:
		return nil, newValidationError("validation_failed", "%s 必须为字符串数组", key)
	}
	seen := map[string]bool{}
	out := make([]string, 0, len(items))
	for _, item := range items {
		id := strings.TrimSpace(item)
		if id == "" || !safeIDRE.MatchString(id) {
			return nil, newValidationError("validation_failed", "%s 包含非法组 ID", key)
		}
		if !seen[id] {
			seen[id] = true
			out = append(out, id)
		}
	}
	if len(out) > 100 {
		return nil, newValidationError("validation_failed", "%s 最多允许 100 个唯一组 ID", key)
	}
	return out, nil
}

func validatePortACLApply(raw map[string]any) (map[string]any, error) {
	if err := checkAllowedFields(raw, "port_id", "mode", "allow_group_ids", "deny_group_ids", "reason"); err != nil {
		return nil, err
	}
	portID, ok := raw["port_id"].(string)
	portID = strings.TrimSpace(portID)
	if !ok || portID == "" || !safeIDRE.MatchString(portID) {
		return nil, newValidationError("validation_failed", "port_id 必须为有效的端口记录 ID")
	}
	mode, ok := raw["mode"].(string)
	if !ok || !aclModes[mode] {
		return nil, newValidationError("validation_failed", "mode 仅支持 open、local_only、allowlist、denylist")
	}
	allow, err := parseGroupIDList(raw, "allow_group_ids")
	if err != nil {
		return nil, err
	}
	deny, err := parseGroupIDList(raw, "deny_group_ids")
	if err != nil {
		return nil, err
	}
	if mode == "allowlist" && len(allow) == 0 {
		return nil, newValidationError("validation_failed", "allowlist 模式必须至少提供一个 allow_group_ids")
	}
	if mode == "denylist" && len(deny) == 0 {
		return nil, newValidationError("validation_failed", "denylist 模式必须至少提供一个 deny_group_ids")
	}
	if mode == "open" || mode == "local_only" {
		// Group lists are ignored for open/local_only.
		allow, deny = []string{}, []string{}
	}
	if mode == "denylist" {
		// allow_group_ids only has meaning for allowlist mode.
		allow = []string{}
	}
	reason, ok := raw["reason"].(string)
	reason = strings.TrimSpace(reason)
	if !ok || utf8.RuneCountInString(reason) < 2 {
		return nil, newValidationError("validation_failed", "reason 必填且至少 2 个字符")
	}
	if utf8.RuneCountInString(reason) > 1000 {
		return nil, newValidationError("validation_failed", "reason 过长（最多 1000 个字符）")
	}
	return map[string]any{
		"port_id":         portID,
		"mode":            mode,
		"allow_group_ids": allow,
		"deny_group_ids":  deny,
		"reason":          reason,
	}, nil
}

// NormalizeTargets deduplicates target host IDs and enforces the batch limit.
func NormalizeTargets(targets []string) ([]string, error) {
	if len(targets) == 0 {
		return nil, newValidationError("validation_failed", "targets 不能为空")
	}
	if len(targets) > 1000 {
		return nil, newValidationError("validation_failed", "targets 列表过大")
	}
	seen := map[string]bool{}
	out := make([]string, 0, len(targets))
	for _, id := range targets {
		if id == "" || !safeIDRE.MatchString(id) {
			return nil, newValidationError("validation_failed", "targets 包含非法主机 ID")
		}
		if !seen[id] {
			seen[id] = true
			out = append(out, id)
		}
	}
	if len(out) == 0 {
		return nil, newValidationError("validation_failed", "targets 不能为空")
	}
	if len(out) > 100 {
		return nil, newValidationError("validation_failed", "targets 数量上限为 100")
	}
	return out, nil
}

// NormalizeReason validates and normalizes the effective operation reason.
// L2 actions require a reason of at least two characters. For port.acl.apply
// params.reason is authoritative; a supplied top-level reason must match it.
func NormalizeReason(actionType string, params map[string]any, topLevel string) (string, error) {
	def, ok := LookupAction(actionType)
	if !ok {
		return "", newValidationError("unsupported_action", "不支持的动作类型")
	}
	top := strings.TrimSpace(topLevel)
	if utf8.RuneCountInString(top) > 1000 {
		return "", newValidationError("validation_failed", "reason 过长（最多 1000 个字符）")
	}
	if actionType == "port.acl.apply" {
		pr, _ := params["reason"].(string)
		pr = strings.TrimSpace(pr)
		if utf8.RuneCountInString(pr) < 2 {
			return "", newValidationError("validation_failed", "port.acl.apply 的 params.reason 必填且至少 2 个字符")
		}
		if top != "" && top != pr {
			return "", newValidationError("reason_mismatch", "顶层 reason 必须与 params.reason 一致")
		}
		return pr, nil
	}
	if def.RiskLevel == RiskL2 {
		if top == "" || utf8.RuneCountInString(top) < 2 {
			return "", newValidationError("validation_failed", "L2 动作必须填写操作原因（至少 2 个字符）")
		}
		return top, nil
	}
	if top == "" {
		if actionType == "diagnostics.collect" {
			return "只读诊断", nil
		}
		return "只读动作", nil
	}
	return top, nil
}

// PreviewHashPayload is the canonical structure bound to a preview token.
type PreviewHashPayload struct {
	UserID             string         `json:"user_id"`
	ActionType         string         `json:"action_type"`
	Targets            []string       `json:"targets"`
	Params             map[string]any `json:"params"`
	Reason             string         `json:"reason"`
	ExpiresAt          string         `json:"expires_at"`
	RiskLevel          string         `json:"risk_level"`
	Summary            string         `json:"summary"`
	ConfirmationPhrase string         `json:"confirmation_phrase"`
}

// NewPreviewHashPayload builds the deterministic hash input. expiresAt is
// truncated to microseconds (PostgreSQL timestamptz precision) in UTC.
func NewPreviewHashPayload(userID, actionType string, targets []string, params map[string]any, reason string, expiresAt time.Time, riskLevel, summary, confirmationPhrase string) PreviewHashPayload {
	return PreviewHashPayload{
		UserID: userID, ActionType: actionType, Targets: targets, Params: params, Reason: reason,
		ExpiresAt: expiresAt.UTC().Truncate(time.Microsecond).Format(time.RFC3339Nano),
		RiskLevel: riskLevel, Summary: summary, ConfirmationPhrase: confirmationPhrase,
	}
}

// CanonicalJSON returns deterministic JSON (encoding/json sorts map keys).
func CanonicalJSON(v any) ([]byte, error) {
	return json.Marshal(v)
}

// ComputePreviewHash returns hex(SHA-256(canonical JSON payload)).
func ComputePreviewHash(p PreviewHashPayload) (string, error) {
	raw, err := CanonicalJSON(p)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:]), nil
}

// ValidateIdempotencyKey enforces the 8..128 safe-character Idempotency-Key rule.
func ValidateIdempotencyKey(key string) error {
	if len(key) < 8 || len(key) > 128 || !idempotencyKeyRE.MatchString(key) {
		return newValidationError("validation_failed", "Idempotency-Key 必须为 8..128 位安全字符")
	}
	return nil
}

// IdempotencyDecision describes how a submit request relates to an existing job.
type IdempotencyDecision int

const (
	IdempotencyNew IdempotencyDecision = iota
	IdempotencyReplay
	IdempotencyConflict
)

// DecideIdempotency implements the pure idempotency policy: same user + key +
// same preview replays the existing job; the same key with another preview is
// a conflict.
func DecideIdempotency(existingPreviewID *string, newPreviewID string) IdempotencyDecision {
	if existingPreviewID == nil {
		return IdempotencyNew
	}
	if *existingPreviewID != "" && *existingPreviewID == newPreviewID {
		return IdempotencyReplay
	}
	return IdempotencyConflict
}

func validationErrorInfo(err error) (string, string) {
	var ve *ValidationError
	if errors.As(err, &ve) {
		code := ve.Code
		if code == "" {
			code = "validation_failed"
		}
		return code, ve.Message
	}
	return "validation_failed", err.Error()
}
