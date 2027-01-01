package alerts

import (
	"bytes"
	"encoding/json"
	"fmt"
	"math"
	"sort"
	"strings"
	"time"

	"github.com/mkzhou1991/micro-ops/internal/metrics"
)

const (
	ruleTypeMetric  = "metric"
	ruleTypeOffline = "offline"
	ruleTypeProbe   = "probe"
	ruleTypeCert    = "cert"

	severityCritical = "critical"
	severityWarning  = "warning"
	severityInfo     = "info"

	statusPending  = "pending"
	statusFiring   = "firing"
	statusAcked    = "acked"
	statusResolved = "resolved"
)

var validRuleTypes = map[string]bool{
	ruleTypeMetric: true, ruleTypeOffline: true, ruleTypeProbe: true, ruleTypeCert: true,
}

var validSeverities = map[string]bool{
	severityCritical: true, severityWarning: true, severityInfo: true,
}

var validOperators = map[string]bool{">": true, ">=": true, "<": true, "<=": true}

// alertMetricKey resolves either a catalog key or a catalog metric name to the
// canonical key accepted in alert rules. Only gauges marked alertable are
// accepted; cumulative counters must not be thresholded directly.
func alertMetricKey(name string) (string, bool) {
	name = strings.TrimSpace(name)
	if d, ok := metrics.ByKey(name); ok && d.Alertable {
		return d.Key, true
	}
	if d, ok := metrics.ByName(name); ok && d.Alertable {
		return d.Key, true
	}
	return "", false
}

func alertMetricDef(name string) (metrics.MetricDef, bool) {
	key, ok := alertMetricKey(name)
	if !ok {
		return metrics.MetricDef{}, false
	}
	d, ok := metrics.ByKey(key)
	return d, ok
}

// Rule mirrors one row of config.alert_rules.
type Rule struct {
	ID              string
	Name            string
	Type            string
	TargetJSON      json.RawMessage
	ConditionJSON   json.RawMessage
	ForSeconds      int
	IntervalSeconds int
	Severity        string
	ChannelsJSON    json.RawMessage
	Enabled         bool
	IsBuiltin       bool
	CreatedBy       *string
	CreatedAt       time.Time
	UpdatedAt       time.Time
}

func (r Rule) json() map[string]any {
	var createdBy any
	if r.CreatedBy != nil {
		createdBy = *r.CreatedBy
	}
	return map[string]any{
		"id": r.ID, "name": r.Name, "type": r.Type,
		"target_json": rawJSONOr(r.TargetJSON, "{}"), "condition_json": rawJSONOr(r.ConditionJSON, "{}"),
		"for_seconds": r.ForSeconds, "interval_seconds": r.IntervalSeconds,
		"severity": r.Severity, "channels_json": rawJSONOr(r.ChannelsJSON, "[]"),
		"enabled": r.Enabled, "is_builtin": r.IsBuiltin, "created_by": createdBy,
		"created_at": r.CreatedAt, "updated_at": r.UpdatedAt,
	}
}

func rawJSONOr(raw json.RawMessage, fallback string) json.RawMessage {
	if len(bytes.TrimSpace(raw)) == 0 {
		return json.RawMessage(fallback)
	}
	return raw
}

// AlertInstance mirrors one row of config.alert_instances.
type AlertInstance struct {
	ID             string
	RuleID         string
	HostID         *string
	Status         string
	Severity       string
	Summary        string
	LabelsJSON     json.RawMessage
	Value          *float64
	Threshold      *float64
	StartedAt      time.Time
	LastSeenAt     time.Time
	LastNotifiedAt *time.Time
	AckedBy        *string
	AckedAt        *time.Time
	ResolvedAt     *time.Time
	SilenceUntil   *time.Time
}

// AlertItem is the joined projection returned by the alert list/detail API.
type AlertItem struct {
	AlertInstance
	RuleName string
	HostName string
}

func (a AlertItem) json() map[string]any {
	var hostID, ackedBy any
	if a.HostID != nil {
		hostID = *a.HostID
	}
	if a.AckedBy != nil {
		ackedBy = *a.AckedBy
	}
	return map[string]any{
		"id": a.ID, "rule_id": a.RuleID, "rule_name": a.RuleName,
		"host_id": hostID, "host_name": a.HostName,
		"status": a.Status, "severity": a.Severity, "summary": a.Summary,
		"value": a.Value, "threshold": a.Threshold,
		"started_at": a.StartedAt, "last_seen_at": a.LastSeenAt,
		"acked_by": ackedBy, "acked_at": a.AckedAt, "resolved_at": a.ResolvedAt,
		"labels_json": rawJSONOr(a.LabelsJSON, "{}"),
	}
}

// HostSnapshot is the batch-loaded host + latest metric projection used by the
// evaluator (one query per tick, never per host).
type HostSnapshot struct {
	ID               string
	Name             string
	GroupID          *string
	Env              string
	Status           string
	LastSeenAt       *time.Time
	MaintenanceUntil *time.Time
	CPUPercent       *float64
	MemoryPercent    *float64
	DiskPercent      *float64
	Load1            *float64
	// Raw is the latest validated sample snapshot stored in
	// config.host_metrics_latest.raw. It lets metric rules evaluate every
	// alertable gauge in the catalog, not only the legacy summary fields.
	Raw []HostRawSample
}

// HostRawSample mirrors one entry of host_metrics_latest.raw.
type HostRawSample struct {
	Name   string            `json:"name"`
	Labels map[string]string `json:"labels,omitempty"`
	Value  float64           `json:"value"`
}

// metric preserves the historical lookup used by existing tests and summary
// columns. Metrics without an explicit summary column fall back to the raw
// snapshot using max aggregation.
func (h HostSnapshot) metric(name string) (float64, bool) {
	return h.metricFor(name, ">")
}

// metricFor resolves a gauge value for a rule. For metrics with multiple
// series (filesystems, interfaces, devices) it evaluates the worst case for the
// rule direction: max for > / >= and min for < / <=.
func (h HostSnapshot) metricFor(name, operator string) (float64, bool) {
	var v *float64
	switch name {
	case "cpu_percent":
		v = h.CPUPercent
	case "memory_percent":
		v = h.MemoryPercent
	case "disk_percent":
		v = h.DiskPercent
	case "load1":
		v = h.Load1
	}
	if v != nil {
		if math.IsNaN(*v) || math.IsInf(*v, 0) {
			return 0, false
		}
		return *v, true
	}
	def, ok := alertMetricDef(name)
	if !ok {
		return 0, false
	}
	return h.rawMetric(def.Name, operator)
}

func (h HostSnapshot) rawMetric(metricName, operator string) (float64, bool) {
	wantMin := operator == "<" || operator == "<="
	found := false
	value := 0.0
	for _, s := range h.Raw {
		if s.Name != metricName || math.IsNaN(s.Value) || math.IsInf(s.Value, 0) {
			continue
		}
		if !found {
			value, found = s.Value, true
			continue
		}
		if wantMin {
			if s.Value < value {
				value = s.Value
			}
		} else if s.Value > value {
			value = s.Value
		}
	}
	return value, found
}

func (h HostSnapshot) hasMetric(name string) bool {
	_, ok := h.metricFor(name, ">")
	return ok
}

// RuleTarget is the normalized target_json payload.
type RuleTarget struct {
	HostIDs  []string `json:"host_ids,omitempty"`
	GroupIDs []string `json:"group_ids,omitempty"`
	Env      string   `json:"env,omitempty"`
}

func (t RuleTarget) matches(h HostSnapshot) bool {
	if len(t.HostIDs) > 0 && !containsString(t.HostIDs, h.ID) {
		return false
	}
	if len(t.GroupIDs) > 0 {
		if h.GroupID == nil || !containsString(t.GroupIDs, *h.GroupID) {
			return false
		}
	}
	if t.Env != "" && t.Env != h.Env {
		return false
	}
	return true
}

func containsString(list []string, want string) bool {
	for _, v := range list {
		if v == want {
			return true
		}
	}
	return false
}

// MetricCondition is the normalized condition_json for metric rules.
type MetricCondition struct {
	Metric    string  `json:"metric"`
	Operator  string  `json:"operator"`
	Threshold float64 `json:"threshold"`
}

// CompareMetric evaluates a metric against a threshold for a whitelisted
// comparison operator. Unknown operators never match.
func CompareMetric(operator string, value, threshold float64) bool {
	switch operator {
	case ">":
		return value > threshold
	case ">=":
		return value >= threshold
	case "<":
		return value < threshold
	case "<=":
		return value <= threshold
	default:
		return false
	}
}

func (c MetricCondition) Matches(value float64) bool {
	return CompareMetric(c.Operator, value, c.Threshold)
}

// ConsecutiveFailures counts failures from the newest probe result backwards
// until the first success. results must be ordered newest first.
func ConsecutiveFailures(newestFirst []bool) int {
	n := 0
	for _, ok := range newestFirst {
		if ok {
			break
		}
		n++
	}
	return n
}

// Transition names the evaluator action for one alert instance.
type Transition string

const (
	TransitionNone            Transition = "none"
	TransitionCreatePending   Transition = "create_pending"
	TransitionCreateFiring    Transition = "create_firing"
	TransitionPendingToFiring Transition = "pending_to_firing"
	TransitionRenew           Transition = "renew"
	TransitionResolve         Transition = "resolve"
)

// DecideTransition is the pure alert state machine. currentStatus is "" when
// no active instance exists. startedAt is the pending/active start time, which
// is persisted in config.alert_instances.started_at so for_seconds survives a
// control-plane restart.
func DecideTransition(currentStatus string, startedAt time.Time, abnormal bool, forSeconds int, now time.Time) (string, Transition) {
	switch currentStatus {
	case "":
		if !abnormal {
			return "", TransitionNone
		}
		if forSeconds <= 0 {
			return statusFiring, TransitionCreateFiring
		}
		return statusPending, TransitionCreatePending
	case statusPending:
		if !abnormal {
			return statusResolved, TransitionResolve
		}
		if forSeconds <= 0 || !now.Before(startedAt.Add(time.Duration(forSeconds)*time.Second)) {
			return statusFiring, TransitionPendingToFiring
		}
		return statusPending, TransitionRenew
	case statusFiring, statusAcked:
		if abnormal {
			return currentStatus, TransitionRenew
		}
		return statusResolved, TransitionResolve
	default:
		// Unknown/resolved rows are never active; treat as absent.
		if abnormal {
			if forSeconds <= 0 {
				return statusFiring, TransitionCreateFiring
			}
			return statusPending, TransitionCreatePending
		}
		return "", TransitionNone
	}
}

// Silence is one active config.silences matcher.
type Silence struct {
	TargetType string
	TargetID   string
}

// SuppressInput carries everything needed to decide whether a notification
// should be skipped. Alert state transitions still happen when suppressed.
type SuppressInput struct {
	Now               time.Time
	AlertID           string
	RuleID            string
	HostID            string
	GroupID           string
	AlertSilenceUntil *time.Time
	MaintenanceUntil  *time.Time
	Silences          []Silence
}

// SuppressionReason returns a non-empty reason when notifications must be
// suppressed, or "" when they may be sent.
func SuppressionReason(in SuppressInput) string {
	if in.AlertSilenceUntil != nil && in.Now.Before(*in.AlertSilenceUntil) {
		return "告警实例静默期内"
	}
	if in.MaintenanceUntil != nil && in.Now.Before(*in.MaintenanceUntil) {
		return "主机维护期内"
	}
	// Deterministic priority for human-readable event messages.
	priority := []string{"alert", "host", "group", "rule"}
	for _, typ := range priority {
		for _, s := range in.Silences {
			if s.TargetType != typ {
				continue
			}
			var match bool
			switch typ {
			case "alert":
				match = in.AlertID != "" && s.TargetID == in.AlertID
			case "host":
				match = in.HostID != "" && s.TargetID == in.HostID
			case "group":
				match = in.GroupID != "" && s.TargetID == in.GroupID
			case "rule":
				match = in.RuleID != "" && s.TargetID == in.RuleID
			}
			if match {
				return "静默规则生效（" + typ + "）"
			}
		}
	}
	return ""
}

func sortedUnique(values []string) []string {
	seen := map[string]bool{}
	out := make([]string, 0, len(values))
	for _, v := range values {
		if v == "" || seen[v] {
			continue
		}
		seen[v] = true
		out = append(out, v)
	}
	sort.Strings(out)
	return out
}

func truncateString(s string, max int) string {
	s = strings.ToValidUTF8(s, "")
	if len(s) <= max {
		return s
	}
	// Cut on a rune boundary.
	cut := max
	for cut > 0 && !isUTF8Start(s[cut]) {
		cut--
	}
	return s[:cut]
}

func isUTF8Start(b byte) bool { return b&0xC0 != 0x80 }

func sanitizeSingleLine(s string) string {
	s = strings.ReplaceAll(s, "\r", " ")
	s = strings.ReplaceAll(s, "\n", " ")
	s = strings.ReplaceAll(s, "\x00", "")
	return strings.TrimSpace(s)
}

func formatValue(v float64) string {
	if v == math.Trunc(v) {
		return fmt.Sprintf("%.0f", v)
	}
	return fmt.Sprintf("%.2f", v)
}
