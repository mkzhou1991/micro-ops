package iam

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/mkzhou1991/micro-ops/internal/api"
	"github.com/mkzhou1991/micro-ops/internal/auth"
)

type timelineWindow struct {
	RangeKey string
	From     time.Time
	To       time.Time
}

var timelineRangePresets = map[string]time.Duration{
	"24h":  24 * time.Hour,
	"7d":   7 * 24 * time.Hour,
	"30d":  30 * 24 * time.Hour,
	"90d":  90 * 24 * time.Hour,
	"180d": 180 * 24 * time.Hour,
	"365d": 365 * 24 * time.Hour,
}

func parseTimelineTime(raw string) (time.Time, error) {
	if n, err := strconv.ParseInt(raw, 10, 64); err == nil {
		if n > 1e12 {
			return time.UnixMilli(n).UTC(), nil
		}
		return time.Unix(n, 0).UTC(), nil
	}
	t, err := time.Parse(time.RFC3339, raw)
	if err != nil {
		return time.Time{}, validationError("from/to 需为 RFC3339（如 2026-12-31T00:00:00Z）或 Unix 秒时间戳")
	}
	return t.UTC(), nil
}

// parseTimelineWindow resolves the unified timeline window. Presets cover the
// past 24h…365d; custom from/to use the same overlap boundary rules as metrics.
// Default is the last 24 hours.
func parseTimelineWindow(q url.Values, now time.Time) (timelineWindow, error) {
	fromRaw := strings.TrimSpace(q.Get("from"))
	toRaw := strings.TrimSpace(q.Get("to"))
	rangeKey := strings.TrimSpace(q.Get("range"))
	if fromRaw != "" || toRaw != "" {
		if fromRaw == "" {
			return timelineWindow{}, validationError("自定义时间窗口必须提供 from；to 缺省为当前时间")
		}
		from, err := parseTimelineTime(fromRaw)
		if err != nil {
			return timelineWindow{}, err
		}
		// Keep sub-second precision so events written in the current second are
		// never excluded by a truncated upper bound.
		to := now.UTC()
		if toRaw != "" {
			to, err = parseTimelineTime(toRaw)
			if err != nil {
				return timelineWindow{}, err
			}
		}
		if !from.Before(to) {
			return timelineWindow{}, validationError("from 必须早于 to")
		}
		if to.Sub(from) > 10*365*24*time.Hour {
			return timelineWindow{}, validationError("时间线查询跨度不能超过 10 年")
		}
		return timelineWindow{RangeKey: "custom", From: from, To: to}, nil
	}
	if rangeKey == "" {
		rangeKey = "24h"
	}
	dur, ok := timelineRangePresets[rangeKey]
	if !ok {
		return timelineWindow{}, validationError("range 仅支持 24h、7d、30d、90d、180d、365d 或使用 from/to")
	}
	to := now.UTC()
	return timelineWindow{RangeKey: rangeKey, From: to.Add(-dur), To: to}, nil
}

func isAuditTimelineType(t string) bool {
	switch t {
	case "host", "action", "backup", "config", "audit":
		return true
	}
	return false
}

type tlArgs struct {
	vals []any
}

func (a *tlArgs) add(v any) string {
	a.vals = append(a.vals, v)
	return fmt.Sprintf("$%d", len(a.vals))
}

func clipRunes(s string, max int) string {
	s = strings.TrimSpace(strings.ReplaceAll(strings.ReplaceAll(s, "\n", " "), "\r", " "))
	r := []rune(s)
	if len(r) <= max {
		return s
	}
	return string(r[:max]) + "…"
}

func sortTimelineItems(items []timelineItem) {
	sort.SliceStable(items, func(i, j int) bool {
		if !items[i].TS.Equal(items[j].TS) {
			return items[i].TS.After(items[j].TS)
		}
		if items[i].Type != items[j].Type {
			return items[i].Type < items[j].Type
		}
		return items[i].RefID > items[j].RefID
	})
}

func alertEventTitle(evType string) string {
	switch evType {
	case "pending":
		return "告警待触发"
	case "firing":
		return "告警触发"
	case "resolved":
		return "告警已恢复"
	case "ack":
		return "告警已确认"
	case "notify":
		return "告警通知已入队"
	case "notification_suppressed":
		return "告警通知已抑制"
	case "silence":
		return "告警已静默"
	default:
		return "告警事件"
	}
}

func alertEventSeverity(evType, alertSeverity string) string {
	switch evType {
	case "resolved":
		return "resolved"
	case "pending", "firing":
		if alertSeverity != "" {
			return alertSeverity
		}
		return "warning"
	default:
		return "info"
	}
}

// serveUnifiedTimeline merges audit, alert lifecycle, threat and job events
// into one host-scoped chronological stream. Each source is bounded by limit
// and merged newest-first; a type filter narrows to the matching source.
func (svc *service) serveUnifiedTimeline(w http.ResponseWriter, r *http.Request) {
	p, ok := principalFrom(r)
	if !ok {
		api.WriteError(w, r, http.StatusUnauthorized, "auth.required", "请先登录")
		return
	}
	q := r.URL.Query()
	win, err := parseTimelineWindow(q, time.Now().UTC())
	if err != nil {
		svc.fail(w, r, err, "时间线查询失败")
		return
	}
	limit, err := parseBoundedInt(q.Get("limit"), 100, 1, 500, "limit")
	if err != nil {
		svc.fail(w, r, err, "时间线查询失败")
		return
	}
	hostID := strings.TrimSpace(q.Get("host_id"))
	if len(hostID) > 128 {
		svc.fail(w, r, validationError("host_id 长度不能超过 128 个字符"), "时间线查询失败")
		return
	}
	typeFilter := strings.TrimSpace(q.Get("type"))
	if typeFilter != "" && !validTimelineType(typeFilter) {
		svc.fail(w, r, validationError("type 仅支持 host、action、backup、config、audit、alert、threat 或 job"), "时间线查询失败")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
	defer cancel()
	items, err := svc.loadUnifiedTimeline(ctx, p, hostID, typeFilter, win, limit)
	if err != nil {
		svc.fail(w, r, err, "时间线查询失败")
		return
	}
	api.WriteJSON(w, http.StatusOK, map[string]any{
		"items": items, "range": win.RangeKey, "from": win.From, "to": win.To, "limit": limit,
	})
}

func (svc *service) loadUnifiedTimeline(ctx context.Context, p *auth.Principal, hostID, typeFilter string, win timelineWindow, limit int) ([]timelineItem, error) {
	all := make([]timelineItem, 0, limit)
	if typeFilter == "" || isAuditTimelineType(typeFilter) {
		items, err := svc.timelineAudit(ctx, p, hostID, typeFilter, win, limit)
		if err != nil {
			return nil, err
		}
		all = append(all, items...)
	}
	if typeFilter == "" || typeFilter == "alert" {
		items, err := svc.timelineAlerts(ctx, p, hostID, win, limit)
		if err != nil {
			return nil, err
		}
		all = append(all, items...)
	}
	if typeFilter == "" || typeFilter == "threat" {
		items, err := svc.timelineThreats(ctx, p, hostID, win, limit)
		if err != nil {
			return nil, err
		}
		all = append(all, items...)
	}
	if typeFilter == "" || typeFilter == "job" {
		items, err := svc.timelineJobs(ctx, p, hostID, win, limit)
		if err != nil {
			return nil, err
		}
		all = append(all, items...)
	}
	sortTimelineItems(all)
	if len(all) > limit {
		all = all[:limit]
	}
	return all, nil
}

func (svc *service) timelineAudit(ctx context.Context, p *auth.Principal, hostID, typeFilter string, win timelineWindow, limit int) ([]timelineItem, error) {
	args := &tlArgs{vals: []any{win.From, win.To}}
	conds := []string{"e.ts >= $1", "e.ts <= $2"}
	if hostID != "" {
		conds = append(conds, "e.host_id = "+args.add(hostID))
	}
	if typeFilter != "" {
		conds = append(conds, timelineTypeSQL+" = "+args.add(typeFilter))
	}
	if p != nil && !p.HasGlobalScope() {
		ph := args.add(sortedScopeGroups(p))
		conds = append(conds, fmt.Sprintf(
			"(e.host_id = '' OR EXISTS (SELECT 1 FROM config.hosts scope_h WHERE scope_h.id = e.host_id AND scope_h.group_id = ANY(%s::text[])))", ph))
	}
	limitArg := args.add(limit)
	query := `SELECT e.seq, e.ts, e.action, e.target_type, e.target_id, e.host_id,
		e.actor_id, e.actor_name, e.result, e.result_code, e.job_id, COALESCE(h.name, '')
		FROM audit.audit_events e
		LEFT JOIN config.hosts h ON h.id = e.host_id
		WHERE ` + strings.Join(conds, " AND ") + `
		ORDER BY e.ts DESC, e.seq DESC
		LIMIT ` + limitArg
	rows, err := svc.s.Store.Pool.Query(ctx, query, args.vals...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	items := make([]timelineItem, 0)
	for rows.Next() {
		var src timelineSource
		if err := rows.Scan(&src.Seq, &src.TS, &src.Action, &src.TargetType, &src.TargetID,
			&src.HostID, &src.ActorID, &src.ActorName, &src.Result, &src.ResultCode,
			&src.JobID, &src.HostName); err != nil {
			return nil, err
		}
		items = append(items, buildTimelineItem(src))
	}
	return items, rows.Err()
}

func (svc *service) timelineAlerts(ctx context.Context, p *auth.Principal, hostID string, win timelineWindow, limit int) ([]timelineItem, error) {
	args := &tlArgs{vals: []any{win.From, win.To}}
	conds := []string{"ev.ts >= $1", "ev.ts <= $2"}
	if hostID != "" {
		conds = append(conds, "a.host_id = "+args.add(hostID))
	}
	if p != nil && !p.HasGlobalScope() {
		ph := args.add(sortedScopeGroups(p))
		conds = append(conds, fmt.Sprintf(
			"(a.host_id IS NULL OR EXISTS (SELECT 1 FROM config.hosts scope_h WHERE scope_h.id = a.host_id AND scope_h.group_id = ANY(%s::text[])))", ph))
	}
	limitArg := args.add(limit)
	query := `SELECT ev.ts, ev.type, ev.message, ev.actor, a.id, a.summary, a.severity, a.status,
		COALESCE(a.host_id, ''), COALESCE(h.name, ''), COALESCE(r.name, '')
		FROM config.alert_events ev
		JOIN config.alert_instances a ON a.id = ev.alert_id
		JOIN config.alert_rules r ON r.id = a.rule_id
		LEFT JOIN config.hosts h ON h.id = a.host_id
		WHERE ` + strings.Join(conds, " AND ") + `
		ORDER BY ev.ts DESC, ev.id DESC
		LIMIT ` + limitArg
	rows, err := svc.s.Store.Pool.Query(ctx, query, args.vals...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	items := make([]timelineItem, 0)
	for rows.Next() {
		var ts time.Time
		var evType, message, actor, alertID, alertSummary, severity, status, hID, hName, ruleName string
		if err := rows.Scan(&ts, &evType, &message, &actor, &alertID, &alertSummary, &severity, &status,
			&hID, &hName, &ruleName); err != nil {
			return nil, err
		}
		summary := strings.TrimSpace(message)
		if alertSummary != "" && !strings.Contains(summary, alertSummary) {
			summary = strings.TrimSpace(summary + " · " + alertSummary)
		}
		if ruleName != "" {
			summary = strings.TrimSpace(summary + " · 规则：" + ruleName)
		}
		items = append(items, timelineItem{
			TS: ts.UTC(), Type: "alert", Severity: alertEventSeverity(evType, severity),
			Title: alertEventTitle(evType), Summary: clipRunes(summary, 360),
			HostID: hID, HostName: hName, Actor: actor,
			RefType: "alert", RefID: alertID,
		})
	}
	return items, rows.Err()
}

func (svc *service) timelineThreats(ctx context.Context, p *auth.Principal, hostID string, win timelineWindow, limit int) ([]timelineItem, error) {
	args := &tlArgs{vals: []any{win.From, win.To}}
	conds := []string{"t.ts >= $1", "t.ts <= $2"}
	if hostID != "" {
		conds = append(conds, "t.host_id = "+args.add(hostID))
	}
	if p != nil && !p.HasGlobalScope() {
		ph := args.add(sortedScopeGroups(p))
		conds = append(conds, fmt.Sprintf("h.group_id = ANY(%s::text[])", ph))
	}
	limitArg := args.add(limit)
	query := `SELECT t.id, t.ts, t.title, t.severity, t.type, t.status, t.description, t.host_id, COALESCE(h.name, '')
		FROM config.threat_alerts t
		JOIN config.hosts h ON h.id = t.host_id
		WHERE ` + strings.Join(conds, " AND ") + `
		ORDER BY t.ts DESC, t.id DESC
		LIMIT ` + limitArg
	rows, err := svc.s.Store.Pool.Query(ctx, query, args.vals...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	items := make([]timelineItem, 0)
	for rows.Next() {
		var id, title, severity, typ, status, description, hID, hName string
		var ts time.Time
		if err := rows.Scan(&id, &ts, &title, &severity, &typ, &status, &description, &hID, &hName); err != nil {
			return nil, err
		}
		summary := strings.TrimSpace(description)
		if summary == "" {
			summary = strings.TrimSpace(typ + " · " + status)
		}
		items = append(items, timelineItem{
			TS: ts.UTC(), Type: "threat", Severity: severity,
			Title: "威胁告警 · " + title, Summary: clipRunes(summary, 360),
			HostID: hID, HostName: hName, Actor: "system",
			RefType: "threat", RefID: id,
		})
	}
	return items, rows.Err()
}

func (svc *service) timelineJobs(ctx context.Context, p *auth.Principal, hostID string, win timelineWindow, limit int) ([]timelineItem, error) {
	args := &tlArgs{vals: []any{win.From, win.To}}
	tsExpr := "COALESCE(j.finished_at, j.started_at, j.created_at)"
	conds := []string{tsExpr + " >= $1", tsExpr + " <= $2"}
	if hostID != "" {
		conds = append(conds, "EXISTS (SELECT 1 FROM jobs.job_targets jt WHERE jt.job_id = j.id AND jt.host_id = "+args.add(hostID)+")")
	}
	if p != nil && !p.HasGlobalScope() {
		ph1 := args.add(sortedScopeGroups(p))
		ph2 := args.add(sortedScopeGroups(p))
		vis := fmt.Sprintf(`(EXISTS (SELECT 1 FROM jobs.job_targets jt JOIN config.hosts h ON h.id = jt.host_id WHERE jt.job_id = j.id AND h.group_id = ANY(%s::text[]))
			AND NOT EXISTS (SELECT 1 FROM jobs.job_targets jt JOIN config.hosts h ON h.id = jt.host_id WHERE jt.job_id = j.id AND NOT (h.group_id = ANY(%s::text[]))))`, ph1, ph2)
		self := make([]string, 0, 2)
		if p.UserID != "" {
			self = append(self, p.UserID)
		}
		if p.Username != "" && p.Username != p.UserID {
			self = append(self, p.Username)
		}
		if len(self) > 0 {
			conds = append(conds, fmt.Sprintf("(%s OR j.requested_by = ANY(%s::text[]))", vis, args.add(self)))
		} else {
			conds = append(conds, vis)
		}
	}
	limitArg := args.add(limit)
	query := `SELECT j.id, COALESCE(j.type, ''), j.title, j.status, COALESCE(j.summary, ''), COALESCE(j.requested_by, ''),
		` + tsExpr + `,
		(SELECT count(*) FROM jobs.job_targets jt WHERE jt.job_id = j.id),
		COALESCE((SELECT jt.host_id FROM jobs.job_targets jt WHERE jt.job_id = j.id ORDER BY jt.host_id LIMIT 1), ''),
		COALESCE((SELECT h2.name FROM config.hosts h2 WHERE h2.id = (SELECT jt.host_id FROM jobs.job_targets jt WHERE jt.job_id = j.id ORDER BY jt.host_id LIMIT 1)), ''),
		COALESCE(j.success_count, 0), COALESCE(j.failed_count, 0)
		FROM jobs.jobs j
		WHERE ` + strings.Join(conds, " AND ") + `
		ORDER BY ` + tsExpr + ` DESC, j.id DESC
		LIMIT ` + limitArg
	rows, err := svc.s.Store.Pool.Query(ctx, query, args.vals...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	items := make([]timelineItem, 0)
	for rows.Next() {
		var id, typ, title, status, summary, requestedBy string
		var ts time.Time
		var targetCount, successCount, failedCount int
		var singleHost, singleHostName string
		if err := rows.Scan(&id, &typ, &title, &status, &summary, &requestedBy, &ts,
			&targetCount, &singleHost, &singleHostName, &successCount, &failedCount); err != nil {
			return nil, err
		}
		severity := "info"
		switch status {
		case "failed", "timeout":
			severity = "warning"
		case "succeeded", "success":
			severity = "success"
		}
		hID, hName := "", ""
		if targetCount == 1 {
			hID, hName = singleHost, singleHostName
		}
		text := fmt.Sprintf("%s · 目标 %d · 成功 %d · 失败 %d", status, targetCount, successCount, failedCount)
		if summary != "" {
			text += " · " + summary
		}
		items = append(items, timelineItem{
			TS: ts.UTC(), Type: "job", Severity: severity, Title: "任务 · " + title,
			Summary: clipRunes(text, 360), HostID: hID, HostName: hName, Actor: requestedBy,
			RefType: "job", RefID: id,
		})
	}
	return items, rows.Err()
}
