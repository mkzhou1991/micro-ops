package iam

import (
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/mkzhou1991/micro-ops/internal/api"
)

const timelineTypeSQL = `(CASE
	WHEN starts_with(e.action, 'HOST_') THEN 'host'
	WHEN starts_with(e.action, 'ACTION_') OR starts_with(e.action, 'JOB_') OR starts_with(e.action, 'TERMINAL_')
		THEN 'action'
	WHEN starts_with(e.action, 'BACKUP_') OR starts_with(e.action, 'RESTORE_') THEN 'backup'
	WHEN starts_with(e.action, 'AUDIT_') THEN 'audit'
	WHEN e.target_type = 'host' THEN 'host'
	WHEN e.target_type IN ('job', 'action') THEN 'action'
	WHEN e.target_type IN ('backup', 'backup_run', 'backup_policy', 'restore_drill') THEN 'backup'
	ELSE 'config'
END)`

type timelineItem struct {
	TS       time.Time `json:"ts"`
	Type     string    `json:"type"`
	Severity string    `json:"severity"`
	Title    string    `json:"title"`
	Summary  string    `json:"summary"`
	HostID   string    `json:"host_id"`
	HostName string    `json:"host_name"`
	Actor    string    `json:"actor"`
	RefType  string    `json:"ref_type"`
	RefID    string    `json:"ref_id"`
}

type timelineSource struct {
	Seq        int64
	TS         time.Time
	Action     string
	TargetType string
	TargetID   string
	HostID     string
	HostName   string
	ActorID    string
	ActorName  string
	Result     string
	ResultCode string
	JobID      string
}

func validTimelineType(t string) bool {
	switch t {
	case "host", "action", "backup", "config", "audit":
		return true
	default:
		return false
	}
}

func timelineTypeFor(action, targetType string) string {
	switch {
	case strings.HasPrefix(action, "HOST_"):
		return "host"
	case strings.HasPrefix(action, "ACTION_") || strings.HasPrefix(action, "JOB_") ||
		strings.HasPrefix(action, "TERMINAL_"):
		return "action"
	case strings.HasPrefix(action, "BACKUP_") || strings.HasPrefix(action, "RESTORE_"):
		return "backup"
	case strings.HasPrefix(action, "AUDIT_"):
		return "audit"
	case targetType == "host":
		return "host"
	case targetType == "job" || targetType == "action":
		return "action"
	case targetType == "backup" || targetType == "backup_run" ||
		targetType == "backup_policy" || targetType == "restore_drill":
		return "backup"
	default:
		return "config"
	}
}

func timelineSeverity(result string) string {
	if result == "" || result == "success" {
		return "info"
	}
	return "warning"
}

var timelineTitles = map[string]string{
	"HOST_APPROVED":            "主机已批准",
	"HOST_REJECTED":            "主机已拒绝",
	"HOST_REVOKED":             "主机已吊销",
	"HOST_UPDATED":             "主机信息已更新",
	"HOST_CAPABILITY_CHANGED":  "主机能力已变更",
	"HOST_MAINTENANCE":         "主机维护模式变更",
	"ACTION_EXECUTE":           "动作已执行",
	"ACTION_DENIED":            "动作被拒绝",
	"JOB_RESULT":               "任务结果",
	"BACKUP_CREATED":           "备份已创建",
	"RESTORE_CREATED":          "恢复任务已创建",
	"SETTINGS_UPDATED":         "系统设置已更新",
	"USER_CREATED":             "用户已创建",
	"USER_UPDATED":             "用户已更新",
	"USER_PASSWORD_RESET":      "用户密码已重置",
	"USER_TOTP_RESET":          "用户 TOTP 已重置",
	"API_TOKEN_CREATED":        "API Token 已创建",
	"API_TOKEN_REVOKED":        "API Token 已吊销",
	"AUTH_LOGIN_SUCCESS":       "登录成功",
	"AUTH_LOGIN_FAILED":        "登录失败",
	"AUTH_LOGOUT":              "已退出登录",
	"PASSWORD_CHANGED":         "密码已修改",
	"SETUP_INIT":               "系统已初始化",
	"ENROLLMENT_TOKEN_CREATED": "注册 Token 已创建",
	"ENROLLMENT_TOKEN_REVOKED": "注册 Token 已吊销",
	"AUDIT_EXPORTED":           "审计已导出",
	"AUDIT_ANCHOR_CREATED":     "审计锚点已生成",
	"ACCESS_DENIED":            "访问被拒绝",
}

func timelineTitleFor(action string) string {
	if title, ok := timelineTitles[action]; ok {
		return title
	}
	if action == "" {
		return "系统事件"
	}
	return action
}

// buildTimelineItem maps an audit row into the timeline DTO using only
// action/target/result metadata. Raw audit params are never included.
func buildTimelineItem(src timelineSource) timelineItem {
	typ := timelineTypeFor(src.Action, src.TargetType)
	refType, refID := src.TargetType, src.TargetID
	if refType == "" && refID == "" && src.JobID != "" {
		refType, refID = "job", src.JobID
	}
	actor := src.ActorName
	if actor == "" {
		actor = src.ActorID
	}
	parts := []string{"操作 " + src.Action}
	target := refType
	if refType != "" && refID != "" {
		target = refType + "/" + refID
	} else if refType == "" {
		target = refID
	}
	if target != "" {
		parts = append(parts, "目标 "+target)
	}
	if src.Result != "" && src.Result != "success" {
		result := src.Result
		if src.ResultCode != "" {
			result += " (" + src.ResultCode + ")"
		}
		parts = append(parts, "结果 "+result)
	}
	return timelineItem{
		TS:       src.TS.UTC(),
		Type:     typ,
		Severity: timelineSeverity(src.Result),
		Title:    timelineTitleFor(src.Action),
		Summary:  strings.Join(parts, "；"),
		HostID:   src.HostID,
		HostName: src.HostName,
		Actor:    actor,
		RefType:  refType,
		RefID:    refID,
	}
}

func (svc *service) handleTimeline(w http.ResponseWriter, r *http.Request) {
	p, ok := principalFrom(r)
	if !ok {
		api.WriteError(w, r, http.StatusUnauthorized, "auth.required", "请先登录")
		return
	}
	q := r.URL.Query()
	rangeKey := strings.TrimSpace(q.Get("range"))
	var window time.Duration
	switch rangeKey {
	case "", "24h":
		window = 24 * time.Hour
	case "7d":
		window = 7 * 24 * time.Hour
	default:
		svc.fail(w, r, validationError("range 仅支持 24h 或 7d"), "时间线查询失败")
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
		svc.fail(w, r, validationError("type 仅支持 host、action、backup、config 或 audit"), "时间线查询失败")
		return
	}

	args := []any{time.Now().UTC().Add(-window)}
	conds := []string{"e.ts >= $1"}
	add := func(v any) string {
		args = append(args, v)
		return fmt.Sprintf("$%d", len(args))
	}
	if hostID != "" {
		conds = append(conds, "e.host_id = "+add(hostID))
	}
	if typeFilter != "" {
		conds = append(conds, timelineTypeSQL+" = "+add(typeFilter))
	}
	if p != nil && !p.HasGlobalScope() {
		ph := add(sortedScopeGroups(p))
		conds = append(conds, fmt.Sprintf(
			"(e.host_id = '' OR EXISTS (SELECT 1 FROM config.hosts scope_h WHERE scope_h.id = e.host_id AND scope_h.group_id = ANY(%s::text[])))", ph))
	}
	limitPlaceholder := add(limit)
	query := `SELECT e.seq, e.ts, e.action, e.target_type, e.target_id, e.host_id,
		e.actor_id, e.actor_name, e.result, e.result_code, e.job_id, COALESCE(h.name, '')
		FROM audit.audit_events e
		LEFT JOIN config.hosts h ON h.id = e.host_id
		WHERE ` + strings.Join(conds, " AND ") + `
		ORDER BY e.ts DESC, e.seq DESC
		LIMIT ` + limitPlaceholder
	rows, err := svc.s.Store.Pool.Query(r.Context(), query, args...)
	if err != nil {
		svc.fail(w, r, err, "时间线查询失败")
		return
	}
	defer rows.Close()
	items := make([]timelineItem, 0)
	for rows.Next() {
		var src timelineSource
		if err := rows.Scan(&src.Seq, &src.TS, &src.Action, &src.TargetType, &src.TargetID,
			&src.HostID, &src.ActorID, &src.ActorName, &src.Result, &src.ResultCode,
			&src.JobID, &src.HostName); err != nil {
			svc.fail(w, r, err, "时间线查询失败")
			return
		}
		items = append(items, buildTimelineItem(src))
	}
	if err := rows.Err(); err != nil {
		svc.fail(w, r, err, "时间线查询失败")
		return
	}
	api.WriteJSON(w, http.StatusOK, map[string]any{"items": items})
}
