package alerts

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/jackc/pgx/v5"
	"github.com/mkzhou1991/micro-ops/internal/api"
	"github.com/mkzhou1991/micro-ops/internal/auth"
)

var alertRangePresets = map[string]time.Duration{
	"24h":  24 * time.Hour,
	"7d":   7 * 24 * time.Hour,
	"30d":  30 * 24 * time.Hour,
	"90d":  90 * 24 * time.Hour,
	"180d": 180 * 24 * time.Hour,
	"365d": 365 * 24 * time.Hour,
}

func parseAlertTime(raw string) (time.Time, error) {
	if n, err := strconv.ParseInt(raw, 10, 64); err == nil {
		if n > 1e12 {
			return time.UnixMilli(n).UTC(), nil
		}
		return time.Unix(n, 0).UTC(), nil
	}
	t, err := time.Parse(time.RFC3339, raw)
	if err != nil {
		return time.Time{}, errors.New("invalid time")
	}
	return t.UTC(), nil
}

// parseAlertWindow parses history filters. An empty range and no from/to means
// "all history". Presets are relative to now. Custom from/to use overlap
// semantics: an alert matches when its lifetime intersects [from, to].
func parseAlertWindow(q url.Values, now time.Time) (rangeKey string, from, to *time.Time, msg string) {
	rangeKey = strings.TrimSpace(q.Get("range"))
	fromRaw := strings.TrimSpace(q.Get("from"))
	toRaw := strings.TrimSpace(q.Get("to"))
	if fromRaw != "" || toRaw != "" {
		if fromRaw == "" {
			return "", nil, nil, "自定义时间范围必须提供 from；to 缺省为当前时间"
		}
		f, err := parseAlertTime(fromRaw)
		if err != nil {
			return "", nil, nil, "from 需为 RFC3339 或 Unix 秒时间戳"
		}
		t := now.UTC().Truncate(time.Second)
		if toRaw != "" {
			t, err = parseAlertTime(toRaw)
			if err != nil {
				return "", nil, nil, "to 需为 RFC3339 或 Unix 秒时间戳"
			}
		}
		if !f.Before(t) {
			return "", nil, nil, "from 必须早于 to"
		}
		if t.Sub(f) > 10*365*24*time.Hour {
			return "", nil, nil, "告警查询跨度不能超过 10 年"
		}
		return "custom", &f, &t, ""
	}
	if rangeKey == "" || rangeKey == "all" {
		return "", nil, nil, ""
	}
	d, ok := alertRangePresets[rangeKey]
	if !ok {
		return "", nil, nil, "range 仅支持 24h、7d、30d、90d、180d、365d 或使用 from/to"
	}
	t := now.UTC().Truncate(time.Second)
	f := t.Add(-d)
	return rangeKey, &f, &t, ""
}

func queryIntDefault(raw string, def int) int {
	if strings.TrimSpace(raw) == "" {
		return def
	}
	n, err := strconv.Atoi(raw)
	if err != nil {
		return def
	}
	return n
}

func clampInt(v, lo, hi int) int {
	if v < lo {
		return lo
	}
	if v > hi {
		return hi
	}
	return v
}

func (e *Engine) handleListAlerts(w http.ResponseWriter, r *http.Request) {
	p := principalOf(r)
	q := r.URL.Query()
	page := clampInt(queryIntDefault(q.Get("page"), 1), 1, 100000)
	pageSize := clampInt(queryIntDefault(q.Get("page_size"), 20), 1, 100)
	status := strings.TrimSpace(q.Get("status"))
	severity := strings.TrimSpace(q.Get("severity"))
	hostID := strings.TrimSpace(q.Get("host_id"))
	rangeKey, from, to, windowMsg := parseAlertWindow(q, time.Now().UTC())
	if windowMsg != "" {
		api.WriteError(w, r, http.StatusUnprocessableEntity, "validation_failed", windowMsg)
		return
	}

	var where []string
	var args []any
	add := func(v any) string {
		args = append(args, v)
		return fmt.Sprintf("$%d", len(args))
	}
	if status != "" {
		switch status {
		case "active":
			where = append(where, "a.status IN ('pending','firing','acked')")
		case statusPending, statusFiring, statusAcked, statusResolved:
			where = append(where, "a.status = "+add(status))
		default:
			api.WriteError(w, r, http.StatusUnprocessableEntity, "validation_failed", "status 参数非法")
			return
		}
	}
	if severity != "" {
		if !validSeverities[severity] {
			api.WriteError(w, r, http.StatusUnprocessableEntity, "validation_failed", "severity 参数非法")
			return
		}
		where = append(where, "a.severity = "+add(severity))
	}
	if hostID != "" {
		where = append(where, "a.host_id = "+add(hostID))
	}
	if from != nil && to != nil {
		toArg := add(*to)
		fromArg := add(*from)
		where = append(where, "a.started_at <= "+toArg+" AND (a.resolved_at IS NULL OR a.resolved_at >= "+fromArg+")")
	}
	if clause, sargs, ok := scopeClause(p, "h", len(args)+1, "a.host_id"); ok {
		args = append(args, sargs...)
		where = append(where, strings.TrimPrefix(clause, " AND "))
	}
	whereSQL := ""
	if len(where) > 0 {
		whereSQL = " WHERE " + strings.Join(where, " AND ")
	}
	fromSQL := ` FROM config.alert_instances a
		JOIN config.alert_rules r ON r.id = a.rule_id
		LEFT JOIN config.hosts h ON h.id = a.host_id`

	var total int
	if err := e.s.Store.Pool.QueryRow(r.Context(), `SELECT count(*)`+fromSQL+whereSQL, args...).Scan(&total); err != nil {
		e.internalError(w, r, "告警列表查询失败", err)
		return
	}
	listArgs := append(append([]any{}, args...), pageSize, (page-1)*pageSize)
	limitArg := len(listArgs) - 1
	offsetArg := len(listArgs)
	query := `SELECT ` + alertColumns + fromSQL + whereSQL +
		fmt.Sprintf(` ORDER BY a.last_seen_at DESC, a.started_at DESC, a.id DESC LIMIT $%d OFFSET $%d`, limitArg, offsetArg)
	rows, err := e.s.Store.Pool.Query(r.Context(), query, listArgs...)
	if err != nil {
		e.internalError(w, r, "告警列表查询失败", err)
		return
	}
	defer rows.Close()
	items := make([]map[string]any, 0)
	for rows.Next() {
		item, err := scanAlertItem(rows)
		if err != nil {
			e.internalError(w, r, "告警列表查询失败", err)
			return
		}
		items = append(items, item.json())
	}
	if err := rows.Err(); err != nil {
		e.internalError(w, r, "告警列表查询失败", err)
		return
	}
	api.WriteJSON(w, http.StatusOK, map[string]any{
		"items": items, "total": total, "page": page, "page_size": pageSize,
		"range": rangeKey, "from": from, "to": to,
	})
}

func (e *Engine) queryAlertItem(ctx context.Context, p *auth.Principal, id string) (AlertItem, error) {
	args := []any{id}
	query := `SELECT ` + alertColumns + `
		FROM config.alert_instances a
		JOIN config.alert_rules r ON r.id = a.rule_id
		LEFT JOIN config.hosts h ON h.id = a.host_id
		WHERE a.id = $1`
	if clause, sargs, ok := scopeClause(p, "h", 2, "a.host_id"); ok {
		args = append(args, sargs...)
		query += clause
	}
	return scanAlertItem(e.s.Store.Pool.QueryRow(ctx, query, args...))
}

func (e *Engine) handleGetAlert(w http.ResponseWriter, r *http.Request) {
	p := principalOf(r)
	id := chi.URLParam(r, "id")
	item, err := e.queryAlertItem(r.Context(), p, id)
	if errors.Is(err, pgx.ErrNoRows) {
		api.WriteError(w, r, http.StatusNotFound, "not_found", "告警不存在或不在当前账号范围内")
		return
	}
	if err != nil {
		e.internalError(w, r, "告警详情查询失败", err)
		return
	}
	rule, err := scanRule(e.s.Store.Pool.QueryRow(r.Context(),
		`SELECT `+ruleColumns+` FROM config.alert_rules WHERE id = $1`, item.RuleID))
	if err != nil {
		e.internalError(w, r, "告警详情查询失败", err)
		return
	}
	const maxEvents = 1000
	rows, err := e.s.Store.Pool.Query(r.Context(),
		`SELECT id, ts, type, message, actor FROM config.alert_events WHERE alert_id = $1
		 ORDER BY ts DESC, id DESC LIMIT $2`, id, maxEvents+1)
	if err != nil {
		e.internalError(w, r, "告警事件查询失败", err)
		return
	}
	defer rows.Close()
	events := make([]map[string]any, 0)
	for rows.Next() {
		var evID int64
		var ts time.Time
		var typ, message, actor string
		if err := rows.Scan(&evID, &ts, &typ, &message, &actor); err != nil {
			e.internalError(w, r, "告警事件查询失败", err)
			return
		}
		events = append(events, map[string]any{
			"id": evID, "ts": ts, "type": typ, "message": message, "actor": actor,
		})
	}
	if err := rows.Err(); err != nil {
		e.internalError(w, r, "告警事件查询失败", err)
		return
	}
	eventsTruncated := len(events) > maxEvents
	if eventsTruncated {
		events = events[:maxEvents]
	}
	// Query is newest-first to bound large histories; reverse for the
	// chronological event stream expected by alert detail pages.
	for i, j := 0, len(events)-1; i < j; i, j = i+1, j-1 {
		events[i], events[j] = events[j], events[i]
	}
	resp := item.json()
	resp["rule"] = rule.json()
	resp["events"] = events
	resp["events_truncated"] = eventsTruncated
	api.WriteJSON(w, http.StatusOK, resp)
}

type lockedAlert struct {
	inst        AlertInstance
	ruleName    string
	hostName    string
	hostGroupID *string
}

// lockAlertForWrite loads and row-locks an alert inside the caller's
// transaction, enforcing the principal's host-group scope at the same time.
func (e *Engine) lockAlertForWrite(ctx context.Context, tx pgx.Tx, p *auth.Principal, id string) (*lockedAlert, error) {
	args := []any{id}
	query := `SELECT a.id, a.rule_id, a.host_id, a.status, a.severity, a.summary, a.labels_json,
			a.value, a.threshold, a.started_at, a.last_seen_at, a.last_notified_at,
			a.acked_by, a.acked_at, a.resolved_at, a.silence_until,
			r.name, COALESCE(h.name, ''), h.group_id
		FROM config.alert_instances a
		JOIN config.alert_rules r ON r.id = a.rule_id
		LEFT JOIN config.hosts h ON h.id = a.host_id
		WHERE a.id = $1`
	if clause, sargs, ok := scopeClause(p, "h", 2, "a.host_id"); ok {
		args = append(args, sargs...)
		query += clause
	}
	query += " FOR UPDATE OF a"
	la := &lockedAlert{}
	err := tx.QueryRow(ctx, query, args...).Scan(
		&la.inst.ID, &la.inst.RuleID, &la.inst.HostID, &la.inst.Status, &la.inst.Severity,
		&la.inst.Summary, &la.inst.LabelsJSON, &la.inst.Value, &la.inst.Threshold,
		&la.inst.StartedAt, &la.inst.LastSeenAt, &la.inst.LastNotifiedAt,
		&la.inst.AckedBy, &la.inst.AckedAt, &la.inst.ResolvedAt, &la.inst.SilenceUntil,
		&la.ruleName, &la.hostName, &la.hostGroupID,
	)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, errAlertNotFound
	}
	if err != nil {
		return nil, err
	}
	return la, nil
}

func (la *lockedAlert) hostIDString() string {
	if la == nil || la.inst.HostID == nil {
		return ""
	}
	return *la.inst.HostID
}

func (e *Engine) handleAckAlert(w http.ResponseWriter, r *http.Request) {
	p := principalOf(r)
	id := chi.URLParam(r, "id")
	var req struct{}
	if err := api.DecodeOptionalJSON(r, &req); err != nil {
		api.WriteError(w, r, http.StatusUnprocessableEntity, "validation_failed", "请求格式错误")
		return
	}
	now := time.Now().UTC()
	actor := principalName(p)
	err := e.s.Store.InTx(r.Context(), func(tx pgx.Tx) error {
		la, err := e.lockAlertForWrite(r.Context(), tx, p, id)
		if err != nil {
			return err
		}
		if la.inst.Status != statusFiring && la.inst.Status != statusAcked {
			return newAPIError(http.StatusConflict, "conflict", "仅 firing 或 acked 状态的告警可确认")
		}
		if _, err := tx.Exec(r.Context(),
			`UPDATE config.alert_instances SET status='acked', acked_by=$2, acked_at=$3 WHERE id=$1`,
			id, actor, now); err != nil {
			return err
		}
		if _, err := tx.Exec(r.Context(),
			`INSERT INTO config.alert_events(alert_id, ts, type, message, actor) VALUES ($1,$2,'ack',$3,$4)`,
			id, now, "告警已确认", actor); err != nil {
			return err
		}
		return auditTx(r.Context(), tx, p, "ALERT_ACK", "alert", id, la.hostIDString(), map[string]any{
			"alert_id": id, "rule_id": la.inst.RuleID, "summary": la.inst.Summary, "status": "acked",
		})
	})
	if err != nil {
		e.writeError(w, r, err)
		return
	}
	item, err := e.queryAlertItem(r.Context(), p, id)
	if err != nil {
		e.internalError(w, r, "告警确认结果查询失败", err)
		return
	}
	resp := item.json()
	resp["ok"] = true
	api.WriteJSON(w, http.StatusOK, resp)
}

func (e *Engine) handleSilenceAlert(w http.ResponseWriter, r *http.Request) {
	p := principalOf(r)
	id := chi.URLParam(r, "id")
	var req struct {
		Minutes int    `json:"minutes"`
		Reason  string `json:"reason"`
	}
	if err := api.DecodeJSON(r, &req); err != nil {
		api.WriteError(w, r, http.StatusUnprocessableEntity, "validation_failed", "请求格式错误")
		return
	}
	reason := strings.TrimSpace(req.Reason)
	if req.Minutes < 1 || req.Minutes > 10080 || reason == "" || len(reason) > 512 {
		api.WriteError(w, r, http.StatusUnprocessableEntity, "validation_failed", "静默时长需为 1-10080 分钟，且必须填写原因")
		return
	}
	now := time.Now().UTC()
	until := now.Add(time.Duration(req.Minutes) * time.Minute)
	silenceID := newID("sil")
	err := e.s.Store.InTx(r.Context(), func(tx pgx.Tx) error {
		la, err := e.lockAlertForWrite(r.Context(), tx, p, id)
		if err != nil {
			return err
		}
		if _, err := tx.Exec(r.Context(),
			`UPDATE config.alert_instances SET silence_until=$2 WHERE id=$1`, id, until); err != nil {
			return err
		}
		if _, err := tx.Exec(r.Context(), `INSERT INTO config.silences
			(id, target_type, target_id, starts_at, ends_at, reason, created_by, enabled, created_at)
			VALUES ($1,'alert',$2,$3,$4,$5,$6,true,$3)`,
			silenceID, id, now, until, reason, principalName(p)); err != nil {
			return err
		}
		return auditTx(r.Context(), tx, p, "ALERT_SILENCE", "alert", id, la.hostIDString(), map[string]any{
			"alert_id": id, "rule_id": la.inst.RuleID, "silence_id": silenceID,
			"minutes": req.Minutes, "reason": reason, "until": until,
		})
	})
	if err != nil {
		e.writeError(w, r, err)
		return
	}
	item, err := e.queryAlertItem(r.Context(), p, id)
	if err != nil {
		e.internalError(w, r, "告警静默结果查询失败", err)
		return
	}
	resp := item.json()
	resp["ok"] = true
	resp["silence_until"] = until
	resp["silence_id"] = silenceID
	api.WriteJSON(w, http.StatusOK, resp)
}

type silenceJSON struct {
	ID         string    `json:"id"`
	TargetType string    `json:"target_type"`
	TargetID   string    `json:"target_id"`
	StartsAt   time.Time `json:"starts_at"`
	EndsAt     time.Time `json:"ends_at"`
	Reason     string    `json:"reason"`
	CreatedBy  string    `json:"created_by"`
	Enabled    bool      `json:"enabled"`
	CreatedAt  time.Time `json:"created_at"`
}

func scanSilence(scanner interface{ Scan(dest ...any) error }) (silenceJSON, error) {
	var s silenceJSON
	err := scanner.Scan(&s.ID, &s.TargetType, &s.TargetID, &s.StartsAt, &s.EndsAt,
		&s.Reason, &s.CreatedBy, &s.Enabled, &s.CreatedAt)
	return s, err
}

const silenceColumns = `id, target_type, target_id, starts_at, ends_at, reason, created_by, enabled, created_at`

func (e *Engine) handleListSilences(w http.ResponseWriter, r *http.Request) {
	includeExpired := r.URL.Query().Get("include_expired")
	include := includeExpired == "1" || strings.EqualFold(includeExpired, "true")
	query := `SELECT ` + silenceColumns + ` FROM config.silences`
	if !include {
		query += ` WHERE ends_at > now()`
	}
	query += ` ORDER BY created_at DESC, id DESC LIMIT 500`
	rows, err := e.s.Store.Pool.Query(r.Context(), query)
	if err != nil {
		e.internalError(w, r, "静默规则查询失败", err)
		return
	}
	defer rows.Close()
	now := time.Now().UTC()
	items := make([]map[string]any, 0)
	for rows.Next() {
		s, err := scanSilence(rows)
		if err != nil {
			e.internalError(w, r, "静默规则查询失败", err)
			return
		}
		items = append(items, map[string]any{
			"id": s.ID, "target_type": s.TargetType, "target_id": s.TargetID,
			"starts_at": s.StartsAt, "ends_at": s.EndsAt, "reason": s.Reason,
			"created_by": s.CreatedBy, "enabled": s.Enabled, "created_at": s.CreatedAt,
			"active": s.Enabled && !now.Before(s.StartsAt) && now.Before(s.EndsAt),
		})
	}
	if err := rows.Err(); err != nil {
		e.internalError(w, r, "静默规则查询失败", err)
		return
	}
	api.WriteJSON(w, http.StatusOK, map[string]any{"items": items})
}

var validSilenceTargets = map[string]bool{"alert": true, "host": true, "rule": true, "group": true}

func (e *Engine) handleCreateSilence(w http.ResponseWriter, r *http.Request) {
	p := principalOf(r)
	var req struct {
		TargetType string `json:"target_type"`
		TargetID   string `json:"target_id"`
		RuleID     string `json:"rule_id"`
		HostID     string `json:"host_id"`
		Minutes    int    `json:"minutes"`
		Reason     string `json:"reason"`
	}
	if err := api.DecodeJSON(r, &req); err != nil {
		api.WriteError(w, r, http.StatusUnprocessableEntity, "validation_failed", "请求格式错误")
		return
	}
	req.TargetType = strings.TrimSpace(req.TargetType)
	req.TargetID = strings.TrimSpace(req.TargetID)
	req.RuleID = strings.TrimSpace(req.RuleID)
	req.HostID = strings.TrimSpace(req.HostID)
	// Accept both the explicit target_type/target_id contract and the web
	// console's convenience form {host_id? , rule_id? , minutes, reason}.
	if req.TargetType == "" && req.TargetID == "" {
		if req.HostID != "" {
			req.TargetType, req.TargetID = "host", req.HostID
		} else if req.RuleID != "" {
			req.TargetType, req.TargetID = "rule", req.RuleID
		}
	}
	req.Reason = strings.TrimSpace(req.Reason)
	if !validSilenceTargets[req.TargetType] {
		api.WriteError(w, r, http.StatusUnprocessableEntity, "validation_failed", "target_type 必须为 alert、host、rule 或 group")
		return
	}
	if req.TargetID == "" || len(req.TargetID) > 128 {
		api.WriteError(w, r, http.StatusUnprocessableEntity, "validation_failed", "target_id 不能为空且长度不超过 128")
		return
	}
	if req.Minutes < 1 || req.Minutes > 10080 || req.Reason == "" || len(req.Reason) > 512 {
		api.WriteError(w, r, http.StatusUnprocessableEntity, "validation_failed", "静默时长需为 1-10080 分钟，且必须填写原因")
		return
	}
	now := time.Now().UTC()
	ends := now.Add(time.Duration(req.Minutes) * time.Minute)
	id := newID("sil")
	hostID := ""
	if req.TargetType == "host" {
		hostID = req.TargetID
	}
	err := e.s.Store.InTx(r.Context(), func(tx pgx.Tx) error {
		if _, err := tx.Exec(r.Context(), `INSERT INTO config.silences
			(id, target_type, target_id, starts_at, ends_at, reason, created_by, enabled, created_at)
			VALUES ($1,$2,$3,$4,$5,$6,$7,true,$4)`,
			id, req.TargetType, req.TargetID, now, ends, req.Reason, principalName(p)); err != nil {
			return err
		}
		return auditTx(r.Context(), tx, p, "SILENCE_CREATED", "silence", id, hostID, map[string]any{
			"silence_id": id, "target_type": req.TargetType, "target_id": req.TargetID,
			"minutes": req.Minutes, "reason": req.Reason, "ends_at": ends,
		})
	})
	if err != nil {
		e.writeError(w, r, err)
		return
	}
	api.WriteJSON(w, http.StatusCreated, map[string]any{
		"id": id, "target_type": req.TargetType, "target_id": req.TargetID,
		"starts_at": now, "ends_at": ends, "reason": req.Reason,
		"created_by": principalName(p), "enabled": true, "created_at": now,
		"active": true,
	})
}

func (e *Engine) handleDeleteSilence(w http.ResponseWriter, r *http.Request) {
	p := principalOf(r)
	id := chi.URLParam(r, "id")
	var targetType, targetID, reason string
	err := e.s.Store.InTx(r.Context(), func(tx pgx.Tx) error {
		err := tx.QueryRow(r.Context(),
			`DELETE FROM config.silences WHERE id=$1 RETURNING target_type, target_id, reason`, id).
			Scan(&targetType, &targetID, &reason)
		if errors.Is(err, pgx.ErrNoRows) {
			return newAPIError(http.StatusNotFound, "not_found", "静默规则不存在")
		}
		if err != nil {
			return err
		}
		if targetType == "alert" {
			// Removing an alert-level silence must also release the instance
			// field set by POST /alerts/{id}/silence.
			if _, err := tx.Exec(r.Context(),
				`UPDATE config.alert_instances SET silence_until=NULL WHERE id=$1`, targetID); err != nil {
				return err
			}
		}
		hostID := ""
		if targetType == "host" {
			hostID = targetID
		}
		return auditTx(r.Context(), tx, p, "SILENCE_DELETED", "silence", id, hostID, map[string]any{
			"silence_id": id, "target_type": targetType, "target_id": targetID, "reason": reason,
		})
	})
	if err != nil {
		e.writeError(w, r, err)
		return
	}
	api.WriteJSON(w, http.StatusOK, map[string]any{"ok": true, "id": id})
}
