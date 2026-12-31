package dashboard

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/mkzhou1991/micro-ops/internal/api"
	"github.com/mkzhou1991/micro-ops/internal/auth"
)

type summaryCounts struct {
	HostsTotal        int    `json:"hosts_total"`
	Online            int    `json:"online"`
	Offline           int    `json:"offline"`
	Pending           int    `json:"pending"`
	AlertsActive      int    `json:"alerts_active"`
	AlertsCritical    int    `json:"alerts_critical"`
	AlertsWarning     int    `json:"alerts_warning"`
	CertsExpiring     int    `json:"certs_expiring"`
	ThreatsOpen       int    `json:"threats_open"`
	JobsActive        int    `json:"jobs_active"`
	JobsQueued        int    `json:"jobs_queued"`
	BackupsLastStatus string `json:"backups_last_status"`
}

type summaryGroup struct {
	ID            string   `json:"id"`
	Name          string   `json:"name"`
	Env           string   `json:"env"`
	Total         int      `json:"total"`
	Online        int      `json:"online"`
	Offline       int      `json:"offline"`
	Pending       int      `json:"pending"`
	AlertsActive  int      `json:"alerts_active"`
	CPUPercent    *float64 `json:"cpu_percent"`
	MemoryPercent *float64 `json:"memory_percent"`
	DiskPercent   *float64 `json:"disk_percent"`
}

type hostsPreview struct {
	Items    []map[string]any `json:"items"`
	Total    int              `json:"total"`
	Page     int              `json:"page"`
	PageSize int              `json:"page_size"`
}

type alertPreview struct {
	ID         string    `json:"id"`
	RuleName   string    `json:"rule_name"`
	HostID     *string   `json:"host_id"`
	HostName   string    `json:"host_name"`
	Severity   string    `json:"severity"`
	Status     string    `json:"status"`
	Summary    string    `json:"summary"`
	Value      *float64  `json:"value"`
	Threshold  *float64  `json:"threshold"`
	StartedAt  time.Time `json:"started_at"`
	LastSeenAt time.Time `json:"last_seen_at"`
}

type threatPreview struct {
	ID       string    `json:"id"`
	Title    string    `json:"title"`
	Type     string    `json:"type"`
	Severity string    `json:"severity"`
	Status   string    `json:"status"`
	HostID   string    `json:"host_id"`
	HostName string    `json:"host_name"`
	TS       time.Time `json:"ts"`
}

type recentJob struct {
	ID           string     `json:"id"`
	Type         string     `json:"type"`
	Title        string     `json:"title"`
	Status       string     `json:"status"`
	RequestedBy  string     `json:"requested_by"`
	RiskLevel    string     `json:"risk_level,omitempty"`
	TargetCount  int        `json:"target_count"`
	SuccessCount int        `json:"success_count"`
	FailedCount  int        `json:"failed_count"`
	CreatedAt    time.Time  `json:"created_at"`
	StartedAt    *time.Time `json:"started_at,omitempty"`
	FinishedAt   *time.Time `json:"finished_at"`
	Summary      string     `json:"summary"`
}

type recentChange struct {
	ID         string    `json:"id"`
	Seq        int64     `json:"seq"`
	TS         time.Time `json:"ts"`
	Action     string    `json:"action"`
	ActorName  string    `json:"actor_name"`
	ActorType  string    `json:"actor_type"`
	TargetType string    `json:"target_type"`
	TargetID   string    `json:"target_id"`
	HostID     string    `json:"host_id"`
	Result     string    `json:"result"`
	ResultCode string    `json:"result_code"`
	RequestID  string    `json:"request_id"`
	Summary    string    `json:"summary"`
}

type summaryResponse struct {
	GeneratedAt    time.Time        `json:"generated_at"`
	Range          string           `json:"range"`
	Counts         summaryCounts    `json:"counts"`
	Groups         []summaryGroup   `json:"groups"`
	Attention      []map[string]any `json:"attention"`
	AttentionTotal int              `json:"attention_total"`
	HostsPreview   hostsPreview     `json:"hosts_preview"`
	AlertsPreview  []alertPreview   `json:"alerts_preview"`
	ThreatsPreview []threatPreview  `json:"threats_preview"`
	RecentJobs     []recentJob      `json:"recent_jobs"`
	RecentChanges  []recentChange   `json:"recent_changes"`
}

// recentChangeFamilies limits the change feed to audit families that describe
// platform/host changes instead of noisy read/authentication events.
var recentChangeFamilies = []string{"HOST", "ACTION", "JOB", "BACKUP", "THREAT", "PROBE", "PORT", "ACL", "ALERT"}

func selfIdentifiers(p *auth.Principal) []string {
	if p == nil {
		return nil
	}
	out := make([]string, 0, 2)
	if p.UserID != "" {
		out = append(out, p.UserID)
	}
	if p.Username != "" && p.Username != p.UserID {
		out = append(out, p.Username)
	}
	return out
}

// filterAttention keeps only hosts that actually carry risk reasons (offline,
// active alerts or resource thresholds) and returns at most limit of them in
// the original risk order. It never pads the result with risk-free hosts.
func filterAttention(items []map[string]any, limit int) []map[string]any {
	out := make([]map[string]any, 0, limit)
	if limit <= 0 {
		return out
	}
	for _, it := range items {
		if !hostHasRisk(it) {
			continue
		}
		out = append(out, it)
		if len(out) >= limit {
			break
		}
	}
	return out
}

func hostHasRisk(item map[string]any) bool {
	if item == nil {
		return false
	}
	switch reasons := item["risk_reasons"].(type) {
	case []string:
		return len(reasons) > 0
	case []any:
		return len(reasons) > 0
	}
	switch score := item["risk_score"].(type) {
	case int:
		return score > 0
	case int64:
		return score > 0
	case float64:
		return score > 0
	}
	return false
}

func (h *handler) handleSummary(w http.ResponseWriter, r *http.Request) {
	p, ok := auth.FromContext(r.Context())
	if !ok {
		api.WriteError(w, r, http.StatusUnauthorized, "auth.required", "请先登录")
		return
	}
	q := r.URL.Query()
	rangeKey, _, ok := parseRange(q.Get("range"), summaryRanges)
	if !ok {
		api.WriteError(w, r, http.StatusUnprocessableEntity, "validation_failed", "range 参数非法，可选 1h / 6h / 24h")
		return
	}
	sc := newHostScope(p, q.Get("group"), q.Get("env"))
	ctx := r.Context()

	counts, err := h.summaryCounts(ctx, sc, p)
	if err != nil {
		h.warn("dashboard summary counts failed", "error", err)
		h.internalError(w, r, "总览摘要统计查询失败")
		return
	}
	groups, err := h.summaryGroups(ctx, sc)
	if err != nil {
		h.warn("dashboard summary groups failed", "error", err)
		h.internalError(w, r, "总览分组统计查询失败")
		return
	}
	hosts, hostsTotal, err := h.s.QueryHostItems(r, p, "approved", "", sc.group, sc.env, "all", "risk", 1, 20)
	if err != nil {
		h.warn("dashboard summary hosts preview failed", "error", err)
		h.internalError(w, r, "总览主机预览查询失败")
		return
	}
	attention := filterAttention(hosts, 6)
	attentionTotal, err := h.attentionTotal(ctx, sc)
	if err != nil {
		h.warn("dashboard summary attention total failed", "error", err)
		h.internalError(w, r, "总览关注主机统计失败")
		return
	}
	alerts, err := h.summaryAlertsPreview(ctx, sc)
	if err != nil {
		h.warn("dashboard summary alerts preview failed", "error", err)
		h.internalError(w, r, "总览告警预览查询失败")
		return
	}
	threats, err := h.summaryThreatsPreview(ctx, sc)
	if err != nil {
		h.warn("dashboard summary threats preview failed", "error", err)
		h.internalError(w, r, "总览威胁预览查询失败")
		return
	}
	jobs, err := h.summaryRecentJobs(ctx, sc, p)
	if err != nil {
		h.warn("dashboard summary recent jobs failed", "error", err)
		h.internalError(w, r, "总览最近任务查询失败")
		return
	}
	changes, err := h.summaryRecentChanges(ctx, sc)
	if err != nil {
		h.warn("dashboard summary recent changes failed", "error", err)
		h.internalError(w, r, "总览最近变更查询失败")
		return
	}

	api.WriteJSON(w, http.StatusOK, summaryResponse{
		GeneratedAt:    time.Now().UTC(),
		Range:          rangeKey,
		Counts:         counts,
		Groups:         groups,
		Attention:      attention,
		AttentionTotal: attentionTotal,
		HostsPreview: hostsPreview{
			Items:    hosts,
			Total:    hostsTotal,
			Page:     1,
			PageSize: 20,
		},
		AlertsPreview:  alerts,
		ThreatsPreview: threats,
		RecentJobs:     jobs,
		RecentChanges:  changes,
	})
}

func (h *handler) summaryCounts(ctx context.Context, sc hostScope, p *auth.Principal) (summaryCounts, error) {
	var c summaryCounts
	pool := h.s.Store.Pool

	// Host counts: approved (online/offline) + pending; revoked/rejected are
	// excluded exactly like the /hosts approved + pending tabs.
	{
		a := &argList{}
		conds := append([]string{"h.status IN ('online','offline','pending')"}, sc.hostWhere("h", a)...)
		query := `SELECT count(*)::int,
			count(*) FILTER (WHERE h.status = 'online')::int,
			count(*) FILTER (WHERE h.status = 'offline')::int,
			count(*) FILTER (WHERE h.status = 'pending')::int
			FROM config.hosts h WHERE ` + strings.Join(conds, " AND ")
		if err := pool.QueryRow(ctx, query, a.args...).Scan(&c.HostsTotal, &c.Online, &c.Offline, &c.Pending); err != nil {
			return c, fmt.Errorf("host counts: %w", err)
		}
	}

	// Active alerts (firing/acked). Global host-less alerts count only when no
	// group/env filter is active.
	{
		a := &argList{}
		pred := sc.alertPredicate(a)
		query := `SELECT count(*)::int,
			count(*) FILTER (WHERE a.severity = 'critical')::int,
			count(*) FILTER (WHERE a.severity = 'warning')::int
			FROM config.alert_instances a
			LEFT JOIN config.hosts h ON h.id = a.host_id
			WHERE a.status IN ('firing','acked') AND ` + pred
		if err := pool.QueryRow(ctx, query, a.args...).Scan(&c.AlertsActive, &c.AlertsCritical, &c.AlertsWarning); err != nil {
			return c, fmt.Errorf("alert counts: %w", err)
		}
	}

	// Certificates are global objects and are counted regardless of host scope.
	if err := pool.QueryRow(ctx, `SELECT count(*)::int FROM config.certificates
		WHERE not_after > now() AND not_after <= now() + interval '14 days'`).Scan(&c.CertsExpiring); err != nil {
		return c, fmt.Errorf("certificate count: %w", err)
	}

	// Open threats belong to a host and follow host scope and filters.
	{
		a := &argList{}
		conds := append([]string{"t.status = 'open'"}, sc.hostWhere("h", a)...)
		query := `SELECT count(*)::int FROM config.threat_alerts t
			JOIN config.hosts h ON h.id = t.host_id WHERE ` + strings.Join(conds, " AND ")
		if err := pool.QueryRow(ctx, query, a.args...).Scan(&c.ThreatsOpen); err != nil {
			return c, fmt.Errorf("threat count: %w", err)
		}
	}

	// Jobs have no host scope column; see hostScope.jobVisibility.
	{
		a := &argList{}
		vis := sc.jobVisibility("j", a, selfIdentifiers(p))
		query := `SELECT count(*) FILTER (WHERE j.status IN ('queued','dispatched','running'))::int,
			count(*) FILTER (WHERE j.status = 'queued')::int
			FROM jobs.jobs j`
		if vis != "" {
			query += " WHERE " + vis
		}
		if err := pool.QueryRow(ctx, query, a.args...).Scan(&c.JobsActive, &c.JobsQueued); err != nil {
			return c, fmt.Errorf("job counts: %w", err)
		}
	}

	// Backup status is a platform-level string (never a path or location).
	if err := pool.QueryRow(ctx, `SELECT status FROM config.backup_runs ORDER BY started_at DESC, id DESC LIMIT 1`).Scan(&c.BackupsLastStatus); err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return c, fmt.Errorf("backup status: %w", err)
	}
	return c, nil
}

func (h *handler) summaryGroups(ctx context.Context, sc hostScope) ([]summaryGroup, error) {
	a := &argList{}
	hostConds := sc.hostWhere("h", a)
	hostWhere := ""
	if len(hostConds) > 0 {
		hostWhere = " AND " + strings.Join(hostConds, " AND ")
	}
	groupConds := sc.groupWhere("g", a)
	groupWhere := ""
	if len(groupConds) > 0 {
		groupWhere = " WHERE " + strings.Join(groupConds, " AND ")
	}
	query := `
		WITH host_alerts AS (
			SELECT host_id, count(*)::int AS active
			FROM config.alert_instances
			WHERE status IN ('firing','acked') AND host_id IS NOT NULL
			GROUP BY host_id
		),
		visible_hosts AS (
			SELECT h.id, h.group_id, h.status, m.cpu_percent, m.memory_percent, m.disk_percent,
				COALESCE(ha.active, 0) AS alerts_active
			FROM config.hosts h
			LEFT JOIN config.host_metrics_latest m ON m.host_id = h.id
			LEFT JOIN host_alerts ha ON ha.host_id = h.id
			WHERE h.status IN ('online','offline','pending')` + hostWhere + `
		)
		SELECT g.id, g.name, g.env,
			count(v.id)::int AS total,
			count(v.id) FILTER (WHERE v.status = 'online')::int AS online,
			count(v.id) FILTER (WHERE v.status = 'offline')::int AS offline,
			count(v.id) FILTER (WHERE v.status = 'pending')::int AS pending,
			COALESCE(sum(v.alerts_active), 0)::int AS alerts_active,
			max(v.cpu_percent) FILTER (WHERE v.status = 'online') AS cpu_percent,
			max(v.memory_percent) FILTER (WHERE v.status = 'online') AS memory_percent,
			max(v.disk_percent) FILTER (WHERE v.status = 'online') AS disk_percent
		FROM config.host_groups g
		LEFT JOIN visible_hosts v ON v.group_id = g.id` + groupWhere + `
		GROUP BY g.id, g.name, g.env
		ORDER BY total DESC, g.name ASC
		LIMIT 20`
	rows, err := h.s.Store.Pool.Query(ctx, query, a.args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]summaryGroup, 0)
	for rows.Next() {
		var g summaryGroup
		if err := rows.Scan(&g.ID, &g.Name, &g.Env, &g.Total, &g.Online, &g.Offline, &g.Pending,
			&g.AlertsActive, &g.CPUPercent, &g.MemoryPercent, &g.DiskPercent); err != nil {
			return nil, err
		}
		out = append(out, g)
	}
	return out, rows.Err()
}

func (h *handler) attentionTotal(ctx context.Context, sc hostScope) (int, error) {
	a := &argList{}
	conds := append([]string{"h.status IN ('online','offline')"}, sc.hostWhere("h", a)...)
	query := `
		WITH host_alerts AS (
			SELECT host_id,
				count(*) FILTER (WHERE severity = 'critical') AS crit,
				count(*) FILTER (WHERE severity = 'warning') AS warn
			FROM config.alert_instances
			WHERE status IN ('firing','acked') AND host_id IS NOT NULL
			GROUP BY host_id
		)
		SELECT count(*)::int
		FROM config.hosts h
		LEFT JOIN config.host_metrics_latest m ON m.host_id = h.id
		LEFT JOIN host_alerts ha ON ha.host_id = h.id
		WHERE ` + strings.Join(conds, " AND ") + `
			AND (h.status = 'offline' OR COALESCE(ha.crit, 0) > 0 OR COALESCE(ha.warn, 0) > 0
				OR COALESCE(m.cpu_percent, 0) >= 85 OR COALESCE(m.memory_percent, 0) >= 80
				OR COALESCE(m.disk_percent, 0) >= 85)`
	var total int
	if err := h.s.Store.Pool.QueryRow(ctx, query, a.args...).Scan(&total); err != nil {
		return 0, err
	}
	return total, nil
}

func (h *handler) summaryAlertsPreview(ctx context.Context, sc hostScope) ([]alertPreview, error) {
	a := &argList{}
	pred := sc.alertPredicate(a)
	query := `SELECT a.id, COALESCE(r.name, ''), a.host_id, COALESCE(h.name, ''), a.severity, a.status, a.summary,
			a.value, a.threshold, a.started_at, a.last_seen_at
		FROM config.alert_instances a
		LEFT JOIN config.alert_rules r ON r.id = a.rule_id
		LEFT JOIN config.hosts h ON h.id = a.host_id
		WHERE a.status IN ('firing','acked') AND ` + pred + `
		ORDER BY CASE a.severity WHEN 'critical' THEN 0 WHEN 'warning' THEN 1 WHEN 'info' THEN 2 ELSE 3 END,
			a.started_at DESC, a.id ASC
		LIMIT 5`
	rows, err := h.s.Store.Pool.Query(ctx, query, a.args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]alertPreview, 0)
	for rows.Next() {
		var x alertPreview
		if err := rows.Scan(&x.ID, &x.RuleName, &x.HostID, &x.HostName, &x.Severity, &x.Status, &x.Summary,
			&x.Value, &x.Threshold, &x.StartedAt, &x.LastSeenAt); err != nil {
			return nil, err
		}
		out = append(out, x)
	}
	return out, rows.Err()
}

func (h *handler) summaryThreatsPreview(ctx context.Context, sc hostScope) ([]threatPreview, error) {
	a := &argList{}
	conds := append([]string{"t.status = 'open'"}, sc.hostWhere("h", a)...)
	query := `SELECT t.id, t.title, t.type, t.severity, t.status, t.host_id, COALESCE(h.name, ''), t.ts
		FROM config.threat_alerts t JOIN config.hosts h ON h.id = t.host_id
		WHERE ` + strings.Join(conds, " AND ") + `
		ORDER BY t.ts DESC, t.id DESC LIMIT 3`
	rows, err := h.s.Store.Pool.Query(ctx, query, a.args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]threatPreview, 0)
	for rows.Next() {
		var x threatPreview
		if err := rows.Scan(&x.ID, &x.Title, &x.Type, &x.Severity, &x.Status, &x.HostID, &x.HostName, &x.TS); err != nil {
			return nil, err
		}
		out = append(out, x)
	}
	return out, rows.Err()
}

func (h *handler) summaryRecentJobs(ctx context.Context, sc hostScope, p *auth.Principal) ([]recentJob, error) {
	a := &argList{}
	vis := sc.jobVisibility("j", a, selfIdentifiers(p))
	query := `SELECT j.id, j.type, j.title, j.status, j.requested_by, j.risk_level,
			j.target_count, j.success_count, j.failed_count, j.created_at, j.started_at, j.finished_at, j.summary
		FROM jobs.jobs j`
	if vis != "" {
		query += " WHERE " + vis
	}
	query += " ORDER BY j.created_at DESC, j.id DESC LIMIT 4"
	rows, err := h.s.Store.Pool.Query(ctx, query, a.args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]recentJob, 0)
	for rows.Next() {
		var x recentJob
		if err := rows.Scan(&x.ID, &x.Type, &x.Title, &x.Status, &x.RequestedBy, &x.RiskLevel,
			&x.TargetCount, &x.SuccessCount, &x.FailedCount, &x.CreatedAt, &x.StartedAt, &x.FinishedAt, &x.Summary); err != nil {
			return nil, err
		}
		out = append(out, x)
	}
	return out, rows.Err()
}

func (h *handler) summaryRecentChanges(ctx context.Context, sc hostScope) ([]recentChange, error) {
	a := &argList{}
	pred := sc.auditPredicate("e", a)
	famArg := a.add(recentChangeFamilies)
	query := fmt.Sprintf(`SELECT e.seq, e.ts, e.action, e.actor_name, e.actor_type, e.target_type,
			e.target_id, e.host_id, e.result, e.result_code, e.request_id
		FROM audit.audit_events e
		WHERE %s AND split_part(e.action, '_', 1) = ANY(%s)
		ORDER BY e.ts DESC, e.seq DESC LIMIT 5`, pred, famArg)
	rows, err := h.s.Store.Pool.Query(ctx, query, a.args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]recentChange, 0)
	for rows.Next() {
		var x recentChange
		if err := rows.Scan(&x.Seq, &x.TS, &x.Action, &x.ActorName, &x.ActorType, &x.TargetType,
			&x.TargetID, &x.HostID, &x.Result, &x.ResultCode, &x.RequestID); err != nil {
			return nil, err
		}
		x.ID = strconv.FormatInt(x.Seq, 10)
		// Deliberately derived from action + target_id only; params_json is
		// never selected or forwarded to the dashboard.
		x.Summary = strings.TrimSpace(x.Action + " " + x.TargetID)
		out = append(out, x)
	}
	return out, rows.Err()
}
