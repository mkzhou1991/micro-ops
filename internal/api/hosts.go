package api

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/jackc/pgx/v5"
	"github.com/mkzhou1991/micro-ops/internal/audit"
	"github.com/mkzhou1991/micro-ops/internal/auth"
	"github.com/mkzhou1991/micro-ops/internal/ids"
	"github.com/mkzhou1991/micro-ops/internal/secure"
)

var hostCapabilitySet = map[string]bool{
	"metrics.read": true, "logs.read": true, "service.read": true, "service.manage": true,
	"container.read": true, "container.manage": true, "disk.cleanup": true,
	"disk.analyze": true, "terminal": true, "backup.source": true, "port.acl": true,
	"security.baseline": true,
}

type hostRow struct {
	ID, Name, DisplayName, Role, GroupID, GroupName, Env, OS, Kernel, Arch, AgentVersion, Status string
	CPUCores                                                                                     int
	MemBytes                                                                                     int64
	IPListRaw                                                                                    []byte
	LastSeenAt, LastHeartbeatAt, LastScrapeAt, ApprovedAt, MaintenanceUntil, CreatedAt           *time.Time
	LastScrapeOK                                                                                 *bool
	LastScrapeError, Note, CertSerial, CertFingerprint                                           string
	CPUPercent, MemoryPercent, DiskPercent, Load1, Load5, Load15, NetRxBps, NetTxBps             *float64
	AlertCritical, AlertWarning                                                                  int
	RiskScore                                                                                    int
}

func (h *hostRow) json() map[string]any {
	var ips []string
	_ = json.Unmarshal(h.IPListRaw, &ips)
	if ips == nil {
		ips = []string{}
	}
	reasons := []string{}
	if h.Status == "offline" || h.Status == "revoked" {
		reasons = append(reasons, "离线")
	}
	if h.AlertCritical > 0 {
		reasons = append(reasons, fmt.Sprintf("严重告警 %d 条", h.AlertCritical))
	}
	if h.AlertWarning > 0 {
		reasons = append(reasons, fmt.Sprintf("警告 %d 条", h.AlertWarning))
	}
	if h.CPUPercent != nil && *h.CPUPercent >= 85 {
		reasons = append(reasons, fmt.Sprintf("CPU %.0f%%", *h.CPUPercent))
	}
	if h.MemoryPercent != nil && *h.MemoryPercent >= 80 {
		reasons = append(reasons, fmt.Sprintf("内存 %.0f%%", *h.MemoryPercent))
	}
	if h.DiskPercent != nil && *h.DiskPercent >= 85 {
		reasons = append(reasons, fmt.Sprintf("磁盘 %.0f%%", *h.DiskPercent))
	}
	groupArg := any(nil)
	if h.GroupID != "" {
		groupArg = h.GroupID
	}
	return map[string]any{
		"id": h.ID, "name": h.Name, "display_name": h.DisplayName, "role": h.Role,
		"group_id": groupArg, "group_name": h.GroupName, "env": h.Env,
		"status": h.Status, "online": h.Status == "online",
		"os": h.OS, "kernel": h.Kernel, "arch": h.Arch, "cpu_cores": h.CPUCores, "mem_bytes": h.MemBytes,
		"ip_list": ips, "agent_version": h.AgentVersion,
		"last_seen_at": h.LastSeenAt, "last_heartbeat_at": h.LastHeartbeatAt,
		"last_scrape_at": h.LastScrapeAt, "last_scrape_ok": h.LastScrapeOK, "last_scrape_error": h.LastScrapeError,
		"approved_at": h.ApprovedAt, "maintenance_until": h.MaintenanceUntil, "note": h.Note,
		"cert_serial": h.CertSerial, "cert_fingerprint": h.CertFingerprint, "created_at": h.CreatedAt,
		"cpu_percent": h.CPUPercent, "memory_percent": h.MemoryPercent, "disk_percent": h.DiskPercent,
		"load1": h.Load1, "load5": h.Load5, "load15": h.Load15, "net_rx_bps": h.NetRxBps, "net_tx_bps": h.NetTxBps,
		"alert_critical": h.AlertCritical, "alert_warning": h.AlertWarning,
		"risk_score": h.RiskScore, "risk_reasons": reasons,
	}
}

// scopeFilter returns an extra SQL condition and argument for the current
// principal's host-group scope. It returns ("", nil, true) for global access.
func scopeFilter(p *auth.Principal, alias string, nextArg int) (string, any, bool) {
	if p == nil || p.HasGlobalScope() {
		return "", nil, false
	}
	groups := make([]string, 0, len(p.ScopeGroups))
	for g := range p.ScopeGroups {
		groups = append(groups, g)
	}
	return fmt.Sprintf(" AND %s.group_id = ANY($%d)", alias, nextArg), groups, true
}

func (s *Server) queryHosts(r *http.Request, p *auth.Principal, tab, q, group, env, quick, sortBy string, page, pageSize int, allowedIDs []string) ([]hostRow, int, error) {
	var where []string
	var args []any
	add := func(v any) string {
		args = append(args, v)
		return "$" + strconv.Itoa(len(args))
	}
	switch tab {
	case "pending":
		where = append(where, "h.status = 'pending'")
	case "all":
		// no status restriction
	default:
		where = append(where, "h.status IN ('online','offline')")
	}
	if q != "" {
		p1 := add("%" + q + "%")
		where = append(where, fmt.Sprintf("(h.name ILIKE %s OR h.display_name ILIKE %s OR h.role ILIKE %s OR h.ip_list::text ILIKE %s OR g.name ILIKE %s)", p1, p1, p1, p1, p1))
	}
	if group != "" {
		where = append(where, "h.group_id = "+add(group))
	}
	if env != "" {
		where = append(where, "h.env = "+add(env))
	}
	if allowedIDs != nil {
		where = append(where, "h.id = ANY("+add(allowedIDs)+")")
	}
	if p != nil && !p.HasGlobalScope() {
		groups := []string{}
		for g := range p.ScopeGroups {
			groups = append(groups, g)
		}
		where = append(where, "h.group_id = ANY("+add(groups)+")")
	}
	having := ""
	switch quick {
	case "attention":
		having = " AND (base.status='offline' OR base.alert_critical > 0 OR base.alert_warning > 0 OR base.risk_score > 0)"
		where = append(where, "h.status IN ('online','offline')")
		where = append(where, `(h.status='offline' OR COALESCE(a.crit,0) > 0 OR COALESCE(a.warn,0) > 0
			OR COALESCE(m.cpu_percent,0) >= 85 OR COALESCE(m.memory_percent,0) >= 80 OR COALESCE(m.disk_percent,0) >= 85)`)
	case "offline":
		where = append(where, "h.status = 'offline'")
	case "alerts":
		where = append(where, "(COALESCE(a.crit,0) > 0 OR COALESCE(a.warn,0) > 0)")
	}
	_ = having
	whereSQL := ""
	if len(where) > 0 {
		whereSQL = " WHERE " + strings.Join(where, " AND ")
	}
	order := " ORDER BY risk_score DESC, name ASC, id ASC"
	if sortBy == "id" {
		order = " ORDER BY name ASC, id ASC"
	}
	limitArg := add(pageSize)
	offsetArg := add((page - 1) * pageSize)
	query := fmt.Sprintf(`
		WITH active_alerts AS (
			SELECT host_id,
				count(*) FILTER (WHERE severity='critical') AS crit,
				count(*) FILTER (WHERE severity='warning') AS warn
			FROM config.alert_instances
			WHERE status IN ('firing','acked') AND host_id IS NOT NULL
			GROUP BY host_id
		)
		SELECT h.id, h.name, h.display_name, h.role, COALESCE(h.group_id,''), COALESCE(g.name,''), h.env,
			h.os, h.kernel, h.arch, h.agent_version, h.status, h.cpu_cores, h.mem_bytes, h.ip_list::jsonb,
			h.last_seen_at, h.last_heartbeat_at, h.last_scrape_at, h.approved_at, h.maintenance_until, h.created_at,
			h.last_scrape_ok, h.last_scrape_error, h.note, COALESCE(h.cert_serial,''), COALESCE(h.cert_fingerprint,''),
			m.cpu_percent, m.memory_percent, m.disk_percent, m.load1, m.load5, m.load15, m.net_rx_bps, m.net_tx_bps,
			COALESCE(a.crit,0)::int, COALESCE(a.warn,0)::int,
			(CASE WHEN h.status='offline' THEN 5 ELSE 0 END
			 + COALESCE(a.crit,0)*4 + COALESCE(a.warn,0)*2
			 + CASE WHEN COALESCE(m.cpu_percent,0) >= 85 THEN 3 ELSE 0 END
			 + CASE WHEN COALESCE(m.memory_percent,0) >= 80 THEN 2 ELSE 0 END
			 + CASE WHEN COALESCE(m.disk_percent,0) >= 85 THEN 3 ELSE 0 END)::int AS risk_score,
			COUNT(*) OVER() AS total_count
		FROM config.hosts h
		LEFT JOIN config.host_groups g ON g.id=h.group_id
		LEFT JOIN config.host_metrics_latest m ON m.host_id=h.id
		LEFT JOIN active_alerts a ON a.host_id=h.id
		%s
		%s
		LIMIT %s OFFSET %s`, whereSQL, order, limitArg, offsetArg)
	rows, err := s.Store.Pool.Query(r.Context(), query, args...)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()
	var out []hostRow
	total := 0
	for rows.Next() {
		var h hostRow
		if err := rows.Scan(&h.ID, &h.Name, &h.DisplayName, &h.Role, &h.GroupID, &h.GroupName, &h.Env,
			&h.OS, &h.Kernel, &h.Arch, &h.AgentVersion, &h.Status, &h.CPUCores, &h.MemBytes, &h.IPListRaw,
			&h.LastSeenAt, &h.LastHeartbeatAt, &h.LastScrapeAt, &h.ApprovedAt, &h.MaintenanceUntil, &h.CreatedAt,
			&h.LastScrapeOK, &h.LastScrapeError, &h.Note, &h.CertSerial, &h.CertFingerprint,
			&h.CPUPercent, &h.MemoryPercent, &h.DiskPercent, &h.Load1, &h.Load5, &h.Load15, &h.NetRxBps, &h.NetTxBps,
			&h.AlertCritical, &h.AlertWarning, &h.RiskScore, &total); err != nil {
			return nil, 0, err
		}
		out = append(out, h)
	}
	return out, total, rows.Err()
}

func (s *Server) handleListHosts(w http.ResponseWriter, r *http.Request) {
	p, _ := auth.FromContext(r.Context())
	page := clampInt(atoiDefault(r.URL.Query().Get("page"), 1), 1, 100000)
	pageSize := clampInt(atoiDefault(r.URL.Query().Get("page_size"), 20), 1, 100)
	tab := r.URL.Query().Get("tab")
	if tab == "" {
		tab = "approved"
	}
	sortBy := r.URL.Query().Get("sort")
	if sortBy != "id" {
		sortBy = "risk"
	}
	hosts, total, err := s.queryHosts(r, p, tab, strings.TrimSpace(r.URL.Query().Get("q")),
		r.URL.Query().Get("group"), r.URL.Query().Get("env"), r.URL.Query().Get("quick"), sortBy, page, pageSize, nil)
	if err != nil {
		s.Log.Error("list hosts failed", "error", err)
		writeError(w, r, 500, "internal_error", "主机列表查询失败")
		return
	}
	items := make([]map[string]any, 0, len(hosts))
	for i := range hosts {
		items = append(items, hosts[i].json())
	}
	writeJSON(w, 200, map[string]any{"items": items, "total": total, "page": page, "page_size": pageSize})
}

// QueryHostItems exposes the scoped host list query to other domain packages
// (dashboard, AI tools, batch target selection) using the same risk ordering
// and pagination semantics as GET /hosts.
func (s *Server) QueryHostItems(r *http.Request, p *auth.Principal, tab, q, group, env, quick, sortBy string, page, pageSize int) ([]map[string]any, int, error) {
	hosts, total, err := s.queryHosts(r, p, tab, q, group, env, quick, sortBy, page, pageSize, nil)
	if err != nil {
		return nil, 0, err
	}
	items := make([]map[string]any, 0, len(hosts))
	for i := range hosts {
		items = append(items, hosts[i].json())
	}
	return items, total, nil
}

func (s *Server) loadHostDetail(r *http.Request, id string) (map[string]any, error) {
	p, _ := auth.FromContext(r.Context())
	var whereScope string
	var args []any = []any{id}
	if p != nil && !p.HasGlobalScope() {
		groups := []string{}
		for g := range p.ScopeGroups {
			groups = append(groups, g)
		}
		args = append(args, groups)
		whereScope = " AND h.group_id = ANY($2)"
	}
	row := s.Store.Pool.QueryRow(r.Context(), `
		SELECT h.id, h.name, h.display_name, h.role, COALESCE(h.group_id,''), COALESCE(g.name,''), h.env,
			h.os, h.kernel, h.arch, h.agent_version, h.status, h.cpu_cores, h.mem_bytes, h.ip_list::jsonb,
			h.last_seen_at, h.last_heartbeat_at, h.last_scrape_at, h.approved_at, h.maintenance_until, h.created_at,
			h.last_scrape_ok, h.last_scrape_error, h.note, COALESCE(h.cert_serial,''), COALESCE(h.cert_fingerprint,''),
			m.cpu_percent, m.memory_percent, m.disk_percent, m.load1, m.load5, m.load15, m.net_rx_bps, m.net_tx_bps
		FROM config.hosts h LEFT JOIN config.host_groups g ON g.id=h.group_id
		LEFT JOIN config.host_metrics_latest m ON m.host_id=h.id
		WHERE h.id=$1`+whereScope, args...)
	var h hostRow
	if err := row.Scan(&h.ID, &h.Name, &h.DisplayName, &h.Role, &h.GroupID, &h.GroupName, &h.Env,
		&h.OS, &h.Kernel, &h.Arch, &h.AgentVersion, &h.Status, &h.CPUCores, &h.MemBytes, &h.IPListRaw,
		&h.LastSeenAt, &h.LastHeartbeatAt, &h.LastScrapeAt, &h.ApprovedAt, &h.MaintenanceUntil, &h.CreatedAt,
		&h.LastScrapeOK, &h.LastScrapeError, &h.Note, &h.CertSerial, &h.CertFingerprint,
		&h.CPUPercent, &h.MemoryPercent, &h.DiskPercent, &h.Load1, &h.Load5, &h.Load15, &h.NetRxBps, &h.NetTxBps); err != nil {
		return nil, err
	}
	// Compute alert counts for detail.
	_ = s.Store.Pool.QueryRow(r.Context(), `SELECT count(*) FILTER (WHERE severity='critical'), count(*) FILTER (WHERE severity='warning')
		FROM config.alert_instances WHERE host_id=$1 AND status IN ('firing','acked')`, id).Scan(&h.AlertCritical, &h.AlertWarning)
	// capabilities
	caps := map[string]bool{}
	rows, err := s.Store.Pool.Query(r.Context(), `SELECT capability, enabled FROM config.host_capabilities WHERE host_id=$1`, id)
	if err == nil {
		defer rows.Close()
		for rows.Next() {
			var name string
			var enabled bool
			if rows.Scan(&name, &enabled) == nil {
				caps[name] = enabled
			}
		}
	}
	detail := h.json()
	detail["capabilities"] = caps
	var rawMetrics []byte
	var sampledAt *time.Time
	_ = s.Store.Pool.QueryRow(r.Context(), `SELECT raw, sampled_at FROM config.host_metrics_latest WHERE host_id=$1`, id).Scan(&rawMetrics, &sampledAt)
	detail["metrics_raw"] = json.RawMessage(rawMetrics)
	detail["metrics_sampled_at"] = sampledAt
	detail["scrape_status"] = s.Proxy.ScrapeStatus(id)
	return detail, nil
}

func (s *Server) handleGetHost(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "id")
	detail, err := s.loadHostDetail(r, id)
	if errors.Is(err, pgx.ErrNoRows) {
		writeError(w, r, 404, "not_found", "主机不存在或不在当前账号范围内")
		return
	}
	if err != nil {
		writeError(w, r, 500, "internal_error", "主机详情查询失败")
		return
	}
	writeJSON(w, 200, detail)
}

var groupIDRE = regexp.MustCompile(`^[a-zA-Z0-9_-]{1,64}$`)

func (s *Server) handlePatchHost(w http.ResponseWriter, r *http.Request) {
	p, _ := auth.FromContext(r.Context())
	id := chi.URLParam(r, "id")
	var req struct {
		DisplayName *string `json:"display_name"`
		Role        *string `json:"role"`
		GroupID     *string `json:"group_id"`
		Env         *string `json:"env"`
		Note        *string `json:"note"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, r, 422, "validation_failed", "请求格式错误")
		return
	}
	sets := []string{}
	args := []any{id}
	add := func(col string, v any) {
		args = append(args, v)
		sets = append(sets, fmt.Sprintf("%s=$%d", col, len(args)))
	}
	if req.DisplayName != nil {
		add("display_name", strings.TrimSpace(*req.DisplayName))
	}
	if req.Role != nil {
		add("role", strings.TrimSpace(*req.Role))
	}
	if req.GroupID != nil {
		gid := strings.TrimSpace(*req.GroupID)
		if gid != "" && !groupIDRE.MatchString(gid) {
			writeError(w, r, 422, "validation_failed", "分组 ID 非法")
			return
		}
		add("group_id", nullableString(gid))
	}
	if req.Env != nil {
		add("env", strings.TrimSpace(*req.Env))
	}
	if req.Note != nil {
		n := strings.TrimSpace(*req.Note)
		if len(n) > 512 {
			n = n[:512]
		}
		add("note", n)
	}
	if len(sets) == 0 {
		writeError(w, r, 422, "validation_failed", "没有需要更新的字段")
		return
	}
	err := s.Store.InTx(r.Context(), func(tx pgx.Tx) error {
		ct, err := tx.Exec(r.Context(), `UPDATE config.hosts SET `+strings.Join(sets, ", ")+`, updated_at=now() WHERE id=$1`, args...)
		if err != nil {
			return err
		}
		if ct.RowsAffected() == 0 {
			return pgx.ErrNoRows
		}
		ev := audit.FromPrincipal(p, "HOST_UPDATED", "host", id, id)
		ev.Params = map[string]any{"display_name": req.DisplayName, "role": req.Role, "group_id": req.GroupID, "env": req.Env, "note": req.Note}
		return audit.Insert(r.Context(), tx, ev)
	})
	if errors.Is(err, pgx.ErrNoRows) {
		writeError(w, r, 404, "not_found", "主机不存在")
		return
	}
	if err != nil {
		writeError(w, r, 500, "internal_error", "主机更新失败")
		return
	}
	detail, _ := s.loadHostDetail(r, id)
	writeJSON(w, 200, detail)
}

func nullableString(s string) any {
	if s == "" {
		return nil
	}
	return s
}

func (s *Server) handlePatchCapabilities(w http.ResponseWriter, r *http.Request) {
	p, _ := auth.FromContext(r.Context())
	id := chi.URLParam(r, "id")
	var req struct {
		Capabilities map[string]bool `json:"capabilities"`
	}
	if err := decodeJSON(r, &req); err != nil || len(req.Capabilities) == 0 {
		writeError(w, r, 422, "validation_failed", "capabilities 不能为空")
		return
	}
	for name := range req.Capabilities {
		if !hostCapabilitySet[name] {
			writeError(w, r, 422, "validation_failed", "未知能力: "+name)
			return
		}
	}
	err := s.Store.InTx(r.Context(), func(tx pgx.Tx) error {
		ct, err := tx.Exec(r.Context(), `SELECT 1 FROM config.hosts WHERE id=$1`, id)
		_ = ct
		if err != nil {
			return err
		}
		for name, enabled := range req.Capabilities {
			if _, err := tx.Exec(r.Context(), `INSERT INTO config.host_capabilities(host_id, capability, enabled, updated_by, updated_at)
				VALUES ($1,$2,$3,$4,now())
				ON CONFLICT (host_id, capability) DO UPDATE SET enabled=EXCLUDED.enabled, updated_by=EXCLUDED.updated_by, updated_at=now()`,
				id, name, enabled, p.UserID); err != nil {
				return err
			}
		}
		ev := audit.FromPrincipal(p, "HOST_CAPABILITY_CHANGED", "host", id, id)
		ev.Params = map[string]any{"capabilities": req.Capabilities}
		return audit.Insert(r.Context(), tx, ev)
	})
	if err != nil {
		writeError(w, r, 500, "internal_error", "能力更新失败")
		return
	}
	detail, _ := s.loadHostDetail(r, id)
	writeJSON(w, 200, detail)
}

func (s *Server) handleApproveHost(w http.ResponseWriter, r *http.Request) {
	p, _ := auth.FromContext(r.Context())
	id := chi.URLParam(r, "id")
	var name string
	err := s.Store.InTx(r.Context(), func(tx pgx.Tx) error {
		err := tx.QueryRow(r.Context(), `UPDATE config.hosts h
			SET status='offline', approved_by=$2, approved_at=now(), updated_at=now()
			WHERE h.id=$1 AND h.status='pending'
			RETURNING name`, id, p.UserID).Scan(&name)
		if errors.Is(err, pgx.ErrNoRows) {
			return &apiErr{status: 409, code: "conflict", message: "主机不存在或当前不是待批准状态"}
		}
		if err != nil {
			return err
		}
		ev := audit.FromPrincipal(p, "HOST_APPROVED", "host", id, id)
		ev.Params = map[string]any{"host_name": name}
		return audit.Insert(r.Context(), tx, ev)
	})
	if err != nil {
		var ae *apiErr
		if errors.As(err, &ae) {
			writeError(w, r, ae.status, ae.code, ae.message)
			return
		}
		writeError(w, r, 500, "internal_error", "批准失败")
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true, "id": id, "status": "offline"})
}

func (s *Server) handleRejectHost(w http.ResponseWriter, r *http.Request) {
	p, _ := auth.FromContext(r.Context())
	id := chi.URLParam(r, "id")
	err := s.Store.InTx(r.Context(), func(tx pgx.Tx) error {
		ct, err := tx.Exec(r.Context(), `UPDATE config.hosts SET status='rejected', updated_at=now()
			WHERE id=$1 AND status='pending'`, id)
		if err != nil {
			return err
		}
		if ct.RowsAffected() == 0 {
			return &apiErr{status: 409, code: "conflict", message: "主机不存在或当前不是待批准状态"}
		}
		if _, err := tx.Exec(r.Context(), `UPDATE config.agent_certs SET revoked_at=now() WHERE host_id=$1 AND revoked_at IS NULL`, id); err != nil {
			return err
		}
		ev := audit.FromPrincipal(p, "HOST_REJECTED", "host", id, id)
		return audit.Insert(r.Context(), tx, ev)
	})
	if err != nil {
		var ae *apiErr
		if errors.As(err, &ae) {
			writeError(w, r, ae.status, ae.code, ae.message)
			return
		}
		writeError(w, r, 500, "internal_error", "拒绝失败")
		return
	}
	s.Proxy.Disconnect(id)
	writeJSON(w, 200, map[string]any{"ok": true, "status": "rejected"})
}

func (s *Server) handleRevokeHost(w http.ResponseWriter, r *http.Request) {
	p, _ := auth.FromContext(r.Context())
	id := chi.URLParam(r, "id")
	err := s.Store.InTx(r.Context(), func(tx pgx.Tx) error {
		ct, err := tx.Exec(r.Context(), `UPDATE config.hosts SET status='revoked', updated_at=now()
			WHERE id=$1 AND status IN ('online','offline')`, id)
		if err != nil {
			return err
		}
		if ct.RowsAffected() == 0 {
			return &apiErr{status: 409, code: "conflict", message: "主机不存在或当前状态不允许吊销"}
		}
		rows, err := tx.Query(r.Context(), `UPDATE config.agent_certs SET revoked_at=now() WHERE host_id=$1 AND revoked_at IS NULL RETURNING serial`, id)
		if err != nil {
			return err
		}
		var serials []string
		for rows.Next() {
			var serial string
			if err := rows.Scan(&serial); err != nil {
				rows.Close()
				return err
			}
			serials = append(serials, serial)
		}
		rows.Close()
		for _, serial := range serials {
			if _, err := tx.Exec(r.Context(), `INSERT INTO config.revoked_serials(serial, reason) VALUES ($1,'host_revoked') ON CONFLICT DO NOTHING`, serial); err != nil {
				return err
			}
		}
		ev := audit.FromPrincipal(p, "HOST_REVOKED", "host", id, id)
		return audit.Insert(r.Context(), tx, ev)
	})
	if err != nil {
		var ae *apiErr
		if errors.As(err, &ae) {
			writeError(w, r, ae.status, ae.code, ae.message)
			return
		}
		writeError(w, r, 500, "internal_error", "吊销失败")
		return
	}
	s.Proxy.Disconnect(id)
	writeJSON(w, 200, map[string]any{"ok": true, "status": "revoked"})
}

func (s *Server) handleMaintenanceHost(w http.ResponseWriter, r *http.Request) {
	p, _ := auth.FromContext(r.Context())
	id := chi.URLParam(r, "id")
	var req struct {
		Minutes int    `json:"minutes"`
		Reason  string `json:"reason"`
	}
	if err := decodeJSON(r, &req); err != nil || req.Minutes < 1 || req.Minutes > 24*60 || strings.TrimSpace(req.Reason) == "" {
		writeError(w, r, 422, "validation_failed", "维护时长需为 1-1440 分钟，且必须填写原因")
		return
	}
	until := time.Now().Add(time.Duration(req.Minutes) * time.Minute).UTC()
	err := s.Store.InTx(r.Context(), func(tx pgx.Tx) error {
		ct, err := tx.Exec(r.Context(), `UPDATE config.hosts SET maintenance_until=$2, updated_at=now() WHERE id=$1`, id, until)
		if err != nil {
			return err
		}
		if ct.RowsAffected() == 0 {
			return pgx.ErrNoRows
		}
		ev := audit.FromPrincipal(p, "HOST_MAINTENANCE", "host", id, id)
		ev.Params = map[string]any{"minutes": req.Minutes, "reason": req.Reason, "until": until}
		return audit.Insert(r.Context(), tx, ev)
	})
	if errors.Is(err, pgx.ErrNoRows) {
		writeError(w, r, 404, "not_found", "主机不存在")
		return
	}
	if err != nil {
		writeError(w, r, 500, "internal_error", "维护模式设置失败")
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true, "maintenance_until": until})
}

func (s *Server) handleListGroups(w http.ResponseWriter, r *http.Request) {
	rows, err := s.Store.Pool.Query(r.Context(), `SELECT id, name, COALESCE(parent_id,''), env, description, builtin FROM config.host_groups ORDER BY env, name`)
	if err != nil {
		writeError(w, r, 500, "internal_error", "分组查询失败")
		return
	}
	defer rows.Close()
	items := []map[string]any{}
	for rows.Next() {
		var id, name, parent, env, description string
		var builtin bool
		if rows.Scan(&id, &name, &parent, &env, &description, &builtin) == nil {
			items = append(items, map[string]any{"id": id, "name": name, "parent_id": parent, "env": env, "description": description, "builtin": builtin})
		}
	}
	writeJSON(w, 200, map[string]any{"items": items})
}

func (s *Server) handleCreateEnrollmentToken(w http.ResponseWriter, r *http.Request) {
	p, _ := auth.FromContext(r.Context())
	var req struct {
		GroupID        string `json:"group_id"`
		Env            string `json:"env"`
		Note           string `json:"note"`
		ExpiresMinutes int    `json:"expires_minutes"`
		MaxUses        int    `json:"max_uses"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, r, 422, "validation_failed", "请求格式错误")
		return
	}
	if req.ExpiresMinutes == 0 {
		req.ExpiresMinutes = 60
	}
	if req.MaxUses == 0 {
		req.MaxUses = 1
	}
	if req.ExpiresMinutes < 10 || req.ExpiresMinutes > 24*60 || req.MaxUses < 1 || req.MaxUses > 1000 {
		writeError(w, r, 422, "validation_failed", "有效期需在 10 分钟至 24 小时之间，最大使用次数 1-1000")
		return
	}
	if req.Env == "" {
		req.Env = "prod"
	}
	if len(req.Env) > 24 {
		writeError(w, r, 422, "validation_failed", "环境名称过长")
		return
	}
	if req.GroupID != "" {
		var exists bool
		if err := s.Store.Pool.QueryRow(r.Context(), `SELECT EXISTS(SELECT 1 FROM config.host_groups WHERE id=$1)`, req.GroupID).Scan(&exists); err != nil || !exists {
			writeError(w, r, 422, "validation_failed", "分组不存在")
			return
		}
	}
	raw, err := secure.RandomToken(32)
	if err != nil {
		writeError(w, r, 500, "internal_error", "Token 生成失败")
		return
	}
	id := ids.New("et")
	token := "enroll_" + strings.TrimPrefix(id, "et_")[:8] + "_" + raw
	expires := time.Now().Add(time.Duration(req.ExpiresMinutes) * time.Minute).UTC()
	var groupArg any
	if req.GroupID != "" {
		groupArg = req.GroupID
	}
	note := strings.TrimSpace(req.Note)
	if len(note) > 256 {
		note = note[:256]
	}
	err = s.Store.InTx(r.Context(), func(tx pgx.Tx) error {
		if _, err := tx.Exec(r.Context(), `INSERT INTO config.enrollment_tokens
			(id, token_hash, prefix, group_id, env, note, created_by, expires_at, max_uses)
			VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9)`,
			id, hashToken(token), token[:14], groupArg, req.Env, note, p.UserID, expires, req.MaxUses); err != nil {
			return err
		}
		ev := audit.FromPrincipal(p, "ENROLLMENT_TOKEN_CREATED", "enrollment_token", id, "")
		ev.Params = map[string]any{"group_id": req.GroupID, "env": req.Env, "expires_at": expires, "max_uses": req.MaxUses, "note": note}
		return audit.Insert(r.Context(), tx, ev)
	})
	if err != nil {
		writeError(w, r, 500, "internal_error", "注册 Token 创建失败")
		return
	}
	cmd := fmt.Sprintf("micromgr-agent --server %s --token %s --ca-url %s/api/v1/pki/ca --ca-sha256 %s --data-dir /var/lib/micromgr-agent --helper-socket /run/micromgr/helper.sock",
		s.Cfg.AgentPublicAddr, token, strings.TrimRight(s.Cfg.PublicURL, "/"), caFingerprint(s.PKI.CACertPEM))
	writeJSON(w, 201, map[string]any{
		"id": id, "token": token, "prefix": token[:14], "group_id": req.GroupID, "env": req.Env,
		"note": note, "expires_at": expires, "max_uses": req.MaxUses, "used_count": 0,
		"install_command": cmd, "agent_server": s.Cfg.AgentPublicAddr, "ca_sha256": caFingerprint(s.PKI.CACertPEM),
	})
}

func (s *Server) handleListEnrollmentTokens(w http.ResponseWriter, r *http.Request) {
	rows, err := s.Store.Pool.Query(r.Context(), `SELECT t.id, t.prefix, COALESCE(t.group_id,''), COALESCE(g.name,''), t.env, t.note,
		t.created_by, t.expires_at, t.max_uses, t.used_count, t.revoked_at, t.created_at
		FROM config.enrollment_tokens t LEFT JOIN config.host_groups g ON g.id=t.group_id
		ORDER BY t.created_at DESC LIMIT 100`)
	if err != nil {
		writeError(w, r, 500, "internal_error", "查询失败")
		return
	}
	defer rows.Close()
	items := []map[string]any{}
	for rows.Next() {
		var id, prefix, groupID, groupName, env, note, createdBy string
		var expires, createdAt time.Time
		var revoked *time.Time
		var maxUses, usedCount int
		if rows.Scan(&id, &prefix, &groupID, &groupName, &env, &note, &createdBy, &expires, &maxUses, &usedCount, &revoked, &createdAt) == nil {
			items = append(items, map[string]any{"id": id, "prefix": prefix, "group_id": groupID, "group_name": groupName,
				"env": env, "note": note, "created_by": createdBy, "expires_at": expires, "max_uses": maxUses,
				"used_count": usedCount, "revoked_at": revoked, "created_at": createdAt})
		}
	}
	writeJSON(w, 200, map[string]any{"items": items})
}

func (s *Server) handleRevokeEnrollmentToken(w http.ResponseWriter, r *http.Request) {
	p, _ := auth.FromContext(r.Context())
	id := chi.URLParam(r, "id")
	err := s.Store.InTx(r.Context(), func(tx pgx.Tx) error {
		ct, err := tx.Exec(r.Context(), `UPDATE config.enrollment_tokens SET revoked_at=now() WHERE id=$1 AND revoked_at IS NULL`, id)
		if err != nil {
			return err
		}
		if ct.RowsAffected() == 0 {
			return pgx.ErrNoRows
		}
		ev := audit.FromPrincipal(p, "ENROLLMENT_TOKEN_REVOKED", "enrollment_token", id, "")
		return audit.Insert(r.Context(), tx, ev)
	})
	if errors.Is(err, pgx.ErrNoRows) {
		writeError(w, r, 404, "not_found", "Token 不存在或已吊销")
		return
	}
	if err != nil {
		writeError(w, r, 500, "internal_error", "吊销失败")
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true})
}

func atoiDefault(s string, d int) int {
	if s == "" {
		return d
	}
	n, err := strconv.Atoi(s)
	if err != nil {
		return d
	}
	return n
}

func clampInt(v, min, max int) int {
	if v < min {
		return min
	}
	if v > max {
		return max
	}
	return v
}
