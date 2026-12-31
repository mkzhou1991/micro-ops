package threats

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/mkzhou1991/micro-ops/internal/api"
	"github.com/mkzhou1991/micro-ops/internal/audit"
	"github.com/mkzhou1991/micro-ops/internal/auth"
	"github.com/mkzhou1991/micro-ops/internal/ids"
)

var (
	errThreatNotFound = errors.New("threat not found in scope")
	errThreatConflict = errors.New("threat state conflict")
)

// Service owns threat read/triage routes, the local intel sync and the
// read-only port exposure detector.
type Service struct {
	srv *api.Server
	now func() time.Time
}

// Register wires the threats feature into the API server. Callers only need
// to invoke threats.Register(srv) before srv.Router()/srv.Start(ctx).
func Register(s *api.Server) {
	if s == nil {
		return
	}
	svc := &Service{srv: s, now: time.Now}
	s.AddFeature(svc.routes, svc.Start)
}

// routes registers the complete threat surface. There is intentionally no
// block / isolate / fix / delete / kill / firewall route: triage only changes
// threat status fields, sync only inserts intel + one threat, and detection
// only inserts threat rows.
func (svc *Service) routes(r chi.Router) {
	// Static routes are registered before the /threats/{id} parameter route.
	r.Get("/threats/summary", svc.srv.Require(auth.PermThreatsRead, svc.handleSummary))
	r.Get("/threats", svc.srv.Require(auth.PermThreatsRead, svc.handleList))
	r.Post("/threats/intel/sync", svc.srv.Require(auth.PermThreatsSync, svc.handleSync))
	r.Get("/threat-intel", svc.srv.Require(auth.PermThreatsRead, svc.handleIntelList))

	r.Post("/threats/{id}/ack", svc.srv.Require(auth.PermThreatsManage, svc.handleAck))
	r.Post("/threats/{id}/false-positive", svc.srv.Require(auth.PermThreatsManage, svc.handleFalsePositive))
	r.Get("/threats/{id}", svc.srv.Require(auth.PermThreatsRead, svc.handleDetail))
}

// ============================== read handlers ==============================

func (svc *Service) handleList(w http.ResponseWriter, r *http.Request) {
	p, _ := auth.FromContext(r.Context())
	q := r.URL.Query()
	filters := ThreatFilters{
		Severity: strings.TrimSpace(q.Get("severity")),
		Status:   strings.TrimSpace(q.Get("status")),
		Type:     strings.TrimSpace(q.Get("type")),
		HostID:   strings.TrimSpace(q.Get("host_id")),
		Q:        strings.TrimSpace(q.Get("q")),
	}
	page := ParsePagination(q.Get("page"), q.Get("page_size"))
	clause, args := BuildThreatWhere(p, filters, 1)
	limitArg := len(args) + 1
	offsetArg := len(args) + 2
	query := `SELECT ` + threatColumns + `, COUNT(*) OVER() AS total` + threatFrom +
		` WHERE 1=1` + clause +
		fmt.Sprintf(` ORDER BY t.ts DESC, t.id DESC LIMIT $%d OFFSET $%d`, limitArg, offsetArg)
	args = append(args, page.PageSize, page.Offset())
	rows, err := svc.srv.Store.Pool.Query(r.Context(), query, args...)
	if err != nil {
		svc.logError("list threats failed", "error", err)
		api.WriteError(w, r, http.StatusInternalServerError, "internal_error", "威胁列表查询失败")
		return
	}
	defer rows.Close()
	items := make([]*Threat, 0, page.PageSize)
	total := 0
	for rows.Next() {
		var rowTotal int
		t, err := scanThreat(rows, &rowTotal)
		if err != nil {
			svc.logError("scan threat failed", "error", err)
			api.WriteError(w, r, http.StatusInternalServerError, "internal_error", "威胁列表查询失败")
			return
		}
		total = rowTotal
		items = append(items, t)
	}
	if err := rows.Err(); err != nil {
		svc.logError("iterate threats failed", "error", err)
		api.WriteError(w, r, http.StatusInternalServerError, "internal_error", "威胁列表查询失败")
		return
	}
	api.WriteJSON(w, http.StatusOK, map[string]any{
		"items":     items,
		"total":     total,
		"page":      page.Page,
		"page_size": page.PageSize,
	})
}

func (svc *Service) handleSummary(w http.ResponseWriter, r *http.Request) {
	p, _ := auth.FromContext(r.Context())
	ctx := r.Context()
	clause, args := ScopeFilter(p, "h", 1)
	where := ""
	if clause != "" {
		where = " WHERE 1=1" + clause
	}
	var open, critical, high, medium, acked, falsePositive int
	err := svc.srv.Store.Pool.QueryRow(ctx, `
		SELECT
			count(*) FILTER (WHERE t.status = 'open')::int,
			count(*) FILTER (WHERE t.severity = 'critical')::int,
			count(*) FILTER (WHERE t.severity = 'high')::int,
			count(*) FILTER (WHERE t.severity = 'medium')::int,
			count(*) FILTER (WHERE t.status = 'acked')::int,
			count(*) FILTER (WHERE t.status = 'false_positive')::int
		FROM config.threat_alerts t JOIN config.hosts h ON h.id = t.host_id`+where, args...).
		Scan(&open, &critical, &high, &medium, &acked, &falsePositive)
	if err != nil {
		svc.logError("threat summary query failed", "error", err)
		api.WriteError(w, r, http.StatusInternalServerError, "internal_error", "威胁汇总查询失败")
		return
	}
	var iocCount int
	if err := svc.srv.Store.Pool.QueryRow(ctx, `SELECT count(*)::int FROM config.threat_intel_entries WHERE enabled = true`).Scan(&iocCount); err != nil {
		svc.logError("threat summary ioc count failed", "error", err)
		api.WriteError(w, r, http.StatusInternalServerError, "internal_error", "威胁汇总查询失败")
		return
	}
	var lastSyncAt *time.Time
	if err := svc.srv.Store.Pool.QueryRow(ctx, `SELECT max(COALESCE(finished_at, started_at)) FROM config.intel_sync_runs`).Scan(&lastSyncAt); err != nil {
		svc.logError("threat summary last sync failed", "error", err)
		api.WriteError(w, r, http.StatusInternalServerError, "internal_error", "威胁汇总查询失败")
		return
	}
	api.WriteJSON(w, http.StatusOK, map[string]any{
		"open":           open,
		"critical":       critical,
		"high":           high,
		"medium":         medium,
		"acked":          acked,
		"false_positive": falsePositive,
		"ioc_count":      iocCount,
		"last_sync_at":   lastSyncAt,
	})
}

func (svc *Service) handleDetail(w http.ResponseWriter, r *http.Request) {
	p, _ := auth.FromContext(r.Context())
	id := chi.URLParam(r, "id")
	t, err := svc.loadThreatDetail(r.Context(), p, id)
	if errors.Is(err, errThreatNotFound) || errors.Is(err, pgx.ErrNoRows) {
		api.WriteError(w, r, http.StatusNotFound, "not_found", "威胁不存在或不在当前账号范围内")
		return
	}
	if err != nil {
		svc.logError("threat detail query failed", "threat_id", id, "error", err)
		api.WriteError(w, r, http.StatusInternalServerError, "internal_error", "威胁详情查询失败")
		return
	}
	api.WriteJSON(w, http.StatusOK, t)
}

func (svc *Service) loadThreatDetail(ctx context.Context, p *auth.Principal, id string) (*Threat, error) {
	clause, sargs := ScopeFilter(p, "h", 2)
	args := append([]any{id}, sargs...)
	query := `SELECT ` + threatColumns + `, h.id, h.name, h.status, COALESCE(g.name, '')` + threatFrom +
		` LEFT JOIN config.host_groups g ON g.id = h.group_id WHERE t.id = $1` + clause
	var hostID, hostName, hostStatus, groupName string
	row := svc.srv.Store.Pool.QueryRow(ctx, query, args...)
	t, err := scanThreat(row, &hostID, &hostName, &hostStatus, &groupName)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, errThreatNotFound
	}
	if err != nil {
		return nil, err
	}
	t.Host = &HostSummary{ID: hostID, Name: hostName, Status: hostStatus, GroupName: groupName}
	return t, nil
}

// intelItem is one safe IOC row returned by GET /threat-intel.
type intelItem struct {
	ID         string          `json:"id"`
	Kind       string          `json:"kind"`
	Value      string          `json:"value"`
	TagsJSON   json.RawMessage `json:"tags_json"`
	Confidence int             `json:"confidence"`
	Source     string          `json:"source"`
	Enabled    bool            `json:"enabled"`
	UpdatedAt  time.Time       `json:"updated_at"`
	ExpiresAt  *time.Time      `json:"expires_at"`
}

func (svc *Service) handleIntelList(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	q := r.URL.Query()
	kind := strings.TrimSpace(q.Get("kind"))
	if kind != "" {
		switch kind {
		case "ip", "domain", "hash", "rule", "cve":
		default:
			api.WriteError(w, r, http.StatusUnprocessableEntity, "validation_failed", "kind 参数非法")
			return
		}
	}
	qText := strings.TrimSpace(q.Get("q"))
	limit := 100
	if raw := strings.TrimSpace(q.Get("limit")); raw != "" {
		if n, err := strconv.Atoi(raw); err == nil {
			limit = n
		}
	}
	if limit <= 0 {
		limit = 100
	}
	if limit > 500 {
		limit = 500
	}
	conds := []string{"1=1"}
	args := make([]any, 0, 3)
	if kind != "" {
		args = append(args, kind)
		conds = append(conds, fmt.Sprintf("kind = $%d", len(args)))
	}
	if qText != "" {
		args = append(args, LikePattern(qText))
		ph := fmt.Sprintf("$%d", len(args))
		conds = append(conds, fmt.Sprintf("(value ILIKE %s ESCAPE '\\' OR tags_json::text ILIKE %s ESCAPE '\\')", ph, ph))
	}
	args = append(args, limit)
	query := `SELECT id, kind, value, tags_json, confidence, source, enabled, updated_at, expires_at
		FROM config.threat_intel_entries WHERE ` + strings.Join(conds, " AND ") +
		fmt.Sprintf(` ORDER BY updated_at DESC, id DESC LIMIT $%d`, len(args))
	rows, err := svc.srv.Store.Pool.Query(ctx, query, args...)
	if err != nil {
		svc.logError("list threat intel failed", "error", err)
		api.WriteError(w, r, http.StatusInternalServerError, "internal_error", "威胁情报查询失败")
		return
	}
	defer rows.Close()
	items := make([]intelItem, 0)
	for rows.Next() {
		var (
			it  intelItem
			tag []byte
		)
		if err := rows.Scan(&it.ID, &it.Kind, &it.Value, &tag, &it.Confidence, &it.Source, &it.Enabled, &it.UpdatedAt, &it.ExpiresAt); err != nil {
			svc.logError("scan threat intel failed", "error", err)
			api.WriteError(w, r, http.StatusInternalServerError, "internal_error", "威胁情报查询失败")
			return
		}
		it.TagsJSON = normalizeRawArray(tag)
		items = append(items, it)
	}
	if err := rows.Err(); err != nil {
		svc.logError("iterate threat intel failed", "error", err)
		api.WriteError(w, r, http.StatusInternalServerError, "internal_error", "威胁情报查询失败")
		return
	}
	api.WriteJSON(w, http.StatusOK, map[string]any{"items": items})
}

// ============================== triage handlers ==============================

func (svc *Service) respondWithThreat(w http.ResponseWriter, r *http.Request, p *auth.Principal, id string) {
	t, err := svc.loadThreatDetail(r.Context(), p, id)
	if err != nil {
		svc.logError("reload threat after update failed", "threat_id", id, "error", err)
		api.WriteError(w, r, http.StatusInternalServerError, "internal_error", "威胁更新后读取失败")
		return
	}
	api.WriteJSON(w, http.StatusOK, t)
}

// handleAck transitions open -> acked, is idempotent for already-acked
// threats, and returns 409 for false_positive. The state update and the
// THREAT_ACK audit event commit atomically or roll back together.
func (svc *Service) handleAck(w http.ResponseWriter, r *http.Request) {
	p, _ := auth.FromContext(r.Context())
	ctx := r.Context()
	id := chi.URLParam(r, "id")
	err := svc.srv.Store.InTx(ctx, func(tx pgx.Tx) error {
		status, hostID, title, err := lockThreatScoped(ctx, tx, p, id)
		if err != nil {
			return err
		}
		decision, _ := AckDecision(status)
		switch decision {
		case TransitionConflict:
			return errThreatConflict
		case TransitionIdempotent:
			return nil
		}
		ct, err := tx.Exec(ctx, `UPDATE config.threat_alerts SET status = 'acked', ack_by = $2, ack_at = now()
			WHERE id = $1 AND status = 'open'`, id, p.UserID)
		if err != nil {
			return err
		}
		if ct.RowsAffected() != 1 {
			return errThreatConflict
		}
		ev := audit.FromPrincipal(p, "THREAT_ACK", "threat", id, hostID)
		ev.Params = map[string]any{
			"threat_id": id, "title": title, "host_id": hostID,
			"previous_status": status, "status": StatusAcked,
		}
		return audit.Insert(ctx, tx, ev)
	})
	switch {
	case err == nil:
		svc.respondWithThreat(w, r, p, id)
	case errors.Is(err, errThreatNotFound):
		api.WriteError(w, r, http.StatusNotFound, "not_found", "威胁不存在或不在当前账号范围内")
	case errors.Is(err, errThreatConflict):
		api.WriteError(w, r, http.StatusConflict, "conflict", "威胁已标记为误报，无法确认")
	default:
		svc.logError("threat ack failed", "threat_id", id, "error", err)
		api.WriteError(w, r, http.StatusInternalServerError, "internal_error", "威胁确认失败")
	}
}

// handleFalsePositive requires a 2..512 character reason and moves open/acked
// threats to false_positive. It is idempotent for already-false-positive
// threats. Evidence, indicators and advice are never deleted or modified; the
// status update and THREAT_FALSE_POSITIVE audit commit atomically.
func (svc *Service) handleFalsePositive(w http.ResponseWriter, r *http.Request) {
	p, _ := auth.FromContext(r.Context())
	ctx := r.Context()
	id := chi.URLParam(r, "id")
	var req struct {
		Reason string `json:"reason"`
	}
	if err := api.DecodeJSON(r, &req); err != nil {
		api.WriteError(w, r, http.StatusUnprocessableEntity, "validation_failed", "请求格式错误，须提供 reason")
		return
	}
	reason, verr := ValidateFPReason(req.Reason)
	if verr != nil {
		api.WriteError(w, r, http.StatusUnprocessableEntity, "validation_failed", verr.Error())
		return
	}
	err := svc.srv.Store.InTx(ctx, func(tx pgx.Tx) error {
		status, hostID, title, err := lockThreatScoped(ctx, tx, p, id)
		if err != nil {
			return err
		}
		decision, _ := FalsePositiveDecision(status)
		switch decision {
		case TransitionConflict:
			return errThreatConflict
		case TransitionIdempotent:
			return nil
		}
		ct, err := tx.Exec(ctx, `UPDATE config.threat_alerts
			SET status = 'false_positive', fp_reason = $2, fp_by = $3, fp_at = now()
			WHERE id = $1 AND status IN ('open', 'acked')`, id, reason, p.UserID)
		if err != nil {
			return err
		}
		if ct.RowsAffected() != 1 {
			return errThreatConflict
		}
		ev := audit.FromPrincipal(p, "THREAT_FALSE_POSITIVE", "threat", id, hostID)
		ev.Params = map[string]any{
			"threat_id": id, "title": title, "host_id": hostID, "reason": reason,
			"previous_status": status, "status": StatusFalsePositive,
		}
		return audit.Insert(ctx, tx, ev)
	})
	switch {
	case err == nil:
		svc.respondWithThreat(w, r, p, id)
	case errors.Is(err, errThreatNotFound):
		api.WriteError(w, r, http.StatusNotFound, "not_found", "威胁不存在或不在当前账号范围内")
	case errors.Is(err, errThreatConflict):
		api.WriteError(w, r, http.StatusConflict, "conflict", "当前威胁状态不允许标记为误报")
	default:
		svc.logError("threat false-positive failed", "threat_id", id, "error", err)
		api.WriteError(w, r, http.StatusInternalServerError, "internal_error", "标记误报失败")
	}
}

func lockThreatScoped(ctx context.Context, tx pgx.Tx, p *auth.Principal, id string) (status, hostID, title string, err error) {
	clause, sargs := ScopeFilter(p, "h", 2)
	args := append([]any{id}, sargs...)
	err = tx.QueryRow(ctx, `SELECT t.status, t.host_id, t.title
		FROM config.threat_alerts t JOIN config.hosts h ON h.id = t.host_id
		WHERE t.id = $1`+clause+` FOR UPDATE OF t`, args...).Scan(&status, &hostID, &title)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", "", "", errThreatNotFound
	}
	return status, hostID, title, err
}

// ============================== local intel sync ==============================

type syncResult struct {
	SyncID       string
	AddedIOCs    int
	UpdatedCount int
	AddedThreats int
	ThreatID     string
	IOCCount     int
	FinishedAt   time.Time
}

func insertThreatTx(ctx context.Context, tx pgx.Tx, nt *NewThreat) error {
	_, err := tx.Exec(ctx, `INSERT INTO config.threat_alerts
		(id, ts, severity, type, title, host_id, status, source, confidence, intel, description,
		 indicators_json, evidence_json, advice_json, related_port, intel_sync_id)
		VALUES ($1, $2, $3, $4, $5, $6, 'open', $7, $8, $9, $10, $11::jsonb, $12::jsonb, $13::jsonb, $14, $15)`,
		nt.ID, nt.TS, nt.Severity, nt.Type, nt.Title, nt.HostID, nt.Source, nt.Confidence, nt.Intel, nt.Description,
		string(nt.IndicatorsJSON), string(nt.EvidenceJSON), string(nt.AdviceJSON), nt.RelatedPort, nt.IntelSyncID)
	return err
}

// handleSync runs the deterministic local intel sync. It only reads/writes the
// threat/intel tables and audit log: no network access, no host commands, no
// firewall/ACL/process/baseline changes.
func (svc *Service) handleSync(w http.ResponseWriter, r *http.Request) {
	p, _ := auth.FromContext(r.Context())
	res, err := svc.syncIntel(r.Context(), p)
	if err != nil {
		svc.logError("threat intel sync failed", "error", err)
		api.WriteError(w, r, http.StatusInternalServerError, "internal_error", "情报同步失败")
		return
	}
	resp := map[string]any{
		"sync_id":       res.SyncID,
		"added_threats": res.AddedThreats,
		"updated_count": res.UpdatedCount,
		"added_iocs":    res.AddedIOCs,
		"ioc_count":     res.IOCCount,
		"finished_at":   res.FinishedAt,
		// Compatibility aliases consumed by the existing web page summary.
		"new_threats": res.AddedThreats,
		"new_iocs":    res.AddedIOCs,
	}
	if res.ThreatID != "" {
		threat, terr := svc.loadThreatDetail(r.Context(), p, res.ThreatID)
		if terr != nil {
			svc.logError("load synced threat failed", "threat_id", res.ThreatID, "error", terr)
		} else {
			resp["threat"] = threat
		}
	}
	api.WriteJSON(w, http.StatusOK, resp)
}

func (svc *Service) syncIntel(ctx context.Context, p *auth.Principal) (*syncResult, error) {
	var lastErr error
	for attempt := 0; attempt < 3; attempt++ {
		res, err := svc.syncIntelTx(ctx, p)
		if err == nil {
			return res, nil
		}
		lastErr = err
		if !isRetryableTxError(err) {
			return nil, err
		}
	}
	return nil, lastErr
}

// syncIntelTx performs the whole sync in one transaction: a transaction-scoped
// advisory lock serializes concurrent syncs, an in-transaction count provides
// an increasing seq, and (kind,value) uniqueness plus unique-violation retry
// guarantees IOC values stay unique even under concurrency.
func (svc *Service) syncIntelTx(ctx context.Context, p *auth.Principal) (*syncResult, error) {
	var res syncResult
	err := svc.srv.Store.InTx(ctx, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock($1)`, syncLockKey); err != nil {
			return err
		}
		var runCount int
		if err := tx.QueryRow(ctx, `SELECT count(*)::int FROM config.intel_sync_runs`).Scan(&runCount); err != nil {
			return err
		}
		seq := int64(runCount) + 1
		startedAt := svc.nowUTC()
		runID := ids.New("sync")
		iocs := GenerateIOCs(runID, seq, startedAt)

		added, updated := 0, 0
		for _, ioc := range iocs {
			tagsRaw, merr := json.Marshal(ioc.Tags)
			if merr != nil {
				return merr
			}
			var inserted bool
			err := tx.QueryRow(ctx, `INSERT INTO config.threat_intel_entries
				(id, kind, value, tags_json, confidence, source, enabled, updated_at, expires_at)
				VALUES ($1, $2, $3, $4::jsonb, $5, $6, true, $7, NULL)
				ON CONFLICT (kind, value) DO UPDATE SET
					tags_json = EXCLUDED.tags_json,
					confidence = EXCLUDED.confidence,
					source = EXCLUDED.source,
					enabled = true,
					updated_at = EXCLUDED.updated_at
				RETURNING (xmax = 0)`,
				ioc.ID, ioc.Kind, ioc.Value, string(tagsRaw), ioc.Confidence, ioc.Source, startedAt).Scan(&inserted)
			if err != nil {
				return err
			}
			if inserted {
				added++
			} else {
				updated++
			}
		}

		// Pick one host in the caller's scope: online first, then any approved
		// (online/offline) host. No host -> sync still completes without a threat.
		clause, sargs := ScopeFilter(p, "h", 1)
		hostQuery := `SELECT h.id, h.name FROM config.hosts h
			WHERE h.status IN ('online', 'offline')` + clause + `
			ORDER BY CASE WHEN h.status = 'online' THEN 0 ELSE 1 END, h.name ASC, h.id ASC
			LIMIT 1`
		var hostID, hostName string
		hostErr := tx.QueryRow(ctx, hostQuery, sargs...).Scan(&hostID, &hostName)
		hasHost := hostErr == nil
		if hostErr != nil && !errors.Is(hostErr, pgx.ErrNoRows) {
			return hostErr
		}
		addedThreats := 0
		threatID := ""
		if hasHost {
			nt := BuildSyncThreat(ids.New("thr"), runID, hostID, hostName, iocs, startedAt)
			if err := insertThreatTx(ctx, tx, nt); err != nil {
				return err
			}
			addedThreats = 1
			threatID = nt.ID
		}

		finishedAt := svc.nowUTC()
		if finishedAt.Before(startedAt) {
			finishedAt = startedAt
		}
		var iocCount int
		if err := tx.QueryRow(ctx, `SELECT count(*)::int FROM config.threat_intel_entries WHERE enabled = true`).Scan(&iocCount); err != nil {
			return err
		}
		detailRaw, merr := json.Marshal(map[string]any{
			"added_iocs": added, "updated_iocs": updated, "added_threats": addedThreats,
			"threat_id": threatID, "host_id": hostID, "source": SourceLocalSync, "ioc_count": iocCount,
		})
		if merr != nil {
			return merr
		}
		if _, err := tx.Exec(ctx, `INSERT INTO config.intel_sync_runs
			(id, started_at, finished_at, source, added_count, updated_count, status, operator, detail_json)
			VALUES ($1, $2, $3, $4, $5, $6, 'success', $7, $8::jsonb)`,
			runID, startedAt, finishedAt, SourceLocalSync, added, updated, usernameOf(p), string(detailRaw)); err != nil {
			return err
		}
		ev := audit.FromPrincipal(p, "THREAT_INTEL_SYNC", "intel_sync", runID, hostID)
		ev.Params = map[string]any{
			"sync_id": runID, "added_iocs": added, "updated_count": updated, "ioc_count": iocCount,
			"added_threats": addedThreats, "threat_id": threatID, "host_id": hostID, "source": SourceLocalSync,
		}
		if err := audit.Insert(ctx, tx, ev); err != nil {
			return err
		}
		res = syncResult{
			SyncID: runID, AddedIOCs: added, UpdatedCount: updated, AddedThreats: addedThreats,
			ThreatID: threatID, IOCCount: iocCount, FinishedAt: finishedAt,
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return &res, nil
}

func usernameOf(p *auth.Principal) string {
	if p == nil {
		return ""
	}
	return p.Username
}

func isRetryableTxError(err error) bool {
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) {
		switch pgErr.Code {
		case "23505", "40001", "40P01": // unique_violation, serialization_failure, deadlock_detected
			return true
		}
	}
	return false
}

// ============================== exposure detection ==============================

// Start runs the read-only port exposure scan immediately and then every 60s
// until ctx is cancelled. The scan only inserts open exposed_port threats (and
// system audit events); it never changes host_ports.baseline, calls actions or
// triggers any block/isolate/fix behavior.
func (svc *Service) Start(ctx context.Context) {
	if svc == nil || svc.srv == nil || svc.srv.Store == nil || svc.srv.Store.Pool == nil {
		return
	}
	svc.scanExposedPorts(ctx)
	ticker := time.NewTicker(ExposureScanInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			svc.scanExposedPorts(ctx)
		}
	}
}

func (svc *Service) exposureRuleEnabled(ctx context.Context) (bool, error) {
	var enabled bool
	err := svc.srv.Store.Pool.QueryRow(ctx, `SELECT enabled FROM config.threat_rule_configs WHERE rule_key = $1`, RuleKeyExposedPort).Scan(&enabled)
	if errors.Is(err, pgx.ErrNoRows) {
		return true, nil // no config row -> enabled by default
	}
	if err != nil {
		return false, err
	}
	return enabled, nil
}

func (svc *Service) scanExposedPorts(ctx context.Context) {
	if ctx.Err() != nil {
		return
	}
	enabled, err := svc.exposureRuleEnabled(ctx)
	if err != nil {
		if ctx.Err() == nil {
			svc.logWarn("exposed port scan skipped: rule lookup failed", "error", err)
		}
		return
	}
	if !enabled {
		return
	}
	rows, err := svc.srv.Store.Pool.Query(ctx, `
		SELECT p.id, p.host_id, h.name, p.proto, p.bind_addr, p.port, p.process_name,
		       p.present, p.exposed, p.baseline
		FROM config.host_ports p
		JOIN config.hosts h ON h.id = p.host_id
		WHERE p.present = true AND p.exposed = true AND p.baseline = false
		  AND NOT EXISTS (
		      SELECT 1 FROM config.threat_alerts t
		      WHERE t.host_id = p.host_id AND t.related_port = p.id AND t.type = $1
		  )
		ORDER BY CASE WHEN p.port IN (445, 3389) THEN 0 ELSE 1 END, p.port ASC, p.host_id ASC, p.id ASC
		LIMIT $2`, TypeExposedPort, MaxExposurePerCycle)
	if err != nil {
		if ctx.Err() == nil {
			svc.logWarn("exposed port scan query failed", "error", err)
		}
		return
	}
	var candidates []PortCandidate
	for rows.Next() {
		var c PortCandidate
		if err := rows.Scan(&c.PortID, &c.HostID, &c.HostName, &c.Proto, &c.BindAddr, &c.Port,
			&c.ProcessName, &c.Present, &c.Exposed, &c.Baseline); err != nil {
			rows.Close()
			if ctx.Err() == nil {
				svc.logWarn("exposed port scan row failed", "error", err)
			}
			return
		}
		candidates = append(candidates, c)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		if ctx.Err() == nil {
			svc.logWarn("exposed port scan rows failed", "error", err)
		}
		return
	}
	selected := SelectExposureCandidates(candidates, nil, enabled, MaxExposurePerCycle)
	for _, c := range selected {
		if ctx.Err() != nil {
			return
		}
		if err := svc.createExposedPortThreat(ctx, c); err != nil {
			if ctx.Err() == nil {
				svc.logWarn("create exposed port threat failed", "host_id", c.HostID, "port", c.Port, "error", err)
			}
		}
	}
}

// createExposedPortThreat inserts one threat atomically re-checking the rule,
// port state and historical dedupe under an advisory lock, and writes the
// system THREAT_DETECTED audit event in the same transaction.
func (svc *Service) createExposedPortThreat(ctx context.Context, c PortCandidate) error {
	return svc.srv.Store.InTx(ctx, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock($1)`, exposureLockKey); err != nil {
			return err
		}
		var enabled bool
		ruleErr := tx.QueryRow(ctx, `SELECT enabled FROM config.threat_rule_configs WHERE rule_key = $1`, RuleKeyExposedPort).Scan(&enabled)
		if ruleErr == nil && !enabled {
			return nil
		}
		if ruleErr != nil && !errors.Is(ruleErr, pgx.ErrNoRows) {
			return ruleErr
		}
		now := svc.nowUTC()
		nt := BuildExposedPortThreat(c, ids.New("thr"), now)
		var insertedID string
		err := tx.QueryRow(ctx, `INSERT INTO config.threat_alerts
			(id, ts, severity, type, title, host_id, status, source, confidence, intel, description,
			 indicators_json, evidence_json, advice_json, related_port, intel_sync_id)
			SELECT $1, $2, $3, $4, $5, p.host_id, 'open', $6, $7, $8, $9, $10::jsonb, $11::jsonb, $12::jsonb, p.id, NULL
			FROM config.host_ports p
			WHERE p.id = $13 AND p.host_id = $14
			  AND p.present = true AND p.exposed = true AND p.baseline = false
			  AND NOT EXISTS (
			      SELECT 1 FROM config.threat_alerts t
			      WHERE t.host_id = p.host_id AND t.related_port = p.id AND t.type = $4
			  )
			ON CONFLICT DO NOTHING
			RETURNING id`,
			nt.ID, nt.TS, nt.Severity, nt.Type, nt.Title, nt.Source, nt.Confidence, nt.Intel, nt.Description,
			string(nt.IndicatorsJSON), string(nt.EvidenceJSON), string(nt.AdviceJSON), c.PortID, c.HostID).Scan(&insertedID)
		if errors.Is(err, pgx.ErrNoRows) {
			return nil // already recorded, or the port/baseline changed meanwhile
		}
		if err != nil {
			return err
		}
		ev := audit.Event{
			ActorID: "", ActorName: "system", ActorType: "system", SourceIP: "",
			Action: "THREAT_DETECTED", TargetType: "threat", TargetID: insertedID, HostID: c.HostID,
			Params: map[string]any{
				"threat_id": insertedID, "type": TypeExposedPort, "severity": nt.Severity,
				"host_id": c.HostID, "related_port": c.PortID, "port": c.Port, "proto": c.Proto,
				"rule_key": RuleKeyExposedPort, "source": SourcePortBaseline,
			},
			Result: "success",
		}
		return audit.Insert(ctx, tx, ev)
	})
}

// ============================== logging ==============================

func (svc *Service) logWarn(msg string, args ...any) {
	if svc != nil && svc.srv != nil && svc.srv.Log != nil {
		svc.srv.Log.Warn(msg, args...)
	}
}

func (svc *Service) nowUTC() time.Time {
	if svc != nil && svc.now != nil {
		return svc.now().UTC()
	}
	return time.Now().UTC()
}

func (svc *Service) logError(msg string, args ...any) {
	if svc != nil && svc.srv != nil && svc.srv.Log != nil {
		svc.srv.Log.Error(msg, args...)
	}
}
