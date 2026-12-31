package actions

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"sort"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/jackc/pgx/v5"
	"github.com/mkzhou1991/micro-ops/internal/api"
	"github.com/mkzhou1991/micro-ops/internal/audit"
	"github.com/mkzhou1991/micro-ops/internal/auth"
)

const sseHeartbeatInterval = 15 * time.Second

type rowScanner interface {
	Scan(dest ...any) error
}

type jobRow struct {
	ID              string
	Type            string
	Title           string
	RiskLevel       string
	Status          string
	RequestedBy     string
	RequestedByName string
	Reason          string
	CreatedAt       time.Time
	StartedAt       *time.Time
	FinishedAt      *time.Time
	Summary         string
	TargetCount     int
	SuccessCount    int
	FailedCount     int
}

func normalizeTimePtr(t *time.Time) *time.Time {
	if t == nil {
		return nil
	}
	u := t.UTC()
	return &u
}

func scanJobRow(sc rowScanner) (jobRow, error) {
	var j jobRow
	err := sc.Scan(&j.ID, &j.Type, &j.Title, &j.RiskLevel, &j.Status, &j.RequestedBy, &j.RequestedByName,
		&j.Reason, &j.CreatedAt, &j.StartedAt, &j.FinishedAt, &j.Summary,
		&j.TargetCount, &j.SuccessCount, &j.FailedCount)
	if err != nil {
		return j, err
	}
	j.CreatedAt = j.CreatedAt.UTC()
	j.StartedAt = normalizeTimePtr(j.StartedAt)
	j.FinishedAt = normalizeTimePtr(j.FinishedAt)
	return j, nil
}

func (j *jobRow) mapValue() map[string]any {
	return map[string]any{
		"id": j.ID, "type": j.Type, "title": j.Title, "risk_level": j.RiskLevel, "status": j.Status,
		"requested_by": j.RequestedBy, "requested_by_name": j.RequestedByName, "reason": j.Reason,
		"created_at": j.CreatedAt, "started_at": j.StartedAt, "finished_at": j.FinishedAt,
		"summary": j.Summary, "target_count": j.TargetCount, "success_count": j.SuccessCount, "failed_count": j.FailedCount,
	}
}

func scopeGroups(p *auth.Principal) []string {
	out := make([]string, 0, len(p.ScopeGroups))
	for g, ok := range p.ScopeGroups {
		if ok {
			out = append(out, g)
		}
	}
	sort.Strings(out)
	return out
}

func rawJSONOr(raw []byte, fallback string) json.RawMessage {
	if len(raw) == 0 || !json.Valid(raw) {
		return json.RawMessage(fallback)
	}
	return json.RawMessage(raw)
}

func (svc *Service) handleListJobs(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	p, _ := auth.FromContext(ctx)
	if p == nil {
		api.WriteError(w, r, http.StatusUnauthorized, "auth.required", "请先登录")
		return
	}
	page := parseBoundedInt(r.URL.Query().Get("page"), 1, 1, 100000)
	pageSize := parseBoundedInt(r.URL.Query().Get("page_size"), 20, 1, 100)
	args := make([]any, 0, 8)
	add := func(v any) string {
		args = append(args, v)
		return fmt.Sprintf("$%d", len(args))
	}
	where := make([]string, 0, 4)
	if status := strings.TrimSpace(r.URL.Query().Get("status")); status != "" {
		where = append(where, "j.status = "+add(status))
	}
	if typ := strings.TrimSpace(r.URL.Query().Get("type")); typ != "" {
		where = append(where, "j.type = "+add(typ))
	}
	if !p.HasGlobalScope() {
		userArg := add(p.UserID)
		groupArg := add(scopeGroups(p))
		where = append(where, fmt.Sprintf(`(j.requested_by = %s OR (
			EXISTS (SELECT 1 FROM jobs.job_targets st WHERE st.job_id = j.id)
			AND NOT EXISTS (
				SELECT 1 FROM jobs.job_targets st
				JOIN config.hosts sh ON sh.id = st.host_id
				WHERE st.job_id = j.id AND (sh.group_id IS NULL OR NOT (sh.group_id = ANY(%s)))
			)
		))`, userArg, groupArg))
	}
	whereSQL := ""
	if len(where) > 0 {
		whereSQL = " WHERE " + strings.Join(where, " AND ")
	}
	pool := svc.srv.Store.Pool
	var total int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM jobs.jobs j`+whereSQL, args...).Scan(&total); err != nil {
		svc.logError("count jobs failed", "error", err)
		api.WriteError(w, r, http.StatusInternalServerError, "internal_error", "任务列表查询失败")
		return
	}
	limitArg := add(pageSize)
	offsetArg := add((page - 1) * pageSize)
	query := `SELECT j.id, j.type, j.title, j.risk_level, j.status, j.requested_by,
		COALESCE(NULLIF(u.display_name,''), u.username, '') AS requested_by_name,
		j.reason, j.created_at, j.started_at, j.finished_at, j.summary,
		j.target_count, j.success_count, j.failed_count
		FROM jobs.jobs j LEFT JOIN config.users u ON u.id = j.requested_by` + whereSQL +
		` ORDER BY j.created_at DESC, j.id DESC LIMIT ` + limitArg + ` OFFSET ` + offsetArg
	rows, err := pool.Query(ctx, query, args...)
	if err != nil {
		svc.logError("list jobs failed", "error", err)
		api.WriteError(w, r, http.StatusInternalServerError, "internal_error", "任务列表查询失败")
		return
	}
	defer rows.Close()
	items := make([]map[string]any, 0)
	for rows.Next() {
		j, err := scanJobRow(rows)
		if err != nil {
			svc.logError("scan job failed", "error", err)
			api.WriteError(w, r, http.StatusInternalServerError, "internal_error", "任务列表查询失败")
			return
		}
		items = append(items, j.mapValue())
	}
	if err := rows.Err(); err != nil {
		api.WriteError(w, r, http.StatusInternalServerError, "internal_error", "任务列表查询失败")
		return
	}
	api.WriteJSON(w, http.StatusOK, map[string]any{
		"items": items, "total": total, "page": page, "page_size": pageSize,
	})
}

func (svc *Service) jobVisibleTo(ctx context.Context, p *auth.Principal, jobID, requestedBy string) (bool, error) {
	if p == nil {
		return false, nil
	}
	if p.Role == "admin" || p.HasGlobalScope() || requestedBy == p.UserID {
		return true, nil
	}
	rows, err := svc.srv.Store.Pool.Query(ctx, `
		SELECT DISTINCT COALESCE(h.group_id,'')
		FROM jobs.job_targets t LEFT JOIN config.hosts h ON h.id = t.host_id
		WHERE t.job_id = $1`, jobID)
	if err != nil {
		return false, err
	}
	defer rows.Close()
	groups := make([]string, 0)
	for rows.Next() {
		var g string
		if err := rows.Scan(&g); err != nil {
			return false, err
		}
		groups = append(groups, g)
	}
	if err := rows.Err(); err != nil {
		return false, err
	}
	return CanViewJob(p, requestedBy, groups), nil
}

func (svc *Service) handleGetJob(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	p, _ := auth.FromContext(ctx)
	if p == nil {
		api.WriteError(w, r, http.StatusUnauthorized, "auth.required", "请先登录")
		return
	}
	jobID := chi.URLParam(r, "id")
	pool := svc.srv.Store.Pool
	var j jobRow
	var cancelRequested bool
	var paramsRaw []byte
	var runbookID, previewID string
	err := pool.QueryRow(ctx, `SELECT j.id, j.type, j.title, j.risk_level, j.status, j.requested_by,
		COALESCE(NULLIF(u.display_name,''), u.username, '') AS requested_by_name,
		j.reason, j.created_at, j.started_at, j.finished_at, j.summary,
		j.target_count, j.success_count, j.failed_count,
		j.cancel_requested, j.params_json, COALESCE(j.runbook_id,''), COALESCE(j.preview_id,'')
		FROM jobs.jobs j LEFT JOIN config.users u ON u.id = j.requested_by WHERE j.id = $1`, jobID).
		Scan(&j.ID, &j.Type, &j.Title, &j.RiskLevel, &j.Status, &j.RequestedBy, &j.RequestedByName,
			&j.Reason, &j.CreatedAt, &j.StartedAt, &j.FinishedAt, &j.Summary,
			&j.TargetCount, &j.SuccessCount, &j.FailedCount,
			&cancelRequested, &paramsRaw, &runbookID, &previewID)
	if errors.Is(err, pgx.ErrNoRows) {
		api.WriteError(w, r, http.StatusNotFound, "not_found", "任务不存在或不在当前账号范围内")
		return
	}
	if err != nil {
		svc.logError("load job failed", "error", err)
		api.WriteError(w, r, http.StatusInternalServerError, "internal_error", "任务详情查询失败")
		return
	}
	visible, err := svc.jobVisibleTo(ctx, p, j.ID, j.RequestedBy)
	if err != nil {
		api.WriteError(w, r, http.StatusInternalServerError, "internal_error", "任务详情查询失败")
		return
	}
	if !visible {
		api.WriteError(w, r, http.StatusNotFound, "not_found", "任务不存在或不在当前账号范围内")
		return
	}
	j.CreatedAt = j.CreatedAt.UTC()
	j.StartedAt = normalizeTimePtr(j.StartedAt)
	j.FinishedAt = normalizeTimePtr(j.FinishedAt)
	paramsVal := any(map[string]any{})
	if m, derr := decodeParamsMap(paramsRaw); derr == nil {
		paramsVal = m
	}
	jobMap := j.mapValue()
	jobMap["cancel_requested"] = cancelRequested
	jobMap["params"] = paramsVal
	jobMap["runbook_id"] = runbookID
	jobMap["preview_id"] = previewID

	outputsByHost := map[string][]map[string]any{}
	orows, err := pool.Query(ctx, `SELECT host_id, ts, stream, chunk FROM jobs.job_target_outputs
		WHERE job_id = $1 ORDER BY host_id, seq`, jobID)
	if err != nil {
		api.WriteError(w, r, http.StatusInternalServerError, "internal_error", "任务输出查询失败")
		return
	}
	for orows.Next() {
		var hostID, stream, chunk string
		var ts time.Time
		if err := orows.Scan(&hostID, &ts, &stream, &chunk); err != nil {
			orows.Close()
			api.WriteError(w, r, http.StatusInternalServerError, "internal_error", "任务输出查询失败")
			return
		}
		outputsByHost[hostID] = append(outputsByHost[hostID], map[string]any{
			"ts": ts.UTC(), "stream": stream, "chunk": chunk,
		})
	}
	orows.Close()
	if err := orows.Err(); err != nil {
		api.WriteError(w, r, http.StatusInternalServerError, "internal_error", "任务输出查询失败")
		return
	}

	trows, err := pool.Query(ctx, `SELECT t.host_id, COALESCE(h.name, t.host_id), t.status, t.attempt,
		t.exit_code, t.error_code, t.error_message, t.result_json, t.started_at, t.finished_at, t.cancel_requested
		FROM jobs.job_targets t LEFT JOIN config.hosts h ON h.id = t.host_id
		WHERE t.job_id = $1 ORDER BY t.host_id`, jobID)
	if err != nil {
		api.WriteError(w, r, http.StatusInternalServerError, "internal_error", "任务目标查询失败")
		return
	}
	defer trows.Close()
	targets := make([]map[string]any, 0)
	for trows.Next() {
		var hostID, hostName, status, errorCode, errorMessage string
		var attempt int
		var exitCode *int32
		var resultRaw []byte
		var startedAt, finishedAt *time.Time
		var targetCancel bool
		if err := trows.Scan(&hostID, &hostName, &status, &attempt, &exitCode, &errorCode, &errorMessage,
			&resultRaw, &startedAt, &finishedAt, &targetCancel); err != nil {
			api.WriteError(w, r, http.StatusInternalServerError, "internal_error", "任务目标查询失败")
			return
		}
		outs := outputsByHost[hostID]
		if outs == nil {
			outs = []map[string]any{}
		}
		targets = append(targets, map[string]any{
			"host_id": hostID, "host_name": hostName, "status": status, "attempt": attempt,
			"exit_code": exitCode, "error_code": errorCode, "error_message": errorMessage,
			"result_json": rawJSONOr(resultRaw, "{}"),
			"started_at":  normalizeTimePtr(startedAt), "finished_at": normalizeTimePtr(finishedAt),
			"cancel_requested": targetCancel, "outputs": outs,
		})
	}
	if err := trows.Err(); err != nil {
		api.WriteError(w, r, http.StatusInternalServerError, "internal_error", "任务目标查询失败")
		return
	}

	auditEvents := make([]map[string]any, 0)
	arows, err := pool.Query(ctx, `SELECT seq, ts, actor_id, actor_name, actor_type, action, target_type, target_id,
		host_id, result, result_code, params_json, duration_ms
		FROM audit.audit_events WHERE job_id = $1 ORDER BY seq ASC LIMIT 200`, jobID)
	if err == nil {
		for arows.Next() {
			var seq, durationMS int64
			var ts time.Time
			var actorID, actorName, actorType, action, targetType, targetID, hostID, result, resultCode string
			var paramsRaw []byte
			if err := arows.Scan(&seq, &ts, &actorID, &actorName, &actorType, &action, &targetType, &targetID,
				&hostID, &result, &resultCode, &paramsRaw, &durationMS); err != nil {
				break
			}
			auditEvents = append(auditEvents, map[string]any{
				"seq": seq, "ts": ts.UTC(), "actor_id": actorID, "actor_name": actorName, "actor_type": actorType,
				"action": action, "target_type": targetType, "target_id": targetID, "host_id": hostID,
				"result": result, "result_code": resultCode, "params": rawJSONOr(paramsRaw, "{}"),
				"duration_ms": durationMS, "job_id": jobID,
			})
		}
		arows.Close()
	}
	api.WriteJSON(w, http.StatusOK, map[string]any{
		"job": jobMap, "targets": targets, "audit_events": auditEvents,
	})
}

var (
	errJobNotFound = errors.New("job not found")
	errJobFinished = errors.New("job finished")
)

func (svc *Service) handleCancelJob(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	p, _ := auth.FromContext(ctx)
	if p == nil {
		api.WriteError(w, r, http.StatusUnauthorized, "auth.required", "请先登录")
		return
	}
	if p.AuthType == "token" {
		api.WriteError(w, r, http.StatusForbidden, "auth.forbidden", "API Token 不能取消任务，请使用交互式登录")
		return
	}
	jobID := chi.URLParam(r, "id")
	pool := svc.srv.Store.Pool
	var requestedBy string
	err := pool.QueryRow(ctx, `SELECT requested_by FROM jobs.jobs WHERE id = $1`, jobID).Scan(&requestedBy)
	if errors.Is(err, pgx.ErrNoRows) {
		api.WriteError(w, r, http.StatusNotFound, "not_found", "任务不存在或不在当前账号范围内")
		return
	}
	if err != nil {
		api.WriteError(w, r, http.StatusInternalServerError, "internal_error", "任务查询失败")
		return
	}
	visible, err := svc.jobVisibleTo(ctx, p, jobID, requestedBy)
	if err != nil {
		api.WriteError(w, r, http.StatusInternalServerError, "internal_error", "任务查询失败")
		return
	}
	if !visible {
		api.WriteError(w, r, http.StatusNotFound, "not_found", "任务不存在或不在当前账号范围内")
		return
	}
	if requestedBy != p.UserID && p.Role != "admin" {
		svc.auditAccessDenied(ctx, p, []string{"job.owner_or_admin"}, jobID, map[string]any{
			"job_id": jobID, "path": r.URL.Path, "method": r.Method,
		})
		api.WriteError(w, r, http.StatusForbidden, "auth.forbidden", "只有任务发起人或管理员可以取消任务")
		return
	}

	var (
		cancelledQueued  []string
		activeHosts      []string
		counts           TargetCounts
		remainingPending int
	)
	err = svc.srv.Store.InTx(ctx, func(tx pgx.Tx) error {
		var status, requester string
		if err := tx.QueryRow(ctx, `SELECT status, requested_by FROM jobs.jobs WHERE id = $1 FOR UPDATE`, jobID).Scan(&status, &requester); err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				return errJobNotFound
			}
			return err
		}
		if requester != p.UserID && p.Role != "admin" {
			return errJobNotFound
		}
		switch status {
		case JobQueued, JobRunning, "dispatched":
		default:
			return errJobFinished
		}
		qrows, err := tx.Query(ctx, `UPDATE jobs.job_targets
			SET status='cancelled', error_code='cancelled', error_message='任务已取消，目标未派发',
			    finished_at=now(), updated_at=now()
			WHERE job_id=$1 AND status='queued' RETURNING host_id`, jobID)
		if err != nil {
			return err
		}
		for qrows.Next() {
			var h string
			if err := qrows.Scan(&h); err != nil {
				qrows.Close()
				return err
			}
			cancelledQueued = append(cancelledQueued, h)
		}
		qrows.Close()
		if err := qrows.Err(); err != nil {
			return err
		}
		arows, err := tx.Query(ctx, `UPDATE jobs.job_targets
			SET cancel_requested=true, updated_at=now()
			WHERE job_id=$1 AND status IN ('running','dispatched') RETURNING host_id`, jobID)
		if err != nil {
			return err
		}
		for arows.Next() {
			var h string
			if err := arows.Scan(&h); err != nil {
				arows.Close()
				return err
			}
			activeHosts = append(activeHosts, h)
		}
		arows.Close()
		if err := arows.Err(); err != nil {
			return err
		}
		srows, err := tx.Query(ctx, `SELECT status FROM jobs.job_targets WHERE job_id = $1`, jobID)
		if err != nil {
			return err
		}
		statuses := make([]string, 0)
		for srows.Next() {
			var st string
			if err := srows.Scan(&st); err != nil {
				srows.Close()
				return err
			}
			statuses = append(statuses, st)
		}
		srows.Close()
		if err := srows.Err(); err != nil {
			return err
		}
		counts = CountTargets(statuses)
		remainingPending = counts.Pending
		summary := SummarizeJob(JobCancelled, counts)
		if remainingPending == 0 {
			_, err = tx.Exec(ctx, `UPDATE jobs.jobs SET cancel_requested=true, status='cancelled', summary=$2,
				success_count=$3, failed_count=$4, finished_at=now() WHERE id=$1`,
				jobID, summary, counts.Success, counts.FailedCount())
		} else {
			_, err = tx.Exec(ctx, `UPDATE jobs.jobs SET cancel_requested=true, status='cancelled', summary=$2,
				success_count=$3, failed_count=$4 WHERE id=$1`,
				jobID, summary, counts.Success, counts.FailedCount())
		}
		if err != nil {
			return err
		}
		ev := audit.FromPrincipal(p, "JOB_CANCELLED", "job", jobID, "")
		ev.JobID = jobID
		ev.Result = "success"
		ev.Params = map[string]any{
			"job_id": jobID, "cancelled_queued": cancelledQueued,
			"cancel_requested_running": activeHosts, "status": JobCancelled,
		}
		return audit.Insert(ctx, tx, ev)
	})
	if err != nil {
		switch {
		case errors.Is(err, errJobNotFound):
			api.WriteError(w, r, http.StatusNotFound, "not_found", "任务不存在或不在当前账号范围内")
		case errors.Is(err, errJobFinished):
			svc.auditActionDenied(ctx, p, "job.cancel", "job_not_cancellable", "任务已结束，无法取消", map[string]any{"job_id": jobID})
			api.WriteError(w, r, http.StatusConflict, "job_not_cancellable", "任务已结束或正在结束，无法取消")
		default:
			svc.logError("cancel job failed", "job_id", jobID, "error", err)
			api.WriteError(w, r, http.StatusInternalServerError, "internal_error", "任务取消失败")
		}
		return
	}
	// Best-effort cancellation signal to online hosts currently running a target.
	for _, hostID := range activeHosts {
		if svc.proxy != nil && svc.proxy.Online(hostID) {
			if err := svc.proxy.SendActionCancel(hostID, jobID); err != nil {
				svc.logWarn("send action cancel failed", "job_id", jobID, "host_id", hostID, "error", err)
			}
		}
	}
	meta, merr := svc.loadEventMeta(ctx, jobID)
	if merr != nil {
		svc.logWarn("load job event meta failed", "job_id", jobID, "error", merr)
	}
	extra := map[string]any{
		"cancel_requested": true, "success_count": counts.Success, "failed_count": counts.FailedCount(),
	}
	if remainingPending == 0 {
		svc.publish("job.finished", jobID, JobCancelled, meta, extra)
	} else {
		extra["pending"] = remainingPending
		svc.publish("job.progress", jobID, JobCancelled, meta, extra)
	}
	api.WriteJSON(w, http.StatusOK, map[string]any{
		"job_id": jobID, "status": JobCancelled, "cancel_requested": true,
		"cancelled_targets": len(cancelledQueued), "cancel_requested_targets": len(activeHosts),
	})
}

func (svc *Service) handleJobStream(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	p, _ := auth.FromContext(ctx)
	if p == nil {
		api.WriteError(w, r, http.StatusUnauthorized, "auth.required", "请先登录")
		return
	}
	jobID := chi.URLParam(r, "id")
	var requestedBy string
	err := svc.srv.Store.Pool.QueryRow(ctx, `SELECT requested_by FROM jobs.jobs WHERE id=$1`, jobID).Scan(&requestedBy)
	if errors.Is(err, pgx.ErrNoRows) {
		api.WriteError(w, r, http.StatusNotFound, "not_found", "任务不存在或不在当前账号范围内")
		return
	}
	if err != nil {
		api.WriteError(w, r, http.StatusInternalServerError, "internal_error", "任务查询失败")
		return
	}
	visible, err := svc.jobVisibleTo(ctx, p, jobID, requestedBy)
	if err != nil {
		api.WriteError(w, r, http.StatusInternalServerError, "internal_error", "任务查询失败")
		return
	}
	if !visible {
		api.WriteError(w, r, http.StatusNotFound, "not_found", "任务不存在或不在当前账号范围内")
		return
	}
	svc.serveSSE(w, r, p, jobID)
}

func (svc *Service) handleEventStream(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	p, _ := auth.FromContext(ctx)
	if p == nil {
		api.WriteError(w, r, http.StatusUnauthorized, "auth.required", "请先登录")
		return
	}
	topics := strings.TrimSpace(r.URL.Query().Get("topics"))
	if topics != "" {
		hasJobs := false
		for _, t := range strings.Split(topics, ",") {
			if strings.TrimSpace(t) == "jobs" {
				hasJobs = true
				break
			}
		}
		if !hasJobs {
			api.WriteError(w, r, http.StatusBadRequest, "validation_failed", "topics 仅支持 jobs")
			return
		}
	}
	svc.serveSSE(w, r, p, "")
}

func (svc *Service) serveSSE(w http.ResponseWriter, r *http.Request, p *auth.Principal, jobID string) {
	flusher, ok := w.(http.Flusher)
	if !ok {
		api.WriteError(w, r, http.StatusInternalServerError, "internal_error", "当前连接不支持流式响应")
		return
	}
	ch, unsubscribe := svc.hub.Subscribe(p, jobID)
	defer unsubscribe()
	h := w.Header()
	h.Set("Content-Type", "text/event-stream")
	h.Set("Cache-Control", "no-cache, no-transform")
	h.Set("Connection", "keep-alive")
	h.Set("X-Accel-Buffering", "no")
	w.WriteHeader(http.StatusOK)
	if _, err := io.WriteString(w, ": connected\n\n"); err != nil {
		return
	}
	flusher.Flush()
	ticker := time.NewTicker(sseHeartbeatInterval)
	defer ticker.Stop()
	for {
		select {
		case <-r.Context().Done():
			return
		case <-ticker.C:
			if _, err := io.WriteString(w, ": heartbeat\n\n"); err != nil {
				return
			}
			flusher.Flush()
		case msg, ok := <-ch:
			if !ok {
				return
			}
			if _, err := fmt.Fprintf(w, "event: %s\ndata: %s\n\n", msg.Event, msg.Data); err != nil {
				return
			}
			flusher.Flush()
		}
	}
}
