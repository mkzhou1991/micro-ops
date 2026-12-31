package actions

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/mkzhou1991/micro-ops/internal/agentproxy"
	"github.com/mkzhou1991/micro-ops/internal/audit"
)

const (
	jobClaimLockID      = 742002
	jobPollInterval     = 500 * time.Millisecond
	workerShutdownGrace = 8 * time.Second
)

// Start runs startup recovery first (never auto-replaying interrupted
// targets), then starts the worker pool and blocks until ctx is cancelled.
func (svc *Service) Start(ctx context.Context) {
	for {
		if ctx.Err() != nil {
			return
		}
		if err := svc.recoverUnknown(ctx); err == nil {
			break
		} else {
			svc.logWarn("job recovery failed; retrying", "error", err)
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(time.Second):
		}
	}
	for i := 0; i < svc.workers; i++ {
		svc.wg.Add(1)
		go func() {
			defer svc.wg.Done()
			svc.workerLoop(ctx)
		}()
	}
	<-ctx.Done()
	done := make(chan struct{})
	go func() {
		svc.wg.Wait()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(workerShutdownGrace):
		svc.logWarn("job workers did not stop within shutdown grace period")
	}
}

func (svc *Service) workerLoop(ctx context.Context) {
	for {
		if ctx.Err() != nil {
			return
		}
		jobID, ok, err := svc.claimJob(ctx)
		if err != nil {
			if ctx.Err() != nil {
				return
			}
			svc.logWarn("claim job failed", "error", err)
			select {
			case <-ctx.Done():
				return
			case <-time.After(time.Second):
			}
			continue
		}
		if ok {
			svc.runJob(ctx, jobID)
			continue
		}
		wait := time.NewTimer(jobPollInterval)
		select {
		case <-ctx.Done():
			wait.Stop()
			return
		case <-svc.wake:
			wait.Stop()
		case <-wait.C:
		}
	}
}

// claimJob atomically reserves a queued job. pg_advisory_xact_lock serializes
// claims across workers/instances, and the NOT EXISTS check ensures no two
// running jobs hold targets on the same host at once (one write job per host).
func (svc *Service) claimJob(ctx context.Context) (string, bool, error) {
	var jobID string
	err := svc.srv.Store.InTx(ctx, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock($1::bigint)`, jobClaimLockID); err != nil {
			return err
		}
		var id string
		err := tx.QueryRow(ctx, `
			SELECT j.id FROM jobs.jobs j
			WHERE j.status = 'queued'
			  AND NOT EXISTS (
				SELECT 1 FROM jobs.job_targets ot
				JOIN jobs.jobs oj ON oj.id = ot.job_id
				WHERE ot.host_id IN (SELECT my.host_id FROM jobs.job_targets my WHERE my.job_id = j.id)
				  AND oj.id <> j.id
				  AND (oj.status IN ('running','dispatched') OR ot.status IN ('running','dispatched'))
			  )
			ORDER BY j.created_at ASC, j.id ASC
			LIMIT 1
			FOR UPDATE OF j SKIP LOCKED`).Scan(&id)
		if errors.Is(err, pgx.ErrNoRows) {
			return nil
		}
		if err != nil {
			return err
		}
		ct, err := tx.Exec(ctx, `UPDATE jobs.jobs SET status='running', started_at=COALESCE(started_at, now())
			WHERE id=$1 AND status='queued'`, id)
		if err != nil {
			return err
		}
		if ct.RowsAffected() != 1 {
			return nil
		}
		jobID = id
		return nil
	})
	if err != nil {
		return "", false, err
	}
	return jobID, jobID != "", nil
}

// recoverUnknown marks interrupted targets unknown, cancels never-dispatched
// queued targets of interrupted jobs and writes system JOB_RECOVERED_UNKNOWN
// audits in one fail-closed transaction. It never re-dispatches a target.
func (svc *Service) recoverUnknown(ctx context.Context) error {
	type recoveredJob struct {
		id         string
		status     string
		cancelFlag bool
	}
	return svc.srv.Store.InTx(ctx, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT id, status, cancel_requested FROM jobs.jobs
			WHERE status IN ('running','dispatched') OR (status='cancelled' AND finished_at IS NULL)
			ORDER BY id FOR UPDATE`)
		if err != nil {
			return err
		}
		var jobs []recoveredJob
		for rows.Next() {
			var rj recoveredJob
			if err := rows.Scan(&rj.id, &rj.status, &rj.cancelFlag); err != nil {
				rows.Close()
				return err
			}
			jobs = append(jobs, rj)
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return err
		}
		for _, rj := range jobs {
			unknownHosts := make([]string, 0)
			urows, err := tx.Query(ctx, `UPDATE jobs.job_targets
				SET status='unknown', error_code='result_unknown',
				    error_message='控制面重启：执行结果未知，需人工确认（未自动重放）',
				    finished_at=COALESCE(finished_at, now()), updated_at=now()
				WHERE job_id=$1 AND status IN ('dispatched','running') RETURNING host_id`, rj.id)
			if err != nil {
				return err
			}
			for urows.Next() {
				var h string
				if err := urows.Scan(&h); err != nil {
					urows.Close()
					return err
				}
				unknownHosts = append(unknownHosts, h)
			}
			urows.Close()
			if err := urows.Err(); err != nil {
				return err
			}

			queuedHosts := make([]string, 0)
			qStatus, qCode, qMsg := TargetCancelled, "not_dispatched", "控制面重启：目标未派发，已取消（不自动重放）"
			if rj.status == JobCancelled {
				qCode, qMsg = "cancelled", "任务已取消，目标未派发"
			}
			qrows, err := tx.Query(ctx, `UPDATE jobs.job_targets
				SET status=$2, error_code=$3, error_message=$4, finished_at=now(), updated_at=now()
				WHERE job_id=$1 AND status='queued' RETURNING host_id`, rj.id, qStatus, qCode, qMsg)
			if err != nil {
				return err
			}
			for qrows.Next() {
				var h string
				if err := qrows.Scan(&h); err != nil {
					qrows.Close()
					return err
				}
				queuedHosts = append(queuedHosts, h)
			}
			qrows.Close()
			if err := qrows.Err(); err != nil {
				return err
			}

			srows, err := tx.Query(ctx, `SELECT status FROM jobs.job_targets WHERE job_id=$1`, rj.id)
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
			counts := CountTargets(statuses)
			newStatus := rj.status
			var summary string
			switch rj.status {
			case JobRunning, "dispatched":
				if len(unknownHosts) > 0 || len(queuedHosts) > 0 || counts.Pending > 0 {
					newStatus = JobUnknown
				} else {
					newStatus = DeriveJobStatus(statuses, rj.cancelFlag)
				}
				if newStatus == JobUnknown {
					summary = "控制面重启：任务未全部确认成功，结果未知，需人工确认（未自动重放）"
				} else {
					summary = SummarizeJob(newStatus, counts)
				}
				if _, err := tx.Exec(ctx, `UPDATE jobs.jobs SET status=$2, success_count=$3, failed_count=$4,
					summary=$5, finished_at=COALESCE(finished_at, now()) WHERE id=$1`,
					rj.id, newStatus, counts.Success, counts.FailedCount(), summary); err != nil {
					return err
				}
			case JobCancelled:
				newStatus = JobCancelled
				summary = SummarizeJob(JobCancelled, counts)
				if _, err := tx.Exec(ctx, `UPDATE jobs.jobs SET status='cancelled', success_count=$2, failed_count=$3,
					summary=$4, finished_at=COALESCE(finished_at, now()) WHERE id=$1`,
					rj.id, counts.Success, counts.FailedCount(), summary); err != nil {
					return err
				}
			}
			ev := audit.Event{
				ActorType: "system", ActorName: "system", Action: "JOB_RECOVERED_UNKNOWN",
				TargetType: "job", TargetID: rj.id, JobID: rj.id, Result: "success",
				Params: map[string]any{
					"job_id": rj.id, "previous_status": rj.status, "new_status": newStatus,
					"unknown_hosts": unknownHosts, "cancelled_queued_hosts": queuedHosts,
				},
			}
			if err := audit.Insert(ctx, tx, ev); err != nil {
				return err
			}
		}
		return nil
	})
}

func (svc *Service) jobCancelRequestedFresh(jobID string) bool {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	var v bool
	if err := svc.srv.Store.Pool.QueryRow(ctx, `SELECT cancel_requested FROM jobs.jobs WHERE id=$1`, jobID).Scan(&v); err != nil {
		return false
	}
	return v
}

func failedOutcome(code, message string, abort bool) targetOutcome {
	return targetOutcome{Status: TargetFailed, ErrorCode: code, ErrorMessage: message, ResultJSON: "{}", AbortJob: abort}
}

func unknownOutcome(code, message string) targetOutcome {
	return targetOutcome{Status: TargetUnknown, ErrorCode: code, ErrorMessage: message, ResultJSON: "{}", AbortJob: true}
}

func (svc *Service) executeTarget(ctx context.Context, jobID, hostID string, def *ActionDefinition, params map[string]any, reason string) targetOutcome {
	pool := svc.srv.Store.Pool
	var hostStatus string
	var capEnabled bool
	err := pool.QueryRow(ctx, `SELECT h.status,
		COALESCE((SELECT c.enabled FROM config.host_capabilities c WHERE c.host_id=h.id AND c.capability=$2), false)
		FROM config.hosts h WHERE h.id=$1`, hostID, def.Capability).Scan(&hostStatus, &capEnabled)
	if errors.Is(err, pgx.ErrNoRows) {
		return failedOutcome("host_offline", "主机不存在或离线，未下发（不重试）", false)
	}
	if err != nil {
		if ctx.Err() != nil {
			return unknownOutcome("result_unknown", "控制面关闭，目标未执行，结果未知（不自动重放）")
		}
		return failedOutcome("state_check_failed", "主机状态校验失败，未下发: "+truncateUTF8(err.Error(), 200), true)
	}
	online := hostStatus == "online" && svc.proxy != nil && svc.proxy.Online(hostID)
	if !online {
		return failedOutcome("host_offline", "主机离线或隧道不存在，未下发（不重试）", false)
	}
	if def.Capability != "" && !capEnabled {
		return failedOutcome("capability_disabled", "主机能力已关闭: "+def.Capability+"，未下发", false)
	}

	// Mark dispatched/running before SendAction so a crash anywhere after this
	// point leaves the target recoverable as unknown (never auto-replayed).
	var attempt int
	err = pool.QueryRow(ctx, `UPDATE jobs.job_targets
		SET status='running', attempt=attempt+1, dispatched_at=now(), started_at=now(),
		    updated_at=now(), error_code='', error_message=''
		WHERE job_id=$1 AND host_id=$2 AND status='queued'
		RETURNING attempt`, jobID, hostID).Scan(&attempt)
	if errors.Is(err, pgx.ErrNoRows) {
		// Cancelled (or already handled) before dispatch.
		return targetOutcome{Skip: true}
	}
	if err != nil {
		if ctx.Err() != nil {
			return unknownOutcome("result_unknown", "控制面关闭，目标下发状态不确定，结果未知（不自动重放）")
		}
		return failedOutcome("state_update_failed", "更新目标状态失败: "+truncateUTF8(err.Error(), 200), true)
	}

	waiter := svc.proxy.RegisterActionWaiter(jobID)
	defer svc.proxy.UnregisterActionWaiter(jobID)
	dispatchParams := params
	if def.Type == "port.acl.apply" {
		payload, perr := svc.buildACLApplyPayload(ctx, hostID, params)
		if perr != nil {
			return failedOutcome("validation_failed", "端口访问策略解析失败："+truncateUTF8(perr.Error(), 200), false)
		}
		dispatchParams = payload
	}
	if err := svc.proxy.SendAction(ctx, hostID, jobID, def.Type, dispatchParams, reason, def.Timeout); err != nil {
		if errors.Is(err, agentproxy.ErrHostOffline) {
			return failedOutcome("host_offline", "下发时主机离线（隧道已断开），未执行", false)
		}
		if ctx.Err() != nil {
			return unknownOutcome("result_unknown", "控制面关闭，目标下发结果不确定，结果未知（不自动重放）")
		}
		return failedOutcome("dispatch_failed", "动作下发失败: "+truncateUTF8(err.Error(), 200), false)
	}
	timer := time.NewTimer(def.Timeout)
	defer timer.Stop()
	select {
	case res := <-waiter:
		return classifyActionResult(res)
	case <-timer.C:
		if svc.jobCancelRequestedFresh(jobID) {
			return targetOutcome{Status: TargetCancelled, ErrorCode: "cancelled",
				ErrorMessage: "任务已取消，等待远端结果超时", ResultJSON: "{}", AbortJob: true}
		}
		// Sent to the agent but no result: result is unknown, never retry.
		return targetOutcome{Status: TargetUnknown, ErrorCode: "result_unknown",
			ErrorMessage: fmt.Sprintf("等待 Agent 结果超时（%s），结果未知，未自动重放", def.Timeout),
			ResultJSON:   "{}", AbortJob: true}
	case <-ctx.Done():
		if svc.jobCancelRequestedFresh(jobID) {
			return targetOutcome{Status: TargetCancelled, ErrorCode: "cancelled",
				ErrorMessage: "任务已取消", ResultJSON: "{}", AbortJob: true}
		}
		return targetOutcome{Status: TargetUnknown, ErrorCode: "result_unknown",
			ErrorMessage: "控制面关闭或请求取消，执行结果未知，未自动重放", ResultJSON: "{}", AbortJob: true}
	}
}

func (svc *Service) applyTargetOutcome(ctx context.Context, jobID, hostID string, def *ActionDefinition, out targetOutcome, meta eventMeta) error {
	opCtx, cancel := ensureDBContext(ctx)
	defer cancel()
	pool := svc.srv.Store.Pool
	var lastErr error
	for attempt := 0; attempt < 3; attempt++ {
		err := svc.srv.Store.InTx(opCtx, func(tx pgx.Tx) error {
			var jobCancel bool
			if err := tx.QueryRow(opCtx, `SELECT cancel_requested FROM jobs.jobs WHERE id=$1 FOR UPDATE`, jobID).Scan(&jobCancel); err != nil {
				return err
			}
			var targetCancel bool
			_ = tx.QueryRow(opCtx, `SELECT cancel_requested FROM jobs.job_targets WHERE job_id=$1 AND host_id=$2 FOR UPDATE`, jobID, hostID).Scan(&targetCancel)
			status := out.Status
			exitCode := out.ExitCode
			ec := out.ErrorCode
			em := out.ErrorMessage
			if (jobCancel || targetCancel) && status != TargetSuccess {
				status = TargetCancelled
				ec = "cancelled"
				if em == "" {
					em = "任务已取消"
				} else if !strings.Contains(em, "取消") {
					em = "任务已取消：" + em
				}
				exitCode = nil
			}
			switch status {
			case TargetSuccess, TargetFailed, TargetTimeout, TargetUnknown, TargetCancelled:
			default:
				status = TargetFailed
			}
			normalized := normalizeResultJSON(out.ResultJSON, resultJSONMaxBytes)
			if _, err := tx.Exec(opCtx, `UPDATE jobs.job_targets
				SET status=$3, exit_code=$4, error_code=$5, error_message=$6, result_json=$7::jsonb,
				    finished_at=now(), updated_at=now()
				WHERE job_id=$1 AND host_id=$2`,
				jobID, hostID, status, exitCode, ec, truncateUTF8(em, errorMessageMaxBytes), string(normalized)); err != nil {
				return err
			}
			var seq int
			if err := tx.QueryRow(opCtx, `SELECT COALESCE(MAX(seq),0) FROM jobs.job_target_outputs WHERE job_id=$1 AND host_id=$2`, jobID, hostID).Scan(&seq); err != nil {
				return err
			}
			valOut := out
			valOut.ErrorMessage = em
			valOut.ResultJSON = string(normalized)
			for _, o := range buildTargetOutputs(valOut) {
				seq++
				if _, err := tx.Exec(opCtx, `INSERT INTO jobs.job_target_outputs (job_id, host_id, seq, ts, stream, chunk)
					VALUES ($1,$2,$3,now(),$4,$5)`, jobID, hostID, seq, o.Stream, o.Chunk); err != nil {
					return err
				}
			}
			ev := audit.Event{
				ActorType: "system", ActorName: "system", Action: "JOB_RESULT",
				TargetType: "job", TargetID: jobID, HostID: hostID, JobID: jobID,
				Result: "success", ResultCode: "ok",
			}
			if status != TargetSuccess {
				ev.Result = "failure"
				ev.ResultCode = ec
				if ev.ResultCode == "" {
					ev.ResultCode = status
				}
			}
			var exitVal any
			if exitCode != nil {
				exitVal = *exitCode
			}
			ev.Params = map[string]any{
				"job_id": jobID, "host_id": hostID, "action_type": def.Type, "target_status": status,
				"exit_code": exitVal, "error_code": ec, "error_message": truncateUTF8(em, 512),
			}
			return audit.Insert(opCtx, tx, ev)
		})
		if err == nil {
			lastErr = nil
			break
		}
		lastErr = err
		select {
		case <-opCtx.Done():
			return opCtx.Err()
		case <-time.After(time.Duration(attempt+1) * 100 * time.Millisecond):
		}
	}
	if lastErr != nil {
		return lastErr
	}
	actualStatus, actualCode := out.Status, out.ErrorCode
	qctx, qcancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer qcancel()
	_ = pool.QueryRow(qctx, `SELECT status, error_code FROM jobs.job_targets WHERE job_id=$1 AND host_id=$2`, jobID, hostID).
		Scan(&actualStatus, &actualCode)
	svc.publish("job.target_result", jobID, actualStatus, meta, map[string]any{
		"host_id": hostID, "target_status": actualStatus, "error_code": actualCode,
	})
	return nil
}

// terminateQueuedTargets moves still-queued targets of a job to a terminal
// state, writing one JOB_RESULT audit per target (fail-closed).
func (svc *Service) terminateQueuedTargets(ctx context.Context, jobID, targetStatus, code, message string, meta eventMeta) error {
	opCtx, cancel := ensureDBContext(ctx)
	defer cancel()
	var lastErr error
	for attempt := 0; attempt < 3; attempt++ {
		err := svc.srv.Store.InTx(opCtx, func(tx pgx.Tx) error {
			var id string
			if err := tx.QueryRow(opCtx, `SELECT id FROM jobs.jobs WHERE id=$1 FOR UPDATE`, jobID).Scan(&id); err != nil {
				return err
			}
			rows, err := tx.Query(opCtx, `UPDATE jobs.job_targets
				SET status=$2, error_code=$3, error_message=$4, finished_at=now(), updated_at=now()
				WHERE job_id=$1 AND status='queued' RETURNING host_id`,
				jobID, targetStatus, code, truncateUTF8(message, errorMessageMaxBytes))
			if err != nil {
				return err
			}
			hosts := make([]string, 0)
			for rows.Next() {
				var h string
				if err := rows.Scan(&h); err != nil {
					rows.Close()
					return err
				}
				hosts = append(hosts, h)
			}
			rows.Close()
			if err := rows.Err(); err != nil {
				return err
			}
			for _, h := range hosts {
				ev := audit.Event{
					ActorType: "system", ActorName: "system", Action: "JOB_RESULT",
					TargetType: "job", TargetID: jobID, HostID: h, JobID: jobID,
					Result: "failure", ResultCode: code,
					Params: map[string]any{
						"job_id": jobID, "host_id": h, "target_status": targetStatus,
						"exit_code": nil, "error_code": code, "error_message": truncateUTF8(message, 512),
					},
				}
				if err := audit.Insert(opCtx, tx, ev); err != nil {
					return err
				}
			}
			return nil
		})
		if err == nil {
			lastErr = nil
			break
		}
		lastErr = err
		select {
		case <-opCtx.Done():
			return opCtx.Err()
		case <-time.After(time.Duration(attempt+1) * 100 * time.Millisecond):
		}
	}
	return lastErr
}

// refreshJob recomputes counts/summary and (when all targets are terminal)
// derives and persists the parent job status; it then publishes progress or
// finished SSE events.
func (svc *Service) refreshJob(ctx context.Context, jobID string, meta eventMeta) (bool, error) {
	opCtx, cancel := ensureDBContext(ctx)
	defer cancel()
	var (
		terminal  bool
		newStatus string
		counts    TargetCounts
	)
	var lastErr error
	for attempt := 0; attempt < 3; attempt++ {
		err := svc.srv.Store.InTx(opCtx, func(tx pgx.Tx) error {
			var existingStatus string
			var cancelReq bool
			err := tx.QueryRow(opCtx, `SELECT status, cancel_requested FROM jobs.jobs WHERE id=$1 FOR UPDATE`, jobID).
				Scan(&existingStatus, &cancelReq)
			if errors.Is(err, pgx.ErrNoRows) {
				terminal, newStatus = true, ""
				return nil
			}
			if err != nil {
				return err
			}
			rows, err := tx.Query(opCtx, `SELECT status FROM jobs.job_targets WHERE job_id=$1`, jobID)
			if err != nil {
				return err
			}
			statuses := make([]string, 0)
			for rows.Next() {
				var st string
				if err := rows.Scan(&st); err != nil {
					rows.Close()
					return err
				}
				statuses = append(statuses, st)
			}
			rows.Close()
			if err := rows.Err(); err != nil {
				return err
			}
			counts = CountTargets(statuses)
			if counts.Pending > 0 {
				newStatus = existingStatus
				if newStatus == "" {
					newStatus = JobRunning
				}
				summary := SummarizeJob(newStatus, counts)
				if _, err := tx.Exec(opCtx, `UPDATE jobs.jobs SET success_count=$2, failed_count=$3, summary=$4 WHERE id=$1`,
					jobID, counts.Success, counts.FailedCount(), summary); err != nil {
					return err
				}
				terminal = false
				return nil
			}
			derived := DeriveJobStatus(statuses, cancelReq)
			newStatus = derived
			summary := SummarizeJob(derived, counts)
			if _, err := tx.Exec(opCtx, `UPDATE jobs.jobs
				SET status=$2, success_count=$3, failed_count=$4, summary=$5, finished_at=COALESCE(finished_at, now())
				WHERE id=$1`, jobID, derived, counts.Success, counts.FailedCount(), summary); err != nil {
				return err
			}
			terminal = true
			return nil
		})
		if err == nil {
			lastErr = nil
			break
		}
		lastErr = err
		select {
		case <-opCtx.Done():
			return false, opCtx.Err()
		case <-time.After(time.Duration(attempt+1) * 100 * time.Millisecond):
		}
	}
	if lastErr != nil {
		return false, lastErr
	}
	extra := map[string]any{
		"success_count": counts.Success, "failed_count": counts.FailedCount(), "target_count": counts.Total(),
	}
	if terminal {
		if newStatus != "" {
			svc.publish("job.finished", jobID, newStatus, meta, extra)
		}
		svc.wakeWorker()
	} else {
		svc.publish("job.progress", jobID, newStatus, meta, extra)
	}
	return terminal, nil
}

func (svc *Service) runJob(ctx context.Context, jobID string) {
	meta, merr := svc.loadEventMeta(ctx, jobID)
	if merr != nil {
		svc.logWarn("load job event meta failed", "job_id", jobID, "error", merr)
	}
	loadCtx, loadCancel := ensureDBContext(ctx)
	defer loadCancel()
	pool := svc.srv.Store.Pool
	var (
		jobType, reason string
		paramsRaw       []byte
	)
	err := pool.QueryRow(loadCtx, `SELECT type, params_json, reason FROM jobs.jobs WHERE id=$1`, jobID).
		Scan(&jobType, &paramsRaw, &reason)
	if err != nil {
		svc.logError("load claimed job failed", "job_id", jobID, "error", err)
		return
	}
	def, ok := LookupAction(jobType)
	if !ok {
		_ = svc.terminateQueuedTargets(ctx, jobID, TargetFailed, "unsupported_action", "动作类型不在白名单内，未下发", meta)
		_, _ = svc.refreshJob(ctx, jobID, meta)
		return
	}
	paramsMap, derr := decodeParamsMap(paramsRaw)
	var params map[string]any
	if derr == nil {
		params, derr = def.ValidateParams(paramsMap)
	}
	if derr != nil {
		_ = svc.terminateQueuedTargets(ctx, jobID, TargetFailed, "validation_failed", "任务参数校验失败，未下发", meta)
		_, _ = svc.refreshJob(ctx, jobID, meta)
		return
	}
	svc.publish("job.progress", jobID, JobRunning, meta, map[string]any{"type": jobType, "message": "worker 已领取任务"})

	rows, err := pool.Query(loadCtx, `SELECT host_id FROM jobs.job_targets WHERE job_id=$1 ORDER BY host_id`, jobID)
	if err != nil {
		svc.logError("load job targets failed", "job_id", jobID, "error", err)
		return
	}
	hosts := make([]string, 0)
	for rows.Next() {
		var h string
		if err := rows.Scan(&h); err != nil {
			rows.Close()
			svc.logError("scan job target failed", "job_id", jobID, "error", err)
			return
		}
		hosts = append(hosts, h)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		svc.logError("load job targets failed", "job_id", jobID, "error", err)
		return
	}

	lastTerminal := false
	for _, hostID := range hosts {
		if ctx.Err() != nil {
			_ = svc.terminateQueuedTargets(ctx, jobID, TargetUnknown, "worker_shutdown", "控制面关闭，目标未派发，结果未知（不自动重放）", meta)
			break
		}
		var targetStatus string
		if err := pool.QueryRow(ctx, `SELECT status FROM jobs.job_targets WHERE job_id=$1 AND host_id=$2`, jobID, hostID).Scan(&targetStatus); err != nil || targetStatus != TargetQueued {
			continue
		}
		var jCancel bool
		var jStatus string
		if err := pool.QueryRow(ctx, `SELECT cancel_requested, status FROM jobs.jobs WHERE id=$1`, jobID).Scan(&jCancel, &jStatus); err == nil {
			if jCancel || jStatus == JobCancelled {
				_ = svc.terminateQueuedTargets(ctx, jobID, TargetCancelled, "cancelled", "任务已取消，目标未派发", meta)
				break
			}
		}
		outcome := svc.executeTarget(ctx, jobID, hostID, def, params, reason)
		if outcome.Skip {
			continue
		}
		if err := svc.applyTargetOutcome(ctx, jobID, hostID, def, outcome, meta); err != nil {
			svc.logError("apply target outcome failed", "job_id", jobID, "host_id", hostID, "error", err)
			_ = svc.terminateQueuedTargets(ctx, jobID, TargetCancelled, "aborted_after_error", "目标结果落库失败，后续目标未派发（不自动重放）", meta)
			break
		}
		if def.Type == "port.acl.apply" {
			if err := svc.recordACLOutcome(ctx, jobID, hostID, reason, params, outcome); err != nil {
				svc.logError("record ACL outcome failed", "job_id", jobID, "host_id", hostID, "error", err)
			}
		}
		if outcome.AbortJob {
			code, msg := "aborted_after_unknown", "前序目标结果未知或超时，后续目标未派发"
			if outcome.Status == TargetCancelled {
				code, msg = "cancelled", "任务已取消，后续目标未派发"
			}
			_ = svc.terminateQueuedTargets(ctx, jobID, TargetCancelled, code, msg, meta)
			_, _ = svc.refreshJob(ctx, jobID, meta)
			return
		}
		if term, err := svc.refreshJob(ctx, jobID, meta); err != nil {
			svc.logError("refresh job failed", "job_id", jobID, "error", err)
		} else {
			lastTerminal = term
		}
	}
	if !lastTerminal {
		if _, err := svc.refreshJob(ctx, jobID, meta); err != nil {
			svc.logError("final job refresh failed", "job_id", jobID, "error", err)
		}
	}
}
