package actions

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/mkzhou1991/micro-ops/internal/agentproxy"
	"github.com/mkzhou1991/micro-ops/internal/api"
	"github.com/mkzhou1991/micro-ops/internal/audit"
	"github.com/mkzhou1991/micro-ops/internal/auth"
	"github.com/mkzhou1991/micro-ops/internal/ids"
)

type targetCheck struct {
	HostID   string
	HostName string
	GroupID  string
	State    string
	Reason   string
}

type targetResult struct {
	HostID   string `json:"host_id"`
	HostName string `json:"host_name"`
	State    string `json:"state"`
	Reason   string `json:"reason,omitempty"`
	Message  string `json:"message,omitempty"`
}

type targetErrorItem struct {
	HostID   string `json:"host_id"`
	HostName string `json:"host_name"`
	State    string `json:"state"`
	Code     string `json:"code"`
	Message  string `json:"message"`
}

type confirmationRequirement struct {
	Kind   string  `json:"kind"`
	Phrase *string `json:"phrase"`
}

type previewResponse struct {
	PreviewID            string                  `json:"preview_id"`
	ActionType           string                  `json:"action_type"`
	RiskLevel            string                  `json:"risk_level"`
	ExpiresAt            time.Time               `json:"expires_at"`
	Targets              []targetResult          `json:"targets"`
	RequiredConfirmation confirmationRequirement `json:"required_confirmation"`
	Summary              string                  `json:"summary"`
	Diff                 string                  `json:"diff,omitempty"`
	Params               map[string]any          `json:"params"`
	Reason               string                  `json:"reason"`
}

func targetStateCode(state string) string {
	switch state {
	case "offline":
		return "host_offline"
	case "forbidden":
		return "auth.forbidden"
	case "capability_disabled":
		return "capability_disabled"
	default:
		return "validation_failed"
	}
}

func checksToResults(checks []targetCheck) []targetResult {
	out := make([]targetResult, 0, len(checks))
	for _, c := range checks {
		tr := targetResult{HostID: c.HostID, HostName: c.HostName, State: c.State}
		if c.State != "ok" {
			tr.Reason = c.Reason
			tr.Message = c.Reason
		}
		out = append(out, tr)
	}
	return out
}

func failedTargets(checks []targetCheck) []targetResult {
	out := []targetResult{}
	for _, c := range checks {
		if c.State == "ok" {
			continue
		}
		out = append(out, targetResult{
			HostID: c.HostID, HostName: c.HostName, State: c.State, Reason: c.Reason, Message: c.Reason,
		})
	}
	return out
}

func failedTargetErrors(checks []targetCheck) []targetErrorItem {
	out := []targetErrorItem{}
	for _, c := range checks {
		if c.State == "ok" {
			continue
		}
		out = append(out, targetErrorItem{
			HostID: c.HostID, HostName: c.HostName, State: c.State, Code: targetStateCode(c.State), Message: c.Reason,
		})
	}
	return out
}

func targetFailureStatus(failed []targetResult) (status int, code, message string) {
	hasOffline, hasForbidden, hasCapability := false, false, false
	for _, t := range failed {
		switch t.State {
		case "offline":
			hasOffline = true
		case "forbidden":
			hasForbidden = true
		case "capability_disabled":
			hasCapability = true
		}
	}
	switch {
	case hasOffline:
		return http.StatusConflict, "host_offline", "存在离线目标主机，整单已拒绝（不排队）"
	case hasForbidden:
		return http.StatusForbidden, "auth.forbidden", "存在未批准、不存在或不在当前账号范围内的目标主机，整单已拒绝"
	case hasCapability:
		return http.StatusForbidden, "capability_disabled", "存在未启用所需能力的目标主机，整单已拒绝"
	default:
		return http.StatusUnprocessableEntity, "validation_failed", "目标主机校验失败"
	}
}

func displayHost(c targetCheck) string {
	if c.HostName != "" {
		return c.HostName
	}
	return c.HostID
}

func joinChecksNames(checks []targetCheck) string {
	names := make([]string, 0, len(checks))
	for _, c := range checks {
		names = append(names, displayHost(c))
	}
	if len(names) <= 10 {
		return strings.Join(names, "、")
	}
	return strings.Join(names[:10], "、") + fmt.Sprintf(" 等 %d 台", len(names))
}

// checkTargets validates scope, approval, online tunnel and host capability for
// every target. It never calls mutating helper methods.
func (svc *Service) checkTargets(ctx context.Context, p *auth.Principal, def *ActionDefinition, targets []string) ([]targetCheck, error) {
	pool := svc.srv.Store.Pool
	rows, err := pool.Query(ctx, `SELECT id, name, COALESCE(group_id,''), status FROM config.hosts WHERE id = ANY($1)`, targets)
	if err != nil {
		return nil, err
	}
	type hostRowInfo struct {
		Name, GroupID, Status string
	}
	hosts := map[string]hostRowInfo{}
	for rows.Next() {
		var id string
		var h hostRowInfo
		if err := rows.Scan(&id, &h.Name, &h.GroupID, &h.Status); err != nil {
			rows.Close()
			return nil, err
		}
		hosts[id] = h
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}
	enabledCaps := map[string]bool{}
	if def.Capability != "" {
		crows, err := pool.Query(ctx, `SELECT host_id FROM config.host_capabilities WHERE capability=$1 AND enabled=true AND host_id = ANY($2)`, def.Capability, targets)
		if err != nil {
			return nil, err
		}
		for crows.Next() {
			var id string
			if err := crows.Scan(&id); err != nil {
				crows.Close()
				return nil, err
			}
			enabledCaps[id] = true
		}
		crows.Close()
		if err := crows.Err(); err != nil {
			return nil, err
		}
	}

	checks := make([]targetCheck, 0, len(targets))
	for _, id := range targets {
		c := targetCheck{HostID: id, State: "ok"}
		h, ok := hosts[id]
		if !ok {
			c.State, c.Reason = "forbidden", "主机不存在或不在当前账号范围内"
			checks = append(checks, c)
			continue
		}
		c.HostName, c.GroupID = h.Name, h.GroupID
		if p != nil && !p.HasGlobalScope() && (h.GroupID == "" || !p.ScopeGroups[h.GroupID]) {
			c.State, c.Reason = "forbidden", "目标主机不在当前账号范围内"
			checks = append(checks, c)
			continue
		}
		switch h.Status {
		case "online", "offline":
		default:
			c.State, c.Reason = "forbidden", "主机尚未批准或已拒绝/吊销"
			checks = append(checks, c)
			continue
		}
		online := h.Status == "online" && svc.proxy != nil && svc.proxy.Online(id)
		if !online {
			c.State, c.Reason = "offline", "主机离线或 Agent 隧道不存在"
			checks = append(checks, c)
			continue
		}
		if def.Capability != "" && !enabledCaps[id] {
			c.State, c.Reason = "capability_disabled", "主机能力未启用: "+def.Capability
			checks = append(checks, c)
			continue
		}
		checks = append(checks, c)
	}
	return checks, nil
}

func buildStandardSummary(def *ActionDefinition, checks []targetCheck, params map[string]any) string {
	hosts := joinChecksNames(checks)
	switch def.Type {
	case "diagnostics.collect":
		return fmt.Sprintf("只读诊断采集：目标 %s（共 %d 台）。读取主机诊断与运行状态，不修改任何配置、不重启服务、不写文件；执行超时 %s。", hosts, len(checks), def.Timeout)
	case "service.restart":
		unit, _ := params["unit"].(string)
		return fmt.Sprintf("重启 systemd 单元 %s：目标 %s（共 %d 台）。影响：对应服务在重启窗口内短暂中断，现有连接会断开，请在允许的变更窗口执行；当前服务状态可通过主机详情/服务列表获取，本预览不调用写操作。执行时由 helper 再次校验单元白名单，超时 %s。", unit, hosts, len(checks), def.Timeout)
	case "container.restart":
		cid, _ := params["container_id"].(string)
		return fmt.Sprintf("重启容器 %s：目标 %s（共 %d 台）。影响：容器内服务在重启窗口内短暂中断，现有连接会断开；当前容器状态可通过主机详情/容器列表获取，本预览不调用写操作。执行时由 helper 校验容器 ID 与本地策略，超时 %s。", cid, hosts, len(checks), def.Timeout)
	case "process.signal":
		return fmt.Sprintf("向进程发送 SIGTERM：目标 %s（共 %d 台），PID %v，start_time %v。仅发送 SIGTERM，不提供也不接受其他信号，不终止进程组、不自动升级为更强信号；helper 将二次校验 PID 与 start_time 并检查保护名单，不匹配或受保护进程会被拒绝。超时 %s。", hosts, len(checks), params["pid"], params["start_time"], def.Timeout)
	default:
		return fmt.Sprintf("%s：目标 %s（共 %d 台），超时 %s。", def.Title, hosts, len(checks), def.Timeout)
	}
}

// safeCleanupSummary calls the read-only helper preview for every target and
// refuses to fabricate numbers when a host is offline or the helper is missing.
func (svc *Service) safeCleanupSummary(ctx context.Context, checks []targetCheck, params map[string]any) (string, error) {
	kind, _ := params["kind"].(string)
	daysVal, ok := params["days"]
	if !ok {
		daysVal = int64(7)
	}
	type cleanupEstimate struct {
		bytesEst int64
		files    *int64
	}
	n := len(checks)
	results := make([]cleanupEstimate, n)
	cctx, cancel := context.WithCancel(ctx)
	defer cancel()
	var (
		firstErr error
		errOnce  sync.Once
		wg       sync.WaitGroup
	)
	setErr := func(err error) {
		if err == nil {
			return
		}
		errOnce.Do(func() { firstErr = err })
		cancel()
	}
	sem := make(chan struct{}, 8)
	for i, chk := range checks {
		wg.Add(1)
		go func(i int, chk targetCheck) {
			defer wg.Done()
			select {
			case sem <- struct{}{}:
			case <-cctx.Done():
				return
			}
			defer func() { <-sem }()
			if svc.proxy == nil {
				setErr(fmt.Errorf("主机 %s: %w", displayHost(chk), agentproxy.ErrHostOffline))
				return
			}
			args := map[string]any{"kind": kind, "days": daysVal}
			raw, err := svc.proxy.Command(cctx, chk.HostID, "safe_cleanup.preview", args, 15*time.Second)
			if err != nil {
				setErr(fmt.Errorf("主机 %s: %w", displayHost(chk), err))
				return
			}
			var data struct {
				BytesEst *int64 `json:"bytes_est"`
				Files    *int64 `json:"files"`
			}
			if err := json.Unmarshal(raw, &data); err != nil {
				setErr(fmt.Errorf("主机 %s: helper 预览结果无法解析: %v", displayHost(chk), err))
				return
			}
			if data.BytesEst == nil || *data.BytesEst < 0 {
				setErr(fmt.Errorf("主机 %s: helper 未返回有效的 bytes_est", displayHost(chk)))
				return
			}
			results[i] = cleanupEstimate{bytesEst: *data.BytesEst, files: data.Files}
		}(i, chk)
	}
	wg.Wait()
	if firstErr != nil {
		return "", firstErr
	}
	if ctx.Err() != nil {
		return "", ctx.Err()
	}
	var b strings.Builder
	fmt.Fprintf(&b, "安全清理预估（kind=%s，days=%v）：", kind, daysVal)
	for i, chk := range checks {
		r := results[i]
		fmt.Fprintf(&b, "%s 预计释放 %d 字节（约 %.2f MiB）", displayHost(chk), r.bytesEst, float64(r.bytesEst)/(1024*1024))
		if r.files != nil {
			fmt.Fprintf(&b, "，涉及文件 %d 个", *r.files)
		}
		b.WriteString("；")
	}
	fmt.Fprintf(&b, "共 %d 台主机。仅使用固定模板清理范围，不执行任意命令；以上数字来自各主机 helper 的只读预览。确认后逐台执行，超时 %s。", n, defTimeoutSafeCleanup)
	return b.String(), nil
}

const defTimeoutSafeCleanup = 120 * time.Second

func (svc *Service) handlePreview(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	p, ok := auth.FromContext(ctx)
	if !ok || p == nil {
		api.WriteError(w, r, http.StatusUnauthorized, "auth.required", "请先登录")
		return
	}
	var req struct {
		ActionType    string         `json:"action_type"`
		Targets       []string       `json:"targets"`
		Params        map[string]any `json:"params"`
		Reason        string         `json:"reason"`
		RunbookID     string         `json:"runbook_id,omitempty"`
		FailurePolicy string         `json:"failure_policy,omitempty"`
	}
	if err := decodeStrictJSON(r, &req); err != nil {
		msg := "请求格式错误: " + truncateUTF8(err.Error(), 200)
		svc.auditActionDenied(ctx, p, "", "validation_failed", msg, nil)
		api.WriteError(w, r, http.StatusUnprocessableEntity, "validation_failed", msg)
		return
	}
	actionType := strings.TrimSpace(req.ActionType)
	def, known := LookupAction(actionType)
	if !known {
		svc.auditActionDenied(ctx, p, actionType, "unsupported_action", "不支持的动作类型", map[string]any{"targets": req.Targets})
		api.WriteError(w, r, http.StatusUnprocessableEntity, "unsupported_action", "不支持的动作类型")
		return
	}
	if missing := MissingPermissions(def, p); len(missing) > 0 {
		svc.auditAccessDenied(ctx, p, missing, actionType, map[string]any{"action_type": actionType, "path": r.URL.Path, "method": r.Method})
		svc.auditActionDenied(ctx, p, actionType, "auth.forbidden", "当前账号没有执行该动作的权限", map[string]any{"missing_permissions": missing})
		api.WriteError(w, r, http.StatusForbidden, "auth.forbidden", "当前账号没有执行该操作的权限")
		return
	}
	rawParams := req.Params
	if rawParams == nil {
		rawParams = map[string]any{}
	}
	params, err := def.ValidateParams(rawParams)
	if err != nil {
		code, msg := validationErrorInfo(err)
		svc.auditActionDenied(ctx, p, actionType, code, msg, map[string]any{"targets": req.Targets})
		api.WriteError(w, r, http.StatusUnprocessableEntity, code, msg)
		return
	}
	targets, err := NormalizeTargets(req.Targets)
	if err != nil {
		code, msg := validationErrorInfo(err)
		svc.auditActionDenied(ctx, p, actionType, code, msg, map[string]any{"targets": req.Targets, "params": params})
		api.WriteError(w, r, http.StatusUnprocessableEntity, code, msg)
		return
	}
	if def.Type == "port.acl.apply" && len(targets) != 1 {
		msg := "port.acl.apply 仅支持单个目标主机"
		svc.auditActionDenied(ctx, p, actionType, "validation_failed", msg, map[string]any{"targets": targets, "params": params})
		api.WriteError(w, r, http.StatusUnprocessableEntity, "validation_failed", msg)
		return
	}
	reason, err := NormalizeReason(def.Type, params, req.Reason)
	if err != nil {
		code, msg := validationErrorInfo(err)
		svc.auditActionDenied(ctx, p, actionType, code, msg, map[string]any{"targets": targets, "params": params})
		api.WriteError(w, r, http.StatusUnprocessableEntity, code, msg)
		return
	}
	checks, err := svc.checkTargets(ctx, p, def, targets)
	if err != nil {
		svc.logError("check targets failed", "error", err)
		api.WriteError(w, r, http.StatusInternalServerError, "internal_error", "目标主机校验失败")
		return
	}
	if failed := failedTargets(checks); len(failed) > 0 {
		status, code, msg := targetFailureStatus(failed)
		errs := failedTargetErrors(checks)
		svc.auditActionDenied(ctx, p, actionType, code, msg, map[string]any{
			"targets": targets, "params": params, "reason": reason, "errors": errs,
		})
		writeErrorDetails(w, r, status, code, msg, map[string]any{
			"errors": errs, "targets": checksToResults(checks),
		})
		return
	}
	var summary, diff string
	switch def.Type {
	case "safe_cleanup":
		summary, err = svc.safeCleanupSummary(ctx, checks, params)
		if err != nil {
			status, code, msg := classifyHelperError(err)
			svc.auditActionDenied(ctx, p, actionType, code, msg, map[string]any{
				"targets": targets, "params": params, "reason": reason,
			})
			writeErrorDetails(w, r, status, code, msg, map[string]any{
				"errors": []map[string]any{{"code": code, "message": msg}},
			})
			return
		}
	case "port.acl.apply":
		summary, diff, err = svc.buildACLPreview(ctx, checks[0], params)
		if err != nil {
			var ve *ValidationError
			status, code, msg := http.StatusInternalServerError, "internal_error", "端口访问策略校验失败"
			if errors.As(err, &ve) {
				status, code, msg = http.StatusUnprocessableEntity, ve.Code, ve.Message
				if code == "" {
					code = "validation_failed"
				}
			} else {
				svc.logError("build acl preview failed", "error", err)
			}
			svc.auditActionDenied(ctx, p, actionType, code, msg, map[string]any{
				"targets": targets, "params": params, "reason": reason,
			})
			writeErrorDetails(w, r, status, code, msg, map[string]any{
				"errors": []map[string]any{{"code": code, "message": msg}},
			})
			return
		}
	default:
		summary = buildStandardSummary(def, checks, params)
	}

	previewID := ids.New("prev")
	expiresAt := time.Now().UTC().Truncate(time.Microsecond).Add(10 * time.Minute)
	targetsJSON, err := json.Marshal(targets)
	if err != nil {
		api.WriteError(w, r, http.StatusInternalServerError, "internal_error", "预览创建失败")
		return
	}
	paramsJSON, err := json.Marshal(params)
	if err != nil {
		api.WriteError(w, r, http.StatusInternalServerError, "internal_error", "预览创建失败")
		return
	}
	hashPayload := NewPreviewHashPayload(p.UserID, def.Type, targets, params, reason, expiresAt, def.RiskLevel, summary, "")
	hash, err := ComputePreviewHash(hashPayload)
	if err != nil {
		api.WriteError(w, r, http.StatusInternalServerError, "internal_error", "预览创建失败")
		return
	}
	err = svc.srv.Store.InTx(ctx, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `INSERT INTO jobs.preview_tokens
			(id, user_id, action_type, targets_json, params_json, params_hash, summary, risk_level, confirmation_phrase, reason, expires_at)
			VALUES ($1,$2,$3,$4::jsonb,$5::jsonb,$6,$7,$8,'',$9,$10)`,
			previewID, p.UserID, def.Type, string(targetsJSON), string(paramsJSON), hash, summary, def.RiskLevel, reason, expiresAt); err != nil {
			return err
		}
		ev := audit.FromPrincipal(p, "ACTION_PREVIEWED", "preview", previewID, "")
		ev.Result = "success"
		ev.Params = map[string]any{
			"preview_id": previewID, "action_type": def.Type, "targets": targets,
			"risk_level": def.RiskLevel, "reason": reason, "expires_at": expiresAt.Format(time.RFC3339Nano),
		}
		return audit.Insert(ctx, tx, ev)
	})
	if err != nil {
		svc.logError("create preview failed", "error", err)
		api.WriteError(w, r, http.StatusInternalServerError, "internal_error", "预览创建失败")
		return
	}
	api.WriteJSON(w, http.StatusOK, previewResponse{
		PreviewID: previewID, ActionType: def.Type, RiskLevel: def.RiskLevel, ExpiresAt: expiresAt,
		Targets: checksToResults(checks), RequiredConfirmation: confirmationRequirement{Kind: "checkbox", Phrase: nil},
		Summary: summary, Diff: diff, Params: params, Reason: reason,
	})
}

type previewRow struct {
	ID                 string
	UserID             string
	ActionType         string
	TargetsRaw         []byte
	ParamsRaw          []byte
	ParamsHash         string
	Summary            string
	RiskLevel          string
	ConfirmationPhrase string
	Reason             string
	ExpiresAt          time.Time
	UsedAt             *time.Time
	CreatedAt          time.Time
}

type existingJobRow struct {
	ID        string
	Status    string
	PreviewID string
}

type idemConflictError struct {
	existingPreviewID string
}

func (e *idemConflictError) Error() string { return "idempotency_conflict" }

var errPreviewUnavailable = errors.New("preview unavailable")

func (svc *Service) loadPreview(ctx context.Context, id string) (*previewRow, error) {
	var pv previewRow
	err := svc.srv.Store.Pool.QueryRow(ctx, `SELECT id, user_id, action_type, targets_json, params_json, params_hash,
		summary, risk_level, confirmation_phrase, reason, expires_at, used_at, created_at
		FROM jobs.preview_tokens WHERE id=$1`, id).Scan(
		&pv.ID, &pv.UserID, &pv.ActionType, &pv.TargetsRaw, &pv.ParamsRaw, &pv.ParamsHash,
		&pv.Summary, &pv.RiskLevel, &pv.ConfirmationPhrase, &pv.Reason, &pv.ExpiresAt, &pv.UsedAt, &pv.CreatedAt)
	if err != nil {
		return nil, err
	}
	pv.ExpiresAt = pv.ExpiresAt.UTC()
	return &pv, nil
}

func (svc *Service) getExistingJob(ctx context.Context, userID, idempotencyKey string) (*existingJobRow, error) {
	var ex existingJobRow
	err := svc.srv.Store.Pool.QueryRow(ctx, `SELECT id, status, preview_id FROM jobs.jobs WHERE requested_by=$1 AND idempotency_key=$2`, userID, idempotencyKey).
		Scan(&ex.ID, &ex.Status, &ex.PreviewID)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &ex, nil
}

func (svc *Service) respondIdempotentReplay(w http.ResponseWriter, ex *existingJobRow) {
	status := ex.Status
	if status == "" {
		status = JobQueued
	}
	api.WriteJSON(w, http.StatusAccepted, map[string]any{"job_id": ex.ID, "status": status})
}

func (svc *Service) handleSubmit(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	p, ok := auth.FromContext(ctx)
	if !ok || p == nil {
		api.WriteError(w, r, http.StatusUnauthorized, "auth.required", "请先登录")
		return
	}
	idemKey := r.Header.Get("Idempotency-Key")
	if err := ValidateIdempotencyKey(idemKey); err != nil {
		_, msg := validationErrorInfo(err)
		svc.auditActionDenied(ctx, p, "", "validation_failed", msg, nil)
		api.WriteError(w, r, http.StatusUnprocessableEntity, "validation_failed", msg)
		return
	}
	var req struct {
		PreviewID string  `json:"preview_id"`
		Confirmed bool    `json:"confirmed"`
		Reason    *string `json:"reason"`
	}
	if err := decodeStrictJSON(r, &req); err != nil {
		msg := "请求格式错误: " + truncateUTF8(err.Error(), 200)
		svc.auditActionDenied(ctx, p, "", "validation_failed", msg, nil)
		api.WriteError(w, r, http.StatusUnprocessableEntity, "validation_failed", msg)
		return
	}
	if strings.TrimSpace(req.PreviewID) == "" {
		svc.auditActionDenied(ctx, p, "", "validation_failed", "preview_id 必填", nil)
		api.WriteError(w, r, http.StatusUnprocessableEntity, "validation_failed", "preview_id 必填")
		return
	}
	if !req.Confirmed {
		svc.auditActionDenied(ctx, p, "", "confirmation_required", "必须显式确认（confirmed=true）", map[string]any{"preview_id": req.PreviewID})
		api.WriteError(w, r, http.StatusUnprocessableEntity, "confirmation_required", "必须显式确认（confirmed=true）")
		return
	}

	// Fast path: replay of the same user + Idempotency-Key + preview.
	existing, err := svc.getExistingJob(ctx, p.UserID, idemKey)
	if err != nil {
		api.WriteError(w, r, http.StatusInternalServerError, "internal_error", "任务查询失败")
		return
	}
	if existing != nil {
		existingPreviewID := existing.PreviewID
		switch DecideIdempotency(&existingPreviewID, req.PreviewID) {
		case IdempotencyReplay:
			svc.respondIdempotentReplay(w, existing)
			return
		case IdempotencyConflict:
			svc.auditActionDenied(ctx, p, "", "idempotency_conflict", "同一 Idempotency-Key 已绑定其他预览", map[string]any{
				"preview_id": req.PreviewID, "existing_job_id": existing.ID,
			})
			api.WriteError(w, r, http.StatusConflict, "idempotency_conflict", "同一 Idempotency-Key 已用于其他预览")
			return
		}
	}

	preview, err := svc.loadPreview(ctx, req.PreviewID)
	if errors.Is(err, pgx.ErrNoRows) {
		svc.auditActionDenied(ctx, p, "", "preview_not_found", "预览不存在", map[string]any{"preview_id": req.PreviewID})
		api.WriteError(w, r, http.StatusNotFound, "preview_not_found", "预览不存在")
		return
	}
	if err != nil {
		svc.logError("load preview failed", "error", err)
		api.WriteError(w, r, http.StatusInternalServerError, "internal_error", "预览查询失败")
		return
	}
	if preview.UserID != p.UserID {
		svc.auditActionDenied(ctx, p, preview.ActionType, "preview_forbidden", "预览不属于当前用户", map[string]any{"preview_id": preview.ID})
		api.WriteError(w, r, http.StatusForbidden, "preview_forbidden", "该预览不属于当前用户")
		return
	}
	if preview.UsedAt != nil {
		svc.auditActionDenied(ctx, p, preview.ActionType, "preview_used", "预览已使用", map[string]any{"preview_id": preview.ID})
		api.WriteError(w, r, http.StatusConflict, "preview_used", "预览已使用，请重新生成预览")
		return
	}
	if !time.Now().UTC().Before(preview.ExpiresAt) {
		svc.auditActionDenied(ctx, p, preview.ActionType, "preview_expired", "预览已过期", map[string]any{"preview_id": preview.ID})
		api.WriteError(w, r, http.StatusConflict, "preview_expired", "预览已过期，请重新生成预览")
		return
	}
	def, known := LookupAction(preview.ActionType)
	if !known {
		svc.auditActionDenied(ctx, p, preview.ActionType, "unsupported_action", "预览绑定的动作类型不受支持", map[string]any{"preview_id": preview.ID})
		api.WriteError(w, r, http.StatusUnprocessableEntity, "unsupported_action", "预览绑定的动作类型不受支持")
		return
	}
	var targets []string
	if err := json.Unmarshal(preview.TargetsRaw, &targets); err != nil || len(targets) == 0 {
		svc.auditActionDenied(ctx, p, def.Type, "preview_invalid", "预览目标数据损坏", map[string]any{"preview_id": preview.ID})
		api.WriteError(w, r, http.StatusConflict, "preview_invalid", "预览数据校验失败，请重新生成预览")
		return
	}
	storedParams, err := decodeParamsMap(preview.ParamsRaw)
	if err != nil {
		svc.auditActionDenied(ctx, p, def.Type, "preview_invalid", "预览参数数据损坏", map[string]any{"preview_id": preview.ID})
		api.WriteError(w, r, http.StatusConflict, "preview_invalid", "预览数据校验失败，请重新生成预览")
		return
	}
	// Recompute the full preview binding hash to detect tampering.
	hashPayload := NewPreviewHashPayload(preview.UserID, preview.ActionType, targets, storedParams, preview.Reason, preview.ExpiresAt, preview.RiskLevel, preview.Summary, preview.ConfirmationPhrase)
	computedHash, err := ComputePreviewHash(hashPayload)
	if err != nil || computedHash != preview.ParamsHash {
		svc.auditActionDenied(ctx, p, def.Type, "preview_invalid", "预览绑定校验失败", map[string]any{"preview_id": preview.ID})
		api.WriteError(w, r, http.StatusConflict, "preview_invalid", "预览数据校验失败，请重新生成预览")
		return
	}
	params, err := def.ValidateParams(storedParams)
	if err != nil {
		code, msg := validationErrorInfo(err)
		svc.auditActionDenied(ctx, p, def.Type, code, msg, map[string]any{"preview_id": preview.ID})
		api.WriteError(w, r, http.StatusUnprocessableEntity, code, msg)
		return
	}
	storedCanon, _ := json.Marshal(storedParams)
	normCanon, _ := json.Marshal(params)
	if !bytes.Equal(storedCanon, normCanon) {
		svc.auditActionDenied(ctx, p, def.Type, "preview_invalid", "预览参数规范形式不一致", map[string]any{"preview_id": preview.ID})
		api.WriteError(w, r, http.StatusConflict, "preview_invalid", "预览数据校验失败，请重新生成预览")
		return
	}
	if def.Type == "port.acl.apply" && len(targets) != 1 {
		svc.auditActionDenied(ctx, p, def.Type, "preview_invalid", "port.acl.apply 仅支持单个目标主机", map[string]any{"preview_id": preview.ID})
		api.WriteError(w, r, http.StatusConflict, "preview_invalid", "预览数据校验失败，请重新生成预览")
		return
	}
	if missing := MissingPermissions(def, p); len(missing) > 0 {
		svc.auditAccessDenied(ctx, p, missing, def.Type, map[string]any{"action_type": def.Type, "path": r.URL.Path, "method": r.Method, "preview_id": preview.ID})
		svc.auditActionDenied(ctx, p, def.Type, "auth.forbidden", "当前账号没有执行该动作的权限", map[string]any{"preview_id": preview.ID, "missing_permissions": missing})
		api.WriteError(w, r, http.StatusForbidden, "auth.forbidden", "当前账号没有执行该操作的权限")
		return
	}
	if req.Reason != nil {
		tr := strings.TrimSpace(*req.Reason)
		if tr != "" && tr != strings.TrimSpace(preview.Reason) {
			svc.writeSubmitDenied(w, r, ctx, p, preview, "validation_failed", "提交的 reason 与预览不一致，请重新生成预览", http.StatusUnprocessableEntity)
			return
		}
	}
	effectiveReason, err := NormalizeReason(def.Type, params, preview.Reason)
	if err != nil {
		code, msg := validationErrorInfo(err)
		svc.writeSubmitDenied(w, r, ctx, p, preview, code, msg, http.StatusUnprocessableEntity)
		return
	}
	checks, err := svc.checkTargets(ctx, p, def, targets)
	if err != nil {
		svc.logError("revalidate targets failed", "error", err)
		api.WriteError(w, r, http.StatusInternalServerError, "internal_error", "目标主机校验失败")
		return
	}
	if failed := failedTargets(checks); len(failed) > 0 {
		status, code, msg := targetFailureStatus(failed)
		errs := failedTargetErrors(checks)
		svc.auditActionDenied(ctx, p, def.Type, code, msg, map[string]any{
			"preview_id": preview.ID, "targets": targets, "params": params, "reason": effectiveReason, "errors": errs,
		})
		writeErrorDetails(w, r, status, code, msg, map[string]any{
			"errors": errs, "targets": checksToResults(checks),
		})
		return
	}
	if def.Type == "port.acl.apply" {
		if _, _, err := svc.buildACLPreview(ctx, checks[0], params); err != nil {
			var ve *ValidationError
			if errors.As(err, &ve) {
				code := ve.Code
				if code == "" {
					code = "validation_failed"
				}
				svc.writeSubmitDenied(w, r, ctx, p, preview, code, ve.Message, http.StatusUnprocessableEntity)
				return
			}
			svc.logError("revalidate acl preview failed", "error", err)
			api.WriteError(w, r, http.StatusInternalServerError, "internal_error", "端口访问策略校验失败")
			return
		}
	}

	jobID := ids.New("job")
	paramsJSON, err := json.Marshal(params)
	if err != nil {
		api.WriteError(w, r, http.StatusInternalServerError, "internal_error", "任务创建失败")
		return
	}
	err = svc.srv.Store.InTx(ctx, func(tx pgx.Tx) error {
		ct, err := tx.Exec(ctx, `UPDATE jobs.preview_tokens SET used_at=now()
			WHERE id=$1 AND user_id=$2 AND used_at IS NULL AND expires_at > now()`, preview.ID, p.UserID)
		if err != nil {
			return err
		}
		if ct.RowsAffected() != 1 {
			return errPreviewUnavailable
		}
		var existingPreview string
		err = tx.QueryRow(ctx, `SELECT preview_id FROM jobs.jobs WHERE requested_by=$1 AND idempotency_key=$2`, p.UserID, idemKey).Scan(&existingPreview)
		if err == nil {
			return &idemConflictError{existingPreviewID: existingPreview}
		}
		if !errors.Is(err, pgx.ErrNoRows) {
			return err
		}
		if _, err := tx.Exec(ctx, `INSERT INTO jobs.jobs
			(id, type, title, risk_level, requested_by, idempotency_key, params_json, params_hash, reason, status, target_count, success_count, failed_count, summary, preview_id)
			VALUES ($1,$2,$3,$4,$5,$6,$7::jsonb,$8,$9,'queued',$10,0,0,$11,$12)`,
			jobID, def.Type, def.Title, def.RiskLevel, p.UserID, idemKey, string(paramsJSON), preview.ParamsHash,
			effectiveReason, len(targets), preview.Summary, preview.ID); err != nil {
			return err
		}
		for _, hostID := range targets {
			if _, err := tx.Exec(ctx, `INSERT INTO jobs.job_targets (job_id, host_id, status) VALUES ($1,$2,'queued')`, jobID, hostID); err != nil {
				return err
			}
		}
		ev := audit.FromPrincipal(p, "ACTION_EXECUTE", "job", jobID, "")
		ev.JobID = jobID
		ev.Result = "success"
		ev.Params = map[string]any{
			"job_id": jobID, "preview_id": preview.ID, "action_type": def.Type, "risk_level": def.RiskLevel,
			"targets": targets, "params": params, "reason": effectiveReason,
		}
		return audit.Insert(ctx, tx, ev)
	})
	if err != nil {
		// A concurrent same-key request may have won the race; replay/conflict
		// before treating this as a failure.
		if ex, qerr := svc.getExistingJob(ctx, p.UserID, idemKey); qerr == nil && ex != nil {
			existingPreviewID := ex.PreviewID
			switch DecideIdempotency(&existingPreviewID, req.PreviewID) {
			case IdempotencyReplay:
				svc.respondIdempotentReplay(w, ex)
				return
			case IdempotencyConflict:
				svc.auditActionDenied(ctx, p, def.Type, "idempotency_conflict", "同一 Idempotency-Key 已绑定其他预览", map[string]any{
					"preview_id": req.PreviewID, "existing_job_id": ex.ID,
				})
				api.WriteError(w, r, http.StatusConflict, "idempotency_conflict", "同一 Idempotency-Key 已用于其他预览")
				return
			}
		}
		status, code, msg := http.StatusInternalServerError, "internal_error", "任务创建失败"
		var ice *idemConflictError
		if errors.As(err, &ice) {
			status, code, msg = http.StatusConflict, "idempotency_conflict", "同一 Idempotency-Key 已用于其他预览"
		} else if errors.Is(err, errPreviewUnavailable) {
			status, code, msg = http.StatusConflict, "preview_used", "预览已使用、已过期或不属于当前用户"
		} else {
			svc.logError("create job failed", "error", err)
		}
		svc.auditActionDenied(ctx, p, def.Type, code, msg, map[string]any{
			"preview_id": preview.ID, "targets": targets, "params": params, "reason": effectiveReason,
		})
		api.WriteError(w, r, status, code, msg)
		return
	}
	meta := metaFromChecks(p.UserID, checks)
	svc.publish("job.created", jobID, JobQueued, meta, map[string]any{
		"type": def.Type, "risk_level": def.RiskLevel, "target_count": len(targets),
	})
	svc.wakeWorker()
	api.WriteJSON(w, http.StatusAccepted, map[string]any{"job_id": jobID, "status": JobQueued})
}

func (svc *Service) writeSubmitDenied(w http.ResponseWriter, r *http.Request, ctx context.Context, p *auth.Principal, preview *previewRow, code, msg string, status int) {
	svc.auditActionDenied(ctx, p, preview.ActionType, code, msg, map[string]any{"preview_id": preview.ID})
	api.WriteError(w, r, status, code, msg)
}
