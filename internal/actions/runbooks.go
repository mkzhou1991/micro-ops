package actions

import (
	"errors"
	"net/http"

	"github.com/go-chi/chi/v5"
	"github.com/jackc/pgx/v5"
	"github.com/mkzhou1991/micro-ops/internal/api"
	"github.com/mkzhou1991/micro-ops/internal/audit"
	"github.com/mkzhou1991/micro-ops/internal/auth"
)

const runbookSelectColumns = `id, name, version, builtin, risk_level, description, params_schema_json, steps_json, enabled`

func scanRunbook(sc rowScanner) (map[string]any, error) {
	var (
		id, name, riskLevel, description string
		version                          int
		builtin, enabled                 bool
		paramsRaw, stepsRaw              []byte
	)
	if err := sc.Scan(&id, &name, &version, &builtin, &riskLevel, &description, &paramsRaw, &stepsRaw, &enabled); err != nil {
		return nil, err
	}
	return map[string]any{
		"id":            id,
		"name":          name,
		"version":       version,
		"builtin":       builtin,
		"risk_level":    riskLevel,
		"description":   description,
		"params_schema": rawJSONOr(paramsRaw, "{}"),
		"steps":         rawJSONOr(stepsRaw, "[]"),
		"enabled":       enabled,
	}, nil
}

func (svc *Service) handleListRunbooks(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	rows, err := svc.srv.Store.Pool.Query(ctx, `SELECT `+runbookSelectColumns+`
		FROM config.runbooks ORDER BY builtin DESC, name ASC, id ASC`)
	if err != nil {
		svc.logError("list runbooks failed", "error", err)
		api.WriteError(w, r, http.StatusInternalServerError, "internal_error", "剧本列表查询失败")
		return
	}
	defer rows.Close()
	items := make([]map[string]any, 0)
	for rows.Next() {
		rb, err := scanRunbook(rows)
		if err != nil {
			api.WriteError(w, r, http.StatusInternalServerError, "internal_error", "剧本列表查询失败")
			return
		}
		items = append(items, rb)
	}
	if err := rows.Err(); err != nil {
		api.WriteError(w, r, http.StatusInternalServerError, "internal_error", "剧本列表查询失败")
		return
	}
	api.WriteJSON(w, http.StatusOK, map[string]any{"items": items})
}

func (svc *Service) handlePatchRunbook(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	p, ok := auth.FromContext(ctx)
	if !ok || p == nil {
		api.WriteError(w, r, http.StatusUnauthorized, "auth.required", "请先登录")
		return
	}
	id := chi.URLParam(r, "id")
	if !p.Can(auth.PermSystemManage) && !p.Can(auth.PermActionsL2) {
		svc.auditAccessDenied(ctx, p, []string{auth.PermSystemManage, auth.PermActionsL2}, id, map[string]any{
			"runbook_id": id, "path": r.URL.Path, "method": r.Method,
		})
		api.WriteError(w, r, http.StatusForbidden, "auth.forbidden", "当前账号没有管理剧本的权限")
		return
	}
	var req struct {
		Enabled *bool `json:"enabled"`
	}
	if err := decodeStrictJSON(r, &req); err != nil {
		api.WriteError(w, r, http.StatusUnprocessableEntity, "validation_failed", "请求格式错误（仅支持 enabled 字段）")
		return
	}
	if req.Enabled == nil {
		api.WriteError(w, r, http.StatusUnprocessableEntity, "validation_failed", "enabled 必填")
		return
	}
	var item map[string]any
	err := svc.srv.Store.InTx(ctx, func(tx pgx.Tx) error {
		row := tx.QueryRow(ctx, `SELECT `+runbookSelectColumns+` FROM config.runbooks WHERE id=$1 FOR UPDATE`, id)
		rb, err := scanRunbook(row)
		if err != nil {
			return err
		}
		oldEnabled, _ := rb["enabled"].(bool)
		name, _ := rb["name"].(string)
		if _, err := tx.Exec(ctx, `UPDATE config.runbooks SET enabled=$2, updated_at=now() WHERE id=$1`, id, *req.Enabled); err != nil {
			return err
		}
		ev := audit.FromPrincipal(p, "RUNBOOK_UPDATED", "runbook", id, "")
		ev.Result = "success"
		ev.Params = map[string]any{
			"runbook_id": id, "runbook": name, "enabled": *req.Enabled, "previous_enabled": oldEnabled,
		}
		if err := audit.Insert(ctx, tx, ev); err != nil {
			return err
		}
		rb["enabled"] = *req.Enabled
		item = rb
		return nil
	})
	if errors.Is(err, pgx.ErrNoRows) {
		api.WriteError(w, r, http.StatusNotFound, "not_found", "剧本不存在")
		return
	}
	if err != nil {
		svc.logError("update runbook failed", "runbook_id", id, "error", err)
		api.WriteError(w, r, http.StatusInternalServerError, "internal_error", "剧本更新失败")
		return
	}
	api.WriteJSON(w, http.StatusOK, item)
}
