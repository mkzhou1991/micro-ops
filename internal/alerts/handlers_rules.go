package alerts

import (
	"bytes"
	"encoding/json"
	"errors"
	"net/http"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/jackc/pgx/v5"
	"github.com/mkzhou1991/micro-ops/internal/api"
)

func (e *Engine) handleListRules(w http.ResponseWriter, r *http.Request) {
	rows, err := e.s.Store.Pool.Query(r.Context(),
		`SELECT `+ruleColumns+` FROM config.alert_rules ORDER BY is_builtin DESC, name ASC, id ASC`)
	if err != nil {
		e.internalError(w, r, "告警规则查询失败", err)
		return
	}
	defer rows.Close()
	items := make([]map[string]any, 0)
	for rows.Next() {
		rule, err := scanRule(rows)
		if err != nil {
			e.internalError(w, r, "告警规则查询失败", err)
			return
		}
		items = append(items, rule.json())
	}
	if err := rows.Err(); err != nil {
		e.internalError(w, r, "告警规则查询失败", err)
		return
	}
	api.WriteJSON(w, http.StatusOK, map[string]any{"items": items})
}

func rulePatchIsEmpty(p rulePatch) bool {
	return p.Name == nil && p.Type == nil && p.Severity == nil && p.ForSeconds == nil &&
		p.IntervalSeconds == nil && p.Enabled == nil &&
		len(bytes.TrimSpace(p.TargetJSON)) == 0 && len(bytes.TrimSpace(p.ConditionJSON)) == 0 &&
		len(bytes.TrimSpace(p.ChannelsJSON)) == 0
}

func ruleFromNormalized(id string, n normalizedRule, isBuiltin bool, createdBy *string, createdAt, updatedAt time.Time) Rule {
	return Rule{
		ID: id, Name: n.Name, Type: n.Type,
		TargetJSON: n.TargetJSON, ConditionJSON: n.ConditionJSON,
		ForSeconds: n.ForSeconds, IntervalSeconds: n.IntervalSeconds,
		Severity: n.Severity, ChannelsJSON: n.ChannelsJSON, Enabled: n.Enabled,
		IsBuiltin: isBuiltin, CreatedBy: createdBy, CreatedAt: createdAt, UpdatedAt: updatedAt,
	}
}

func (e *Engine) handleCreateRule(w http.ResponseWriter, r *http.Request) {
	p := principalOf(r)
	var patch rulePatch
	if err := api.DecodeJSON(r, &patch); err != nil {
		api.WriteError(w, r, http.StatusUnprocessableEntity, "validation_failed", "请求格式错误")
		return
	}
	normalized, err := applyRulePatch(defaultNormalizedRule(), patch)
	if err != nil {
		api.WriteError(w, r, http.StatusUnprocessableEntity, "validation_failed", err.Error())
		return
	}
	id := newID("rule")
	now := time.Now().UTC()
	actor := principalName(p)
	err = e.s.Store.InTx(r.Context(), func(tx pgx.Tx) error {
		if _, err := tx.Exec(r.Context(), `INSERT INTO config.alert_rules
			(id, name, type, target_json, condition_json, for_seconds, interval_seconds,
			 severity, channels_json, enabled, is_builtin, created_by, created_at, updated_at)
			VALUES ($1,$2,$3,$4::jsonb,$5::jsonb,$6,$7,$8,$9::jsonb,$10,false,$11,$12,$12)`,
			id, normalized.Name, normalized.Type, string(normalized.TargetJSON), string(normalized.ConditionJSON),
			normalized.ForSeconds, normalized.IntervalSeconds, normalized.Severity,
			string(normalized.ChannelsJSON), normalized.Enabled, actor, now); err != nil {
			return err
		}
		return auditTx(r.Context(), tx, p, "ALERT_RULE_CREATED", "alert_rule", id, "", map[string]any{
			"rule_id": id, "name": normalized.Name, "type": normalized.Type,
			"target_json":    json.RawMessage(normalized.TargetJSON),
			"condition_json": json.RawMessage(normalized.ConditionJSON),
			"for_seconds":    normalized.ForSeconds, "interval_seconds": normalized.IntervalSeconds,
			"severity": normalized.Severity, "channels_json": json.RawMessage(normalized.ChannelsJSON),
			"enabled": normalized.Enabled,
		})
	})
	if err != nil {
		e.writeError(w, r, err)
		return
	}
	rule := ruleFromNormalized(id, normalized, false, &actor, now, now)
	api.WriteJSON(w, http.StatusCreated, rule.json())
}

func (e *Engine) handleUpdateRule(w http.ResponseWriter, r *http.Request) {
	p := principalOf(r)
	id := chi.URLParam(r, "id")
	var patch rulePatch
	if err := api.DecodeJSON(r, &patch); err != nil {
		api.WriteError(w, r, http.StatusUnprocessableEntity, "validation_failed", "请求格式错误")
		return
	}
	if rulePatchIsEmpty(patch) {
		api.WriteError(w, r, http.StatusUnprocessableEntity, "validation_failed", "没有需要更新的字段")
		return
	}
	now := time.Now().UTC()
	var updated Rule
	err := e.s.Store.InTx(r.Context(), func(tx pgx.Tx) error {
		existing, err := scanRule(tx.QueryRow(r.Context(),
			`SELECT `+ruleColumns+` FROM config.alert_rules WHERE id=$1 FOR UPDATE`, id))
		if errors.Is(err, pgx.ErrNoRows) {
			return newAPIError(http.StatusNotFound, "not_found", "告警规则不存在")
		}
		if err != nil {
			return err
		}
		cur, err := normalizedRuleFromRow(existing)
		if err != nil {
			return err
		}
		merged, err := applyRulePatch(cur, patch)
		if err != nil {
			return validationError("%s", err.Error())
		}
		if _, err := tx.Exec(r.Context(), `UPDATE config.alert_rules SET
			name=$2, type=$3, target_json=$4::jsonb, condition_json=$5::jsonb,
			for_seconds=$6, interval_seconds=$7, severity=$8, channels_json=$9::jsonb,
			enabled=$10, updated_at=$11 WHERE id=$1`,
			id, merged.Name, merged.Type, string(merged.TargetJSON), string(merged.ConditionJSON),
			merged.ForSeconds, merged.IntervalSeconds, merged.Severity,
			string(merged.ChannelsJSON), merged.Enabled, now); err != nil {
			return err
		}
		if err := auditTx(r.Context(), tx, p, "ALERT_RULE_UPDATED", "alert_rule", id, "", map[string]any{
			"rule_id": id, "name": merged.Name, "type": merged.Type,
			"target_json":    json.RawMessage(merged.TargetJSON),
			"condition_json": json.RawMessage(merged.ConditionJSON),
			"for_seconds":    merged.ForSeconds, "interval_seconds": merged.IntervalSeconds,
			"severity": merged.Severity, "channels_json": json.RawMessage(merged.ChannelsJSON),
			"enabled": merged.Enabled,
		}); err != nil {
			return err
		}
		updated = ruleFromNormalized(id, merged, existing.IsBuiltin, existing.CreatedBy, existing.CreatedAt, now)
		return nil
	})
	if err != nil {
		e.writeError(w, r, err)
		return
	}
	api.WriteJSON(w, http.StatusOK, updated.json())
}

func (e *Engine) handleDeleteRule(w http.ResponseWriter, r *http.Request) {
	p := principalOf(r)
	id := chi.URLParam(r, "id")
	var name string
	err := e.s.Store.InTx(r.Context(), func(tx pgx.Tx) error {
		var builtin bool
		err := tx.QueryRow(r.Context(),
			`SELECT name, is_builtin FROM config.alert_rules WHERE id=$1 FOR UPDATE`, id).Scan(&name, &builtin)
		if errors.Is(err, pgx.ErrNoRows) {
			return newAPIError(http.StatusNotFound, "not_found", "告警规则不存在")
		}
		if err != nil {
			return err
		}
		if builtin {
			return newAPIError(http.StatusConflict, "conflict", "内置规则不可删除，可将其停用")
		}
		if _, err := tx.Exec(r.Context(), `DELETE FROM config.alert_rules WHERE id=$1`, id); err != nil {
			return err
		}
		return auditTx(r.Context(), tx, p, "ALERT_RULE_DELETED", "alert_rule", id, "", map[string]any{
			"rule_id": id, "name": name,
		})
	})
	if err != nil {
		e.writeError(w, r, err)
		return
	}
	api.WriteJSON(w, http.StatusOK, map[string]any{"ok": true, "id": id})
}
