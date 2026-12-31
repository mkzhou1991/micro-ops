package ai

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/mkzhou1991/micro-ops/internal/api"
	"github.com/mkzhou1991/micro-ops/internal/audit"
	"github.com/mkzhou1991/micro-ops/internal/auth"
)

const (
	settingEnabled                 = "enabled"
	settingLocalDiagnosticsEnabled = "local_diagnostics_enabled"
	settingExternalEgressEnabled   = "external_egress_enabled"
	settingActiveProviderID        = "active_provider_id"
	// settingAllowAIExternalEgress is the IAM settings table key kept in sync
	// with the AI external egress switch (alias ai_external_egress).
	settingAllowAIExternalEgress = "allow_ai_external_egress"
)

// Settings mirrors the effective ai.settings rows. Defaults are intentionally
// conservative: AI is disabled, local read-only rules are available when the
// administrator enables AI, and external egress is off.
type Settings struct {
	Enabled                 bool   `json:"enabled"`
	LocalDiagnosticsEnabled bool   `json:"local_diagnostics_enabled"`
	ExternalEgressEnabled   bool   `json:"external_egress_enabled"`
	ActiveProviderID        string `json:"active_provider_id"`
}

func defaultSettings() Settings {
	return Settings{
		Enabled:                 false,
		LocalDiagnosticsEnabled: true,
		ExternalEgressEnabled:   false,
		ActiveProviderID:        "",
	}
}

func loadSettings(ctx context.Context, a *AIServer) (Settings, error) {
	s := defaultSettings()
	if a == nil || a.srv == nil || a.srv.Store == nil || a.srv.Store.Pool == nil {
		return s, nil
	}
	var aiExternalUpdated time.Time
	var aiExternalSet bool
	rows, err := a.srv.Store.Pool.Query(ctx, `SELECT key, value_json, updated_at FROM ai.settings
		WHERE key = ANY($1)`,
		[]string{settingEnabled, settingLocalDiagnosticsEnabled, settingExternalEgressEnabled, settingActiveProviderID})
	if err != nil {
		return s, err
	}
	defer rows.Close()
	for rows.Next() {
		var key string
		var raw []byte
		var updatedAt time.Time
		if err := rows.Scan(&key, &raw, &updatedAt); err != nil {
			return s, err
		}
		switch key {
		case settingEnabled:
			var v bool
			if json.Unmarshal(raw, &v) == nil {
				s.Enabled = v
			}
		case settingLocalDiagnosticsEnabled:
			var v bool
			if json.Unmarshal(raw, &v) == nil {
				s.LocalDiagnosticsEnabled = v
			}
		case settingExternalEgressEnabled:
			var v bool
			if json.Unmarshal(raw, &v) == nil {
				s.ExternalEgressEnabled = v
				aiExternalUpdated = updatedAt
				aiExternalSet = true
			}
		case settingActiveProviderID:
			var v string
			if json.Unmarshal(raw, &v) == nil {
				s.ActiveProviderID = v
			}
		}
	}
	if err := rows.Err(); err != nil {
		return s, err
	}
	rows.Close()
	// Compatibility with the IAM security settings page: the same switch may
	// be stored as config.settings.allow_ai_external_egress. Prefer the most
	// recently updated row so editing either page takes effect immediately.
	var iamRaw []byte
	var iamUpdated time.Time
	if err := a.srv.Store.Pool.QueryRow(ctx, `SELECT value_json, updated_at FROM config.settings WHERE key=$1`,
		settingAllowAIExternalEgress).Scan(&iamRaw, &iamUpdated); err == nil {
		var iamVal bool
		if json.Unmarshal(iamRaw, &iamVal) == nil {
			if !aiExternalSet || iamUpdated.After(aiExternalUpdated) {
				s.ExternalEgressEnabled = iamVal
			}
		}
	} else if !errors.Is(err, pgx.ErrNoRows) {
		return s, err
	}
	return s, nil
}

// writeExternalEgressTx updates both the AI switch and the IAM-compatible
// config.settings key (ai_external_egress alias) atomically.
func writeExternalEgressTx(ctx context.Context, tx pgx.Tx, value bool) error {
	if err := upsertSettingTx(ctx, tx, settingExternalEgressEnabled, value); err != nil {
		return err
	}
	raw, err := json.Marshal(value)
	if err != nil {
		return err
	}
	_, err = tx.Exec(ctx, `INSERT INTO config.settings (key, value_json, updated_at)
		VALUES ($1, $2::jsonb, now())
		ON CONFLICT (key) DO UPDATE SET value_json = EXCLUDED.value_json, updated_at = now()`,
		settingAllowAIExternalEgress, string(raw))
	return err
}

func upsertSettingTx(ctx context.Context, tx pgx.Tx, key string, value any) error {
	raw, err := json.Marshal(value)
	if err != nil {
		return err
	}
	_, err = tx.Exec(ctx, `INSERT INTO ai.settings (key, value_json, updated_at)
		VALUES ($1, $2::jsonb, now())
		ON CONFLICT (key) DO UPDATE SET value_json = EXCLUDED.value_json, updated_at = now()`,
		key, string(raw))
	return err
}

func upsertSetting(ctx context.Context, a *AIServer, key string, value any) error {
	raw, err := json.Marshal(value)
	if err != nil {
		return err
	}
	_, err = a.srv.Store.Pool.Exec(ctx, `INSERT INTO ai.settings (key, value_json, updated_at)
		VALUES ($1, $2::jsonb, now())
		ON CONFLICT (key) DO UPDATE SET value_json = EXCLUDED.value_json, updated_at = now()`,
		key, string(raw))
	return err
}

func effectiveMode(settings Settings, active *Provider) string {
	if !settings.Enabled {
		return "disabled"
	}
	if active != nil && active.Enabled && active.SupportsTools {
		if NormalizeEgressClass(active.EgressClass) == "internal" || settings.ExternalEgressEnabled {
			return "provider"
		}
	}
	if settings.LocalDiagnosticsEnabled {
		return "local-rules"
	}
	return "unavailable"
}

// buildSettingsView returns the public settings shape. Full provider records
// are only included for callers with ai.manage.
func (a *AIServer) buildSettingsView(ctx context.Context, p *auth.Principal, settings Settings) (map[string]any, error) {
	includeProviders := p != nil && p.Can(auth.PermAIManage)
	var active *Provider
	if strings.TrimSpace(settings.ActiveProviderID) != "" {
		prov, err := loadProviderByID(ctx, a, settings.ActiveProviderID)
		if err != nil && !errors.Is(err, pgx.ErrNoRows) {
			return nil, err
		}
		if err == nil {
			active = prov
		}
	}
	view := map[string]any{
		"enabled":                   settings.Enabled,
		"local_diagnostics_enabled": settings.LocalDiagnosticsEnabled,
		"external_egress_enabled":   settings.ExternalEgressEnabled,
		"ai_external_egress":        settings.ExternalEgressEnabled,
		"allow_ai_external_egress":  settings.ExternalEgressEnabled,
		"active_provider_id":        settings.ActiveProviderID,
		"effective_mode":            effectiveMode(settings, active),
	}
	if active != nil {
		view["provider"] = active.summary()
	} else {
		view["provider"] = nil
	}
	if includeProviders {
		providers, err := listProviderViews(ctx, a, settings.ActiveProviderID)
		if err != nil {
			return nil, err
		}
		view["providers"] = providers
	}
	return view, nil
}

func (a *AIServer) handleGetSettings(w http.ResponseWriter, r *http.Request) {
	p, _ := auth.FromContext(r.Context())
	settings, err := loadSettings(r.Context(), a)
	if err != nil {
		a.srv.Log.Error("load ai settings failed", "error", err)
		api.WriteError(w, r, http.StatusInternalServerError, "internal_error", "AI 设置读取失败")
		return
	}
	view, err := a.buildSettingsView(r.Context(), p, settings)
	if err != nil {
		a.srv.Log.Error("build ai settings view failed", "error", err)
		api.WriteError(w, r, http.StatusInternalServerError, "internal_error", "AI 设置读取失败")
		return
	}
	api.WriteJSON(w, http.StatusOK, view)
}

func (a *AIServer) handlePatchSettings(w http.ResponseWriter, r *http.Request) {
	p, _ := auth.FromContext(r.Context())
	var req struct {
		Enabled                 *bool   `json:"enabled"`
		LocalDiagnosticsEnabled *bool   `json:"local_diagnostics_enabled"`
		ExternalEgressEnabled   *bool   `json:"external_egress_enabled"`
		AIExternalEgress        *bool   `json:"ai_external_egress"`
		AllowAIExternalEgress   *bool   `json:"allow_ai_external_egress"`
		ActiveProviderID        *string `json:"active_provider_id"`
	}
	if err := api.DecodeJSON(r, &req); err != nil {
		api.WriteError(w, r, http.StatusUnprocessableEntity, "validation_failed", "请求格式错误：设置字段类型不正确")
		return
	}
	// external_egress_enabled / ai_external_egress / allow_ai_external_egress
	// are aliases for the same switch; reject conflicting values explicitly.
	externalValue := req.ExternalEgressEnabled
	for _, alias := range []*bool{req.AIExternalEgress, req.AllowAIExternalEgress} {
		if alias == nil {
			continue
		}
		if externalValue != nil && *externalValue != *alias {
			api.WriteError(w, r, http.StatusUnprocessableEntity, "validation_failed", "external_egress_enabled 与 ai_external_egress 取值冲突")
			return
		}
		externalValue = alias
	}
	if req.Enabled == nil && req.LocalDiagnosticsEnabled == nil && externalValue == nil && req.ActiveProviderID == nil {
		settings, err := loadSettings(r.Context(), a)
		if err != nil {
			api.WriteError(w, r, http.StatusInternalServerError, "internal_error", "AI 设置读取失败")
			return
		}
		view, err := a.buildSettingsView(r.Context(), p, settings)
		if err != nil {
			api.WriteError(w, r, http.StatusInternalServerError, "internal_error", "AI 设置读取失败")
			return
		}
		api.WriteJSON(w, http.StatusOK, view)
		return
	}
	ctx := r.Context()
	tx, err := a.srv.Store.Pool.Begin(ctx)
	if err != nil {
		api.WriteError(w, r, http.StatusInternalServerError, "internal_error", "AI 设置更新失败")
		return
	}
	defer func() { _ = tx.Rollback(ctx) }()

	changed := map[string]any{}
	if req.ActiveProviderID != nil {
		id := strings.TrimSpace(*req.ActiveProviderID)
		if id == "" {
			api.WriteError(w, r, http.StatusUnprocessableEntity, "validation_failed", "active_provider_id 必须指向已存在的 Provider")
			return
		}
		var exists bool
		if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM ai.providers WHERE id=$1)`, id).Scan(&exists); err != nil {
			api.WriteError(w, r, http.StatusInternalServerError, "internal_error", "AI 设置更新失败")
			return
		}
		if !exists {
			api.WriteError(w, r, http.StatusUnprocessableEntity, "validation_failed", "active_provider_id 指定的 Provider 不存在")
			return
		}
		if err := upsertSettingTx(ctx, tx, settingActiveProviderID, id); err != nil {
			api.WriteError(w, r, http.StatusInternalServerError, "internal_error", "AI 设置更新失败")
			return
		}
		changed["active_provider_id"] = id
		req.ActiveProviderID = &id
	}
	if req.Enabled != nil {
		if err := upsertSettingTx(ctx, tx, settingEnabled, *req.Enabled); err != nil {
			api.WriteError(w, r, http.StatusInternalServerError, "internal_error", "AI 设置更新失败")
			return
		}
		changed["enabled"] = *req.Enabled
	}
	if req.LocalDiagnosticsEnabled != nil {
		if err := upsertSettingTx(ctx, tx, settingLocalDiagnosticsEnabled, *req.LocalDiagnosticsEnabled); err != nil {
			api.WriteError(w, r, http.StatusInternalServerError, "internal_error", "AI 设置更新失败")
			return
		}
		changed["local_diagnostics_enabled"] = *req.LocalDiagnosticsEnabled
	}
	if externalValue != nil {
		if err := writeExternalEgressTx(ctx, tx, *externalValue); err != nil {
			api.WriteError(w, r, http.StatusInternalServerError, "internal_error", "AI 设置更新失败")
			return
		}
		changed["external_egress_enabled"] = *externalValue
		changed["ai_external_egress"] = *externalValue
	}
	ev := audit.FromPrincipal(p, "AI_SETTINGS_UPDATED", "ai_settings", "ai", "")
	ev.Params = map[string]any{"changed": changed}
	if err := audit.Insert(ctx, tx, ev); err != nil {
		a.srv.Log.Error("audit ai settings update failed", "error", err)
		api.WriteError(w, r, http.StatusInternalServerError, "internal_error", "AI 设置更新失败")
		return
	}
	if err := tx.Commit(ctx); err != nil {
		api.WriteError(w, r, http.StatusInternalServerError, "internal_error", "AI 设置更新失败")
		return
	}
	settings, err := loadSettings(ctx, a)
	if err != nil {
		api.WriteError(w, r, http.StatusInternalServerError, "internal_error", "AI 设置读取失败")
		return
	}
	view, err := a.buildSettingsView(ctx, p, settings)
	if err != nil {
		api.WriteError(w, r, http.StatusInternalServerError, "internal_error", "AI 设置读取失败")
		return
	}
	api.WriteJSON(w, http.StatusOK, view)
}
