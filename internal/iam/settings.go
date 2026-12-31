package iam

import (
	"context"
	"encoding/json"
	"net"
	"net/http"
	"sort"
	"strings"
	"unicode/utf8"

	"github.com/jackc/pgx/v5"
	"github.com/mkzhou1991/micro-ops/internal/api"
	"github.com/mkzhou1991/micro-ops/internal/audit"
	"github.com/mkzhou1991/micro-ops/internal/auth"
)

const (
	settingSiteName              = "site_name"
	settingOrganization          = "organization"
	settingSessionTimeout        = "session_timeout_minutes"
	settingAllowAIExternalEgress = "allow_ai_external_egress"
	settingProbeAllowedCIDRs     = "probe_allowed_cidrs"

	defaultSiteName          = "MicroOps"
	defaultSessionTimeoutMin = 720
	minSessionTimeoutMin     = 15
	maxSessionTimeoutMin     = 720
	maxSiteNameRunes         = 64
	maxProbeAllowedCIDRs     = 64
)

var settingWhitelist = []string{
	settingSiteName,
	settingOrganization,
	settingSessionTimeout,
	settingAllowAIExternalEgress,
	settingProbeAllowedCIDRs,
}

type settingsPatch struct {
	SiteName              *string   `json:"site_name"`
	SessionTimeoutMinutes *int      `json:"session_timeout_minutes"`
	AllowAIExternalEgress *bool     `json:"allow_ai_external_egress"`
	ProbeAllowedCIDRs     *[]string `json:"probe_allowed_cidrs"`
}

func validSiteName(name string) bool {
	if count := utf8.RuneCountInString(name); count < 1 || count > maxSiteNameRunes {
		return false
	}
	return !hasControlChars(name)
}

func validateProbeCIDRList(cidrs []string) error {
	if len(cidrs) > maxProbeAllowedCIDRs {
		return validationError("probe_allowed_cidrs 数量过多")
	}
	for _, raw := range cidrs {
		cidr := strings.TrimSpace(raw)
		if cidr == "" || len(cidr) > 64 {
			return validationError("probe_allowed_cidrs 包含非法 CIDR")
		}
		if _, _, err := net.ParseCIDR(cidr); err != nil {
			return validationError("probe_allowed_cidrs 包含非法 CIDR: " + cidr)
		}
	}
	return nil
}

// validateSettingsPatch enforces the closed settings allowlist and value
// ranges. probe_allowed_cidrs is validated but rejected because it is read
// from environment configuration at process start and cannot be hot-updated.
func validateSettingsPatch(req settingsPatch) (map[string]any, error) {
	changes := make(map[string]any)
	if req.SiteName != nil {
		name := strings.TrimSpace(*req.SiteName)
		if !validSiteName(name) {
			return nil, validationError("site_name 需为 1-64 个字符且不能包含控制字符")
		}
		changes[settingSiteName] = name
	}
	if req.SessionTimeoutMinutes != nil {
		minutes := *req.SessionTimeoutMinutes
		if minutes < minSessionTimeoutMin || minutes > maxSessionTimeoutMin {
			return nil, validationError("session_timeout_minutes 需在 15-720 分钟之间")
		}
		changes[settingSessionTimeout] = minutes
	}
	if req.AllowAIExternalEgress != nil {
		changes[settingAllowAIExternalEgress] = *req.AllowAIExternalEgress
	}
	if req.ProbeAllowedCIDRs != nil {
		if err := validateProbeCIDRList(*req.ProbeAllowedCIDRs); err != nil {
			return nil, err
		}
		return nil, &httpError{
			status:  http.StatusUnprocessableEntity,
			code:    "restart_required",
			message: "probe_allowed_cidrs 不支持热更新，restart required：请通过 MICROMGR_PROBE_ALLOWED_CIDRS 配置并重启服务",
		}
	}
	if len(changes) == 0 {
		return nil, validationError("没有需要更新的字段")
	}
	return changes, nil
}

func (svc *service) loadSettingsView(ctx context.Context, admin bool) (map[string]any, error) {
	rows, err := svc.s.Store.Pool.Query(ctx,
		`SELECT key, value_json FROM config.settings WHERE key = ANY($1::text[])`, settingWhitelist)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	stored := make(map[string][]byte)
	for rows.Next() {
		var key string
		var raw []byte
		if err := rows.Scan(&key, &raw); err != nil {
			return nil, err
		}
		stored[key] = append([]byte(nil), raw...)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}

	all := map[string]any{
		settingSiteName:              defaultSiteName,
		settingSessionTimeout:        defaultSessionTimeoutMin,
		settingAllowAIExternalEgress: false,
		settingProbeAllowedCIDRs:     nonNilStrings(svc.s.Cfg.ProbeAllowedCIDR),
		"public_url":                 svc.s.Cfg.PublicURL,
	}
	if raw, ok := stored[settingSiteName]; ok {
		var name string
		if json.Unmarshal(raw, &name) == nil {
			name = strings.TrimSpace(name)
			if validSiteName(name) {
				all[settingSiteName] = name
			}
		}
	}
	if raw, ok := stored[settingOrganization]; ok {
		var org string
		if json.Unmarshal(raw, &org) == nil {
			org = strings.TrimSpace(org)
			if org != "" && utf8.RuneCountInString(org) <= 128 && !hasControlChars(org) {
				all[settingOrganization] = org
			}
		}
	}
	if raw, ok := stored[settingSessionTimeout]; ok {
		var minutes int
		if json.Unmarshal(raw, &minutes) == nil && minutes >= minSessionTimeoutMin && minutes <= maxSessionTimeoutMin {
			all[settingSessionTimeout] = minutes
		}
	}
	if raw, ok := stored[settingAllowAIExternalEgress]; ok {
		var allow bool
		if json.Unmarshal(raw, &allow) == nil {
			all[settingAllowAIExternalEgress] = allow
		}
	}

	if admin {
		// Expose the shorter alias for AI modules while keeping the PATCH key
		// canonical.
		all["ai_external_egress"] = all[settingAllowAIExternalEgress]
		return all, nil
	}
	public := map[string]any{
		settingSiteName: all[settingSiteName],
		"public_url":    all["public_url"],
	}
	if org, ok := all[settingOrganization]; ok {
		public[settingOrganization] = org
	}
	return public, nil
}

func (svc *service) handleGetSettings(w http.ResponseWriter, r *http.Request) {
	p, ok := principalFrom(r)
	if !ok {
		api.WriteError(w, r, http.StatusUnauthorized, "auth.required", "请先登录")
		return
	}
	view, err := svc.loadSettingsView(r.Context(), principalCan(p, auth.PermSystemManage))
	if err != nil {
		svc.fail(w, r, err, "系统设置查询失败")
		return
	}
	api.WriteJSON(w, http.StatusOK, view)
}

func (svc *service) handlePatchSettings(w http.ResponseWriter, r *http.Request) {
	p, ok := principalFrom(r)
	if !ok {
		api.WriteError(w, r, http.StatusUnauthorized, "auth.required", "请先登录")
		return
	}
	var req settingsPatch
	if !decodeJSONBody(w, r, &req) {
		return
	}
	changes, err := validateSettingsPatch(req)
	if err != nil {
		svc.fail(w, r, err, "系统设置更新失败")
		return
	}
	keys := make([]string, 0, len(changes))
	for key := range changes {
		keys = append(keys, key)
	}
	sort.Strings(keys)

	ctx := r.Context()
	err = svc.s.Store.InTx(ctx, func(tx pgx.Tx) error {
		for _, key := range keys {
			raw, err := json.Marshal(changes[key])
			if err != nil {
				return err
			}
			if _, err := tx.Exec(ctx, `INSERT INTO config.settings(key, value_json, updated_at)
				VALUES ($1, $2::jsonb, now())
				ON CONFLICT (key) DO UPDATE SET value_json=EXCLUDED.value_json, updated_at=now()`,
				key, string(raw)); err != nil {
				return err
			}
		}
		ev := audit.FromPrincipal(p, "SETTINGS_UPDATED", "settings", "system", "")
		ev.Params = changes
		return audit.Insert(ctx, tx, ev)
	})
	if err != nil {
		svc.fail(w, r, err, "系统设置更新失败")
		return
	}
	view, err := svc.loadSettingsView(ctx, true)
	if err != nil {
		svc.fail(w, r, err, "系统设置更新失败")
		return
	}
	api.WriteJSON(w, http.StatusOK, view)
}
