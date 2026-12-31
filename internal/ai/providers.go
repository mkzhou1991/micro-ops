package ai

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/go-chi/chi/v5"
	"github.com/jackc/pgx/v5"
	"github.com/mkzhou1991/micro-ops/internal/api"
	"github.com/mkzhou1991/micro-ops/internal/audit"
	"github.com/mkzhou1991/micro-ops/internal/auth"
	"github.com/mkzhou1991/micro-ops/internal/secure"
)

type Provider struct {
	ID             string    `json:"id"`
	Name           string    `json:"name"`
	BaseURL        string    `json:"base_url"`
	Model          string    `json:"model"`
	APIKeyEnc      string    `json:"-"`
	EgressClass    string    `json:"egress_class"`
	Enabled        bool      `json:"enabled"`
	SupportsTools  bool      `json:"supports_tools"`
	TimeoutSeconds int       `json:"timeout_seconds"`
	CreatedAt      time.Time `json:"created_at"`
	UpdatedAt      time.Time `json:"updated_at"`
}

// ProviderSummary is the non-secret summary shown to any logged-in user.
type ProviderSummary struct {
	ID            string `json:"id"`
	Name          string `json:"name"`
	Model         string `json:"model"`
	EgressClass   string `json:"egress_class"`
	HasAPIKey     bool   `json:"has_api_key"`
	Enabled       bool   `json:"enabled"`
	SupportsTools bool   `json:"supports_tools"`
}

// ProviderView is the administrator view: no api_key plaintext or ciphertext is
// ever returned, only has_api_key and a sanitized base URL/model name.
type ProviderView struct {
	ID             string    `json:"id"`
	Name           string    `json:"name"`
	BaseURL        string    `json:"base_url"`
	Model          string    `json:"model"`
	EgressClass    string    `json:"egress_class"`
	SupportsTools  bool      `json:"supports_tools"`
	Enabled        bool      `json:"enabled"`
	TimeoutSeconds int       `json:"timeout_seconds"`
	HasAPIKey      bool      `json:"has_api_key"`
	Active         bool      `json:"active"`
	CreatedAt      time.Time `json:"created_at"`
	UpdatedAt      time.Time `json:"updated_at"`
}

func (p *Provider) summary() ProviderSummary {
	return ProviderSummary{
		ID: p.ID, Name: p.Name, Model: p.Model, EgressClass: NormalizeEgressClass(p.EgressClass),
		HasAPIKey: p.APIKeyEnc != "", Enabled: p.Enabled, SupportsTools: p.SupportsTools,
	}
}

// redactBaseURL strips userinfo/query/fragment before a URL is echoed back.
func redactBaseURL(raw string) string {
	u, err := url.Parse(raw)
	if err != nil {
		return ""
	}
	u.User = nil
	u.RawQuery = ""
	u.Fragment = ""
	return strings.TrimRight(u.String(), "/")
}

func providerView(p Provider, activeID string) ProviderView {
	return ProviderView{
		ID: p.ID, Name: p.Name, BaseURL: redactBaseURL(p.BaseURL), Model: p.Model,
		EgressClass: NormalizeEgressClass(p.EgressClass), SupportsTools: p.SupportsTools,
		Enabled: p.Enabled, TimeoutSeconds: p.TimeoutSeconds, HasAPIKey: p.APIKeyEnc != "",
		Active: p.ID == activeID, CreatedAt: p.CreatedAt, UpdatedAt: p.UpdatedAt,
	}
}

func loadProviderByID(ctx context.Context, a *AIServer, id string) (*Provider, error) {
	var p Provider
	err := a.srv.Store.Pool.QueryRow(ctx, `SELECT id, name, base_url, model, api_key_enc, egress_class,
		enabled, supports_tools, timeout_seconds, created_at, updated_at
		FROM ai.providers WHERE id=$1`, id).
		Scan(&p.ID, &p.Name, &p.BaseURL, &p.Model, &p.APIKeyEnc, &p.EgressClass,
			&p.Enabled, &p.SupportsTools, &p.TimeoutSeconds, &p.CreatedAt, &p.UpdatedAt)
	if err != nil {
		return nil, err
	}
	return &p, nil
}

func listProviderViews(ctx context.Context, a *AIServer, activeID string) ([]ProviderView, error) {
	rows, err := a.srv.Store.Pool.Query(ctx, `SELECT id, name, base_url, model, api_key_enc, egress_class,
		enabled, supports_tools, timeout_seconds, created_at, updated_at
		FROM ai.providers ORDER BY created_at ASC, id ASC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]ProviderView, 0)
	for rows.Next() {
		var p Provider
		if err := rows.Scan(&p.ID, &p.Name, &p.BaseURL, &p.Model, &p.APIKeyEnc, &p.EgressClass,
			&p.Enabled, &p.SupportsTools, &p.TimeoutSeconds, &p.CreatedAt, &p.UpdatedAt); err != nil {
			return nil, err
		}
		out = append(out, providerView(p, activeID))
	}
	return out, rows.Err()
}

func providerKeyAAD(id string) string { return "ai.providers.api_key_enc:" + id }

func decryptProviderKey(master []byte, p Provider) (string, error) {
	if p.APIKeyEnc == "" {
		return "", nil
	}
	raw, err := secure.Decrypt(master, p.APIKeyEnc, providerKeyAAD(p.ID))
	if err != nil {
		return "", err
	}
	return string(raw), nil
}

func encryptProviderKey(master []byte, id, key string) (string, error) {
	if key == "" {
		return "", nil
	}
	return secure.Encrypt(master, []byte(key), providerKeyAAD(id))
}

type aiHTTPError struct {
	Status  int
	Code    string
	Message string
}

func (e *aiHTTPError) Error() string { return e.Message }

func newValidationError(msg string) *aiHTTPError {
	return &aiHTTPError{Status: http.StatusUnprocessableEntity, Code: "validation_failed", Message: msg}
}

func newNotFoundError(msg string) *aiHTTPError {
	return &aiHTTPError{Status: http.StatusNotFound, Code: "not_found", Message: msg}
}

func newForbiddenError(msg string) *aiHTTPError {
	return &aiHTTPError{Status: http.StatusForbidden, Code: "forbidden", Message: msg}
}

func writeAIError(w http.ResponseWriter, r *http.Request, err error, fallback string) {
	var he *aiHTTPError
	if errors.As(err, &he) {
		api.WriteError(w, r, he.Status, he.Code, he.Message)
		return
	}
	api.WriteError(w, r, http.StatusInternalServerError, "internal_error", fallback)
}

func decodeStrictJSON(r *http.Request, dst any) error {
	return api.DecodeJSON(r, dst)
}

type providerRequest struct {
	ID             string  `json:"id"`
	Name           *string `json:"name"`
	BaseURL        *string `json:"base_url"`
	Model          *string `json:"model"`
	APIKey         *string `json:"api_key"`
	EgressClass    *string `json:"egress_class"`
	SupportsTools  *bool   `json:"supports_tools"`
	Enabled        *bool   `json:"enabled"`
	TimeoutSeconds *int    `json:"timeout_seconds"`
}

func validateEgressClassStrict(v string) (string, error) {
	x := strings.ToLower(strings.TrimSpace(v))
	if x != "external" && x != "internal" {
		return "", newValidationError("egress_class 必须显式声明为 external 或 internal")
	}
	return x, nil
}

func validateProviderFields(name, baseURL, model, egress string, timeout int) (string, string, error) {
	name = strings.TrimSpace(name)
	model = strings.TrimSpace(model)
	if name == "" || utf8.RuneCountInString(name) > 100 {
		return "", "", newValidationError("name 必填且不超过 100 字符")
	}
	if model == "" || utf8.RuneCountInString(model) > 200 {
		return "", "", newValidationError("model 必填且不超过 200 字符")
	}
	if timeout < 5 || timeout > 300 {
		return "", "", newValidationError("timeout_seconds 必须在 5-300 之间")
	}
	normalized, err := ValidateBaseURL(baseURL)
	if err != nil {
		return "", "", newValidationError(err.Error())
	}
	if egress == "internal" {
		if err := validateSavedInternalURL(normalized); err != nil {
			return "", "", newValidationError(err.Error())
		}
	}
	return normalized, egress, nil
}

func validateNameModel(name, model string) error {
	if strings.TrimSpace(name) == "" || utf8.RuneCountInString(strings.TrimSpace(name)) > 100 {
		return newValidationError("name 必填且不超过 100 字符")
	}
	if strings.TrimSpace(model) == "" || utf8.RuneCountInString(strings.TrimSpace(model)) > 200 {
		return newValidationError("model 必填且不超过 200 字符")
	}
	return nil
}

func readActiveProviderIDTx(ctx context.Context, tx pgx.Tx) (string, error) {
	var raw []byte
	err := tx.QueryRow(ctx, `SELECT value_json FROM ai.settings WHERE key=$1`, settingActiveProviderID).Scan(&raw)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", nil
	}
	if err != nil {
		return "", err
	}
	var id string
	if json.Unmarshal(raw, &id) != nil {
		return "", nil
	}
	return id, nil
}

func providerAuditParams(p Provider, active bool, action string) map[string]any {
	return map[string]any{
		"provider_id": p.ID, "name": p.Name, "base_url": redactBaseURL(p.BaseURL),
		"model": p.Model, "egress_class": NormalizeEgressClass(p.EgressClass),
		"enabled": p.Enabled, "supports_tools": p.SupportsTools,
		"timeout_seconds": p.TimeoutSeconds, "has_api_key": p.APIKeyEnc != "",
		"active": active, "action": action,
	}
}

func createProviderCore(ctx context.Context, a *AIServer, p *auth.Principal, req providerRequest, setActive, autoFirst bool) (ProviderView, error) {
	if req.Name == nil || req.BaseURL == nil || req.Model == nil || req.EgressClass == nil {
		return ProviderView{}, newValidationError("name、base_url、model、egress_class 均为必填字段")
	}
	egress, err := validateEgressClassStrict(*req.EgressClass)
	if err != nil {
		return ProviderView{}, err
	}
	name := strings.TrimSpace(*req.Name)
	model := strings.TrimSpace(*req.Model)
	supportsTools := true
	if req.SupportsTools != nil {
		supportsTools = *req.SupportsTools
	}
	enabled := true
	if req.Enabled != nil {
		enabled = *req.Enabled
	}
	timeout := 90
	if req.TimeoutSeconds != nil {
		timeout = *req.TimeoutSeconds
	}
	baseURL, _, err := validateProviderFields(name, *req.BaseURL, model, egress, timeout)
	if err != nil {
		return ProviderView{}, err
	}
	key := ""
	if req.APIKey != nil {
		key = strings.TrimSpace(*req.APIKey)
	}
	if len(key) > 8192 {
		return ProviderView{}, newValidationError("api_key 过长")
	}
	id := newID("prov")
	encKey, err := encryptProviderKey(a.srv.Key, id, key)
	if err != nil {
		return ProviderView{}, errors.New("encrypt provider key failed")
	}
	tx, err := a.srv.Store.Pool.Begin(ctx)
	if err != nil {
		return ProviderView{}, err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	var createdAt, updatedAt time.Time
	if err := tx.QueryRow(ctx, `INSERT INTO ai.providers
		(id, name, base_url, model, api_key_enc, egress_class, enabled, supports_tools, timeout_seconds, created_by)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)
		RETURNING created_at, updated_at`,
		id, name, baseURL, model, encKey, egress, enabled, supportsTools, timeout, p.UserID).Scan(&createdAt, &updatedAt); err != nil {
		return ProviderView{}, err
	}
	activeID, err := readActiveProviderIDTx(ctx, tx)
	if err != nil {
		return ProviderView{}, err
	}
	makeActive := setActive
	if autoFirst {
		if activeID == "" {
			makeActive = true
		} else {
			var exists bool
			if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM ai.providers WHERE id=$1)`, activeID).Scan(&exists); err != nil {
				return ProviderView{}, err
			}
			if !exists {
				makeActive = true
			}
		}
	}
	if makeActive {
		if err := upsertSettingTx(ctx, tx, settingActiveProviderID, id); err != nil {
			return ProviderView{}, err
		}
		activeID = id
	}
	prov := Provider{ID: id, Name: name, BaseURL: baseURL, Model: model, APIKeyEnc: encKey,
		EgressClass: egress, Enabled: enabled, SupportsTools: supportsTools, TimeoutSeconds: timeout,
		CreatedAt: createdAt, UpdatedAt: updatedAt}
	ev := audit.FromPrincipal(p, "AI_PROVIDER_UPDATED", "ai_provider", id, "")
	ev.Params = providerAuditParams(prov, makeActive, "created")
	if err := audit.Insert(ctx, tx, ev); err != nil {
		return ProviderView{}, err
	}
	if err := tx.Commit(ctx); err != nil {
		return ProviderView{}, err
	}
	return providerView(prov, activeID), nil
}

func updateProviderCore(ctx context.Context, a *AIServer, p *auth.Principal, id string, req providerRequest, bodyID string) (ProviderView, error) {
	id = strings.TrimSpace(id)
	if id == "" {
		return ProviderView{}, newValidationError("Provider id 不能为空")
	}
	if bodyID != "" && bodyID != id {
		return ProviderView{}, newValidationError("请求体 id 与路径 id 不一致")
	}
	tx, err := a.srv.Store.Pool.Begin(ctx)
	if err != nil {
		return ProviderView{}, err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	var cur Provider
	err = tx.QueryRow(ctx, `SELECT id, name, base_url, model, api_key_enc, egress_class,
		enabled, supports_tools, timeout_seconds, created_at, updated_at
		FROM ai.providers WHERE id=$1 FOR UPDATE`, id).
		Scan(&cur.ID, &cur.Name, &cur.BaseURL, &cur.Model, &cur.APIKeyEnc, &cur.EgressClass,
			&cur.Enabled, &cur.SupportsTools, &cur.TimeoutSeconds, &cur.CreatedAt, &cur.UpdatedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return ProviderView{}, newNotFoundError("Provider 不存在")
	}
	if err != nil {
		return ProviderView{}, err
	}
	if req.Name != nil {
		cur.Name = strings.TrimSpace(*req.Name)
	}
	if req.BaseURL != nil {
		cur.BaseURL = strings.TrimSpace(*req.BaseURL)
	}
	if req.Model != nil {
		cur.Model = strings.TrimSpace(*req.Model)
	}
	if req.Enabled != nil {
		cur.Enabled = *req.Enabled
	}
	if req.SupportsTools != nil {
		cur.SupportsTools = *req.SupportsTools
	}
	if req.TimeoutSeconds != nil {
		cur.TimeoutSeconds = *req.TimeoutSeconds
	}
	if req.EgressClass != nil {
		egress, verr := validateEgressClassStrict(*req.EgressClass)
		if verr != nil {
			return ProviderView{}, verr
		}
		cur.EgressClass = egress
	} else {
		cur.EgressClass = NormalizeEgressClass(cur.EgressClass)
	}
	if cur.TimeoutSeconds < 5 || cur.TimeoutSeconds > 300 {
		return ProviderView{}, newValidationError("timeout_seconds 必须在 5-300 之间")
	}
	if err := validateNameModel(cur.Name, cur.Model); err != nil {
		return ProviderView{}, err
	}
	normalized, err := ValidateBaseURL(cur.BaseURL)
	if err != nil {
		return ProviderView{}, newValidationError(err.Error())
	}
	if cur.EgressClass == "internal" {
		if err := validateSavedInternalURL(normalized); err != nil {
			return ProviderView{}, newValidationError(err.Error())
		}
	}
	cur.BaseURL = normalized
	// api_key semantics: omitted (nil) keeps the existing key; empty string
	// clears it; any other value replaces it.
	if req.APIKey != nil {
		key := strings.TrimSpace(*req.APIKey)
		if len(key) > 8192 {
			return ProviderView{}, newValidationError("api_key 过长")
		}
		enc, err := encryptProviderKey(a.srv.Key, id, key)
		if err != nil {
			return ProviderView{}, errors.New("encrypt provider key failed")
		}
		cur.APIKeyEnc = enc
	}
	if err := tx.QueryRow(ctx, `UPDATE ai.providers SET name=$2, base_url=$3, model=$4, api_key_enc=$5,
		egress_class=$6, enabled=$7, supports_tools=$8, timeout_seconds=$9, updated_at=now()
		WHERE id=$1 RETURNING updated_at`,
		id, cur.Name, cur.BaseURL, cur.Model, cur.APIKeyEnc, cur.EgressClass, cur.Enabled, cur.SupportsTools, cur.TimeoutSeconds).
		Scan(&cur.UpdatedAt); err != nil {
		return ProviderView{}, err
	}
	activeID, err := readActiveProviderIDTx(ctx, tx)
	if err != nil {
		return ProviderView{}, err
	}
	ev := audit.FromPrincipal(p, "AI_PROVIDER_UPDATED", "ai_provider", id, "")
	ev.Params = providerAuditParams(cur, activeID == id, "updated")
	if err := audit.Insert(ctx, tx, ev); err != nil {
		return ProviderView{}, err
	}
	if err := tx.Commit(ctx); err != nil {
		return ProviderView{}, err
	}
	return providerView(cur, activeID), nil
}

func deleteProviderCore(ctx context.Context, a *AIServer, p *auth.Principal, id string) error {
	tx, err := a.srv.Store.Pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	var name string
	err = tx.QueryRow(ctx, `SELECT name FROM ai.providers WHERE id=$1 FOR UPDATE`, id).Scan(&name)
	if errors.Is(err, pgx.ErrNoRows) {
		return newNotFoundError("Provider 不存在")
	}
	if err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, `DELETE FROM ai.providers WHERE id=$1`, id); err != nil {
		return err
	}
	activeID, err := readActiveProviderIDTx(ctx, tx)
	if err != nil {
		return err
	}
	if activeID == id {
		if err := upsertSettingTx(ctx, tx, settingActiveProviderID, ""); err != nil {
			return err
		}
		activeID = ""
	}
	ev := audit.FromPrincipal(p, "AI_PROVIDER_UPDATED", "ai_provider", id, "")
	ev.Params = map[string]any{"provider_id": id, "name": name, "action": "deleted"}
	if err := audit.Insert(ctx, tx, ev); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

func (a *AIServer) handleListProviders(w http.ResponseWriter, r *http.Request) {
	settings, err := loadSettings(r.Context(), a)
	if err != nil {
		a.srv.Log.Error("load ai settings failed", "error", err)
		api.WriteError(w, r, http.StatusInternalServerError, "internal_error", "Provider 列表查询失败")
		return
	}
	views, err := listProviderViews(r.Context(), a, settings.ActiveProviderID)
	if err != nil {
		a.srv.Log.Error("list ai providers failed", "error", err)
		api.WriteError(w, r, http.StatusInternalServerError, "internal_error", "Provider 列表查询失败")
		return
	}
	api.WriteJSON(w, http.StatusOK, map[string]any{"items": views, "active_provider_id": settings.ActiveProviderID})
}

func (a *AIServer) handleCreateProvider(w http.ResponseWriter, r *http.Request) {
	p, _ := auth.FromContext(r.Context())
	var req providerRequest
	if err := decodeStrictJSON(r, &req); err != nil {
		api.WriteError(w, r, http.StatusUnprocessableEntity, "validation_failed", "请求格式错误")
		return
	}
	view, err := createProviderCore(r.Context(), a, p, req, false, true)
	if err != nil {
		var he *aiHTTPError
		if !errors.As(err, &he) {
			a.srv.Log.Error("create ai provider failed", "error", err)
		}
		writeAIError(w, r, err, "Provider 创建失败")
		return
	}
	api.WriteJSON(w, http.StatusCreated, view)
}

func (a *AIServer) handlePutProvider(w http.ResponseWriter, r *http.Request) {
	p, _ := auth.FromContext(r.Context())
	var req providerRequest
	if err := decodeStrictJSON(r, &req); err != nil {
		api.WriteError(w, r, http.StatusUnprocessableEntity, "validation_failed", "请求格式错误")
		return
	}
	id := strings.TrimSpace(req.ID)
	if id == "" {
		view, err := createProviderCore(r.Context(), a, p, req, true, false)
		if err != nil {
			var he *aiHTTPError
			if !errors.As(err, &he) {
				a.srv.Log.Error("put create ai provider failed", "error", err)
			}
			writeAIError(w, r, err, "Provider 创建失败")
			return
		}
		api.WriteJSON(w, http.StatusOK, view)
		return
	}
	view, err := updateProviderCore(r.Context(), a, p, id, req, "")
	if err != nil {
		var he *aiHTTPError
		if !errors.As(err, &he) {
			a.srv.Log.Error("put update ai provider failed", "error", err)
		}
		writeAIError(w, r, err, "Provider 更新失败")
		return
	}
	api.WriteJSON(w, http.StatusOK, view)
}

func (a *AIServer) handleUpdateProvider(w http.ResponseWriter, r *http.Request) {
	p, _ := auth.FromContext(r.Context())
	id := chi.URLParam(r, "id")
	var req providerRequest
	if err := decodeStrictJSON(r, &req); err != nil {
		api.WriteError(w, r, http.StatusUnprocessableEntity, "validation_failed", "请求格式错误")
		return
	}
	view, err := updateProviderCore(r.Context(), a, p, id, req, strings.TrimSpace(req.ID))
	if err != nil {
		var he *aiHTTPError
		if !errors.As(err, &he) {
			a.srv.Log.Error("update ai provider failed", "error", err)
		}
		writeAIError(w, r, err, "Provider 更新失败")
		return
	}
	api.WriteJSON(w, http.StatusOK, view)
}

func (a *AIServer) handleDeleteProvider(w http.ResponseWriter, r *http.Request) {
	p, _ := auth.FromContext(r.Context())
	id := chi.URLParam(r, "id")
	if err := deleteProviderCore(r.Context(), a, p, id); err != nil {
		var he *aiHTTPError
		if !errors.As(err, &he) {
			a.srv.Log.Error("delete ai provider failed", "error", err)
		}
		writeAIError(w, r, err, "Provider 删除失败")
		return
	}
	api.WriteJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (a *AIServer) handleTestProvider(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "id")
	prov, err := loadProviderByID(r.Context(), a, id)
	if errors.Is(err, pgx.ErrNoRows) {
		api.WriteError(w, r, http.StatusNotFound, "not_found", "Provider 不存在")
		return
	}
	if err != nil {
		a.srv.Log.Error("load ai provider failed", "error", err)
		api.WriteError(w, r, http.StatusInternalServerError, "internal_error", "Provider 读取失败")
		return
	}
	settings, err := loadSettings(r.Context(), a)
	if err != nil {
		api.WriteError(w, r, http.StatusInternalServerError, "internal_error", "AI 设置读取失败")
		return
	}
	key, err := decryptProviderKey(a.srv.Key, *prov)
	if err != nil {
		api.WriteJSON(w, http.StatusOK, ProviderTestResult{
			OK: false, Model: prov.Model, ErrorCode: "provider_key_unavailable",
			Message: "Provider 密钥无法解密，请重新保存 API Key",
		})
		return
	}
	res := testProviderConnection(r.Context(), settings, *prov, key)
	api.WriteJSON(w, http.StatusOK, res)
}
