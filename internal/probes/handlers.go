package probes

import (
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/go-chi/chi/v5"
	"github.com/jackc/pgx/v5"
	"github.com/mkzhou1991/micro-ops/internal/api"
	"github.com/mkzhou1991/micro-ops/internal/audit"
	"github.com/mkzhou1991/micro-ops/internal/auth"
	"github.com/mkzhou1991/micro-ops/internal/ids"
)

// Routes registers probe and certificate endpoints under /api/v1.
func (s *Service) Routes(r chi.Router) {
	r.Get("/probes", s.srv.Require(auth.PermProbesRead, s.handleListProbes))
	r.Post("/probes", s.srv.Require(auth.PermProbesManage, s.handleCreateProbe))
	r.Patch("/probes/{id}", s.srv.Require(auth.PermProbesManage, s.handleUpdateProbe))
	r.Delete("/probes/{id}", s.srv.Require(auth.PermProbesManage, s.handleDeleteProbe))
	r.Post("/probes/{id}/test", s.srv.Require(auth.PermProbesManage, s.handleTestProbe))
	r.Get("/probes/{id}/results", s.srv.Require(auth.PermProbesRead, s.handleListResults))
	r.Get("/certificates", s.srv.Require(auth.PermProbesRead, s.handleListCertificates))
}

func (s *Service) writeValidationError(w http.ResponseWriter, r *http.Request, err error) {
	var ve *ValidationError
	if errors.As(err, &ve) {
		api.WriteError(w, r, http.StatusUnprocessableEntity, "validation_failed", ve.Message)
		return
	}
	s.log.Error("probe validation unexpected error", "error", err)
	api.WriteError(w, r, http.StatusUnprocessableEntity, "validation_failed", "请求参数校验失败")
}

func decodeProbeRequest(r *http.Request, dst any) error {
	if err := api.DecodeJSON(r, dst); err != nil {
		return verr("请求格式错误: %v", err)
	}
	return nil
}

func (s *Service) handleListProbes(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	typeFilter := strings.ToLower(strings.TrimSpace(q.Get("type")))
	if typeFilter != "" && !validProbeType(typeFilter) {
		api.WriteError(w, r, http.StatusUnprocessableEntity, "validation_failed", "type 参数必须为 http、tcp 或 tls")
		return
	}
	enabled, err := ParseEnabledFilter(q.Get("enabled"))
	if err != nil {
		s.writeValidationError(w, r, err)
		return
	}
	search := strings.TrimSpace(q.Get("q"))
	if utf8.RuneCountInString(search) > 128 {
		api.WriteError(w, r, http.StatusUnprocessableEntity, "validation_failed", "q 参数过长")
		return
	}
	items, err := s.listProbes(r.Context(), ProbeFilter{Type: typeFilter, Enabled: enabled, Q: search})
	if err != nil {
		s.log.Error("list probes failed", "error", err)
		api.WriteError(w, r, http.StatusInternalServerError, "internal_error", "探针列表查询失败")
		return
	}
	api.WriteJSON(w, http.StatusOK, map[string]any{"items": items})
}

func (s *Service) handleCreateProbe(w http.ResponseWriter, r *http.Request) {
	principal, _ := auth.FromContext(r.Context())
	var req struct {
		Name            string          `json:"name"`
		Type            string          `json:"type"`
		Target          string          `json:"target"`
		IntervalSeconds int             `json:"interval_seconds"`
		TimeoutSeconds  int             `json:"timeout_seconds"`
		Config          json.RawMessage `json:"config"`
		Enabled         *bool           `json:"enabled"`
	}
	if err := decodeProbeRequest(r, &req); err != nil {
		s.writeValidationError(w, r, err)
		return
	}
	name, err := ValidateName(req.Name)
	if err != nil {
		s.writeValidationError(w, r, err)
		return
	}
	probeType, err := NormalizeType(req.Type)
	if err != nil {
		s.writeValidationError(w, r, err)
		return
	}
	interval, err := NormalizeInterval(req.IntervalSeconds)
	if err != nil {
		s.writeValidationError(w, r, err)
		return
	}
	timeout, err := NormalizeTimeout(req.TimeoutSeconds)
	if err != nil {
		s.writeValidationError(w, r, err)
		return
	}
	resolved, err := ValidateProbeTarget(r.Context(), probeType, req.Target, s.allowed)
	if err != nil {
		s.writeValidationError(w, r, err)
		return
	}
	_, configRaw, err := ParseProbeConfig(probeType, req.Config)
	if err != nil {
		s.writeValidationError(w, r, err)
		return
	}
	enabled := true
	if req.Enabled != nil {
		enabled = *req.Enabled
	}
	p := Probe{
		ID:              ids.New("probe"),
		Name:            name,
		Type:            probeType,
		Target:          resolved.Canonical,
		IntervalSeconds: interval,
		TimeoutSeconds:  timeout,
		ConfigRaw:       configRaw,
		Enabled:         enabled,
	}
	err = s.srv.Store.InTx(r.Context(), func(tx pgx.Tx) error {
		created, err := insertProbeTx(r.Context(), tx, p, principal.UserID)
		if err != nil {
			return err
		}
		p.CreatedAt, p.UpdatedAt = created.CreatedAt, created.UpdatedAt
		ev := audit.FromPrincipal(principal, "PROBE_CREATED", "probe", p.ID, "")
		ev.Params = map[string]any{
			"name": p.Name, "type": p.Type, "target": p.Target,
			"interval_seconds": p.IntervalSeconds, "timeout_seconds": p.TimeoutSeconds,
			"enabled": p.Enabled, "config": p.ConfigRaw,
		}
		return audit.Insert(r.Context(), tx, ev)
	})
	if err != nil {
		s.log.Error("create probe failed", "error", err)
		api.WriteError(w, r, http.StatusInternalServerError, "internal_error", "探针创建失败")
		return
	}
	item, err := s.getProbeItem(r.Context(), p.ID)
	if err != nil {
		s.log.Warn("reload created probe failed", "probe_id", p.ID, "error", err)
		item = &ProbeListItem{Probe: p}
	}
	api.WriteJSON(w, http.StatusCreated, item)
}

func (s *Service) handleUpdateProbe(w http.ResponseWriter, r *http.Request) {
	principal, _ := auth.FromContext(r.Context())
	id := chi.URLParam(r, "id")
	var req struct {
		Name            *string          `json:"name"`
		Type            *string          `json:"type"`
		Target          *string          `json:"target"`
		IntervalSeconds *int             `json:"interval_seconds"`
		TimeoutSeconds  *int             `json:"timeout_seconds"`
		Config          *json.RawMessage `json:"config"`
		Enabled         *bool            `json:"enabled"`
	}
	if err := decodeProbeRequest(r, &req); err != nil {
		s.writeValidationError(w, r, err)
		return
	}
	if req.Name == nil && req.Type == nil && req.Target == nil && req.IntervalSeconds == nil &&
		req.TimeoutSeconds == nil && req.Config == nil && req.Enabled == nil {
		api.WriteError(w, r, http.StatusUnprocessableEntity, "validation_failed", "没有需要更新的字段")
		return
	}
	existing, err := s.getProbe(r.Context(), id)
	if errors.Is(err, pgx.ErrNoRows) {
		api.WriteError(w, r, http.StatusNotFound, "not_found", "探针不存在")
		return
	}
	if err != nil {
		s.log.Error("load probe for update failed", "error", err)
		api.WriteError(w, r, http.StatusInternalServerError, "internal_error", "探针查询失败")
		return
	}
	merged := existing
	changed := make([]string, 0, 8)
	if req.Name != nil {
		name, verr := ValidateName(*req.Name)
		if verr != nil {
			s.writeValidationError(w, r, verr)
			return
		}
		merged.Name = name
		changed = append(changed, "name")
	}
	if req.Type != nil {
		t, verr := NormalizeType(*req.Type)
		if verr != nil {
			s.writeValidationError(w, r, verr)
			return
		}
		merged.Type = t
		changed = append(changed, "type")
	}
	if req.Target != nil {
		merged.Target = strings.TrimSpace(*req.Target)
		changed = append(changed, "target")
	}
	if req.IntervalSeconds != nil {
		if verr := ValidateIntervalStrict(*req.IntervalSeconds); verr != nil {
			s.writeValidationError(w, r, verr)
			return
		}
		merged.IntervalSeconds = *req.IntervalSeconds
		changed = append(changed, "interval_seconds")
	}
	if req.TimeoutSeconds != nil {
		if verr := ValidateTimeoutStrict(*req.TimeoutSeconds); verr != nil {
			s.writeValidationError(w, r, verr)
			return
		}
		merged.TimeoutSeconds = *req.TimeoutSeconds
		changed = append(changed, "timeout_seconds")
	}
	if req.Config != nil {
		merged.ConfigRaw = *req.Config
		changed = append(changed, "config")
	}
	if req.Enabled != nil {
		merged.Enabled = *req.Enabled
		changed = append(changed, "enabled")
	}
	// Re-validate target and config against the merged probe definition.
	resolved, err := ValidateProbeTarget(r.Context(), merged.Type, merged.Target, s.allowed)
	if err != nil {
		s.writeValidationError(w, r, err)
		return
	}
	merged.Target = resolved.Canonical
	_, configRaw, err := ParseProbeConfig(merged.Type, merged.ConfigRaw)
	if err != nil {
		s.writeValidationError(w, r, err)
		return
	}
	merged.ConfigRaw = configRaw

	err = s.srv.Store.InTx(r.Context(), func(tx pgx.Tx) error {
		ct, err := tx.Exec(r.Context(), `UPDATE config.probes
			SET name=$2, type=$3, target=$4, interval_seconds=$5, timeout_seconds=$6,
			    config_json=$7::jsonb, enabled=$8, updated_at=now()
			WHERE id=$1`,
			merged.ID, merged.Name, merged.Type, merged.Target, merged.IntervalSeconds, merged.TimeoutSeconds,
			string(merged.ConfigRaw), merged.Enabled)
		if err != nil {
			return err
		}
		if ct.RowsAffected() == 0 {
			return pgx.ErrNoRows
		}
		ev := audit.FromPrincipal(principal, "PROBE_UPDATED", "probe", merged.ID, "")
		ev.Params = map[string]any{
			"fields": changed, "name": merged.Name, "type": merged.Type, "target": merged.Target,
			"interval_seconds": merged.IntervalSeconds, "timeout_seconds": merged.TimeoutSeconds,
			"enabled": merged.Enabled, "config": merged.ConfigRaw,
		}
		return audit.Insert(r.Context(), tx, ev)
	})
	if errors.Is(err, pgx.ErrNoRows) {
		api.WriteError(w, r, http.StatusNotFound, "not_found", "探针不存在")
		return
	}
	if err != nil {
		s.log.Error("update probe failed", "error", err)
		api.WriteError(w, r, http.StatusInternalServerError, "internal_error", "探针更新失败")
		return
	}
	item, err := s.getProbeItem(r.Context(), merged.ID)
	if err != nil {
		s.log.Warn("reload updated probe failed", "probe_id", merged.ID, "error", err)
		item = &ProbeListItem{Probe: merged}
	}
	api.WriteJSON(w, http.StatusOK, item)
}

func (s *Service) handleDeleteProbe(w http.ResponseWriter, r *http.Request) {
	principal, _ := auth.FromContext(r.Context())
	id := chi.URLParam(r, "id")
	err := s.srv.Store.InTx(r.Context(), func(tx pgx.Tx) error {
		ct, err := tx.Exec(r.Context(), `DELETE FROM config.probes WHERE id=$1`, id)
		if err != nil {
			return err
		}
		if ct.RowsAffected() == 0 {
			return pgx.ErrNoRows
		}
		ev := audit.FromPrincipal(principal, "PROBE_DELETED", "probe", id, "")
		return audit.Insert(r.Context(), tx, ev)
	})
	if errors.Is(err, pgx.ErrNoRows) {
		api.WriteError(w, r, http.StatusNotFound, "not_found", "探针不存在")
		return
	}
	if err != nil {
		s.log.Error("delete probe failed", "error", err)
		api.WriteError(w, r, http.StatusInternalServerError, "internal_error", "探针删除失败")
		return
	}
	api.WriteJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *Service) handleTestProbe(w http.ResponseWriter, r *http.Request) {
	principal, _ := auth.FromContext(r.Context())
	id := chi.URLParam(r, "id")
	p, err := s.getProbe(r.Context(), id)
	if errors.Is(err, pgx.ErrNoRows) {
		api.WriteError(w, r, http.StatusNotFound, "not_found", "探针不存在")
		return
	}
	if err != nil {
		s.log.Error("load probe for test failed", "error", err)
		api.WriteError(w, r, http.StatusInternalServerError, "internal_error", "探针查询失败")
		return
	}
	res := s.Execute(r.Context(), p)
	err = s.srv.Store.InTx(r.Context(), func(tx pgx.Tx) error {
		if err := insertResultTx(r.Context(), tx, p.ID, res); err != nil {
			return err
		}
		ev := audit.FromPrincipal(principal, "PROBE_TESTED", "probe", p.ID, "")
		ev.Params = map[string]any{
			"success": res.Success, "latency_ms": res.LatencyMS,
			"status_code": res.StatusCode, "message": res.Message,
		}
		return audit.Insert(r.Context(), tx, ev)
	})
	if err != nil {
		s.log.Error("save probe test result failed", "probe_id", p.ID, "error", err)
		api.WriteError(w, r, http.StatusInternalServerError, "internal_error", "探针测试结果保存失败")
		return
	}
	resp := struct {
		Success         bool       `json:"success"`
		LatencyMS       float64    `json:"latency_ms"`
		StatusCode      *int       `json:"status_code"`
		Message         string     `json:"message"`
		CertNotAfter    *time.Time `json:"cert_not_after,omitempty"`
		CertFingerprint string     `json:"cert_fingerprint,omitempty"`
	}{
		Success:         res.Success,
		LatencyMS:       res.LatencyMS,
		StatusCode:      res.StatusCode,
		Message:         res.Message,
		CertNotAfter:    res.CertNotAfter,
		CertFingerprint: res.CertFingerprint,
	}
	api.WriteJSON(w, http.StatusOK, resp)
}

func (s *Service) handleListResults(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "id")
	if _, err := s.getProbe(r.Context(), id); errors.Is(err, pgx.ErrNoRows) {
		api.WriteError(w, r, http.StatusNotFound, "not_found", "探针不存在")
		return
	} else if err != nil {
		s.log.Error("load probe for results failed", "error", err)
		api.WriteError(w, r, http.StatusInternalServerError, "internal_error", "探针查询失败")
		return
	}
	limit := ParseLimit(r.URL.Query().Get("limit"), 20, 200)
	items, err := s.listResults(r.Context(), id, limit)
	if err != nil {
		s.log.Error("list probe results failed", "error", err)
		api.WriteError(w, r, http.StatusInternalServerError, "internal_error", "探针结果查询失败")
		return
	}
	api.WriteJSON(w, http.StatusOK, map[string]any{"items": items})
}

func (s *Service) handleListCertificates(w http.ResponseWriter, r *http.Request) {
	items, err := s.listCertificates(r.Context(), s.now().UTC())
	if err != nil {
		s.log.Error("list certificates failed", "error", err)
		api.WriteError(w, r, http.StatusInternalServerError, "internal_error", "证书列表查询失败")
		return
	}
	api.WriteJSON(w, http.StatusOK, map[string]any{"items": items})
}
