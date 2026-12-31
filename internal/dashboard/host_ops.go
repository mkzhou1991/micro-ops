package dashboard

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/jackc/pgx/v5"
	"github.com/mkzhou1991/micro-ops/internal/agentproxy"
	"github.com/mkzhou1991/micro-ops/internal/api"
	"github.com/mkzhou1991/micro-ops/internal/auth"
)

const helperCommandTimeout = 10 * time.Second

var (
	logUnitRE        = regexp.MustCompile(`^[A-Za-z0-9_.@-]{1,128}$`)
	logContainerIDRE = regexp.MustCompile(`^[a-f0-9]{12,64}$`)
)

type hostTarget struct {
	ID                string
	Name              string
	Status            string
	CapabilityEnabled bool
}

// loadHostTarget resolves a host inside the principal's scope together with
// one capability flag. A missing capability row defaults to enabled, matching
// the enrollment defaults; only an explicit false disables access.
func (h *handler) loadHostTarget(ctx context.Context, p *auth.Principal, hostID, capability string) (*hostTarget, error) {
	sc := newHostScope(p, "", "")
	a := &argList{}
	idArg := a.add(hostID)
	capArg := a.add(capability)
	where := []string{"h.id = " + idArg}
	where = append(where, sc.hostWhere("h", a)...)
	query := fmt.Sprintf(`SELECT h.id, h.name, h.status,
		COALESCE((SELECT c.enabled FROM config.host_capabilities c
			WHERE c.host_id = h.id AND c.capability = %s), true)
		FROM config.hosts h WHERE %s`, capArg, strings.Join(where, " AND "))
	var t hostTarget
	if err := h.s.Store.Pool.QueryRow(ctx, query, a.args...).Scan(&t.ID, &t.Name, &t.Status, &t.CapabilityEnabled); err != nil {
		return nil, err
	}
	return &t, nil
}

func (h *handler) handleHostLookupError(w http.ResponseWriter, r *http.Request, err error) {
	if errors.Is(err, pgx.ErrNoRows) {
		api.WriteError(w, r, http.StatusNotFound, "not_found", "主机不存在或不在当前账号范围内")
		return
	}
	h.warn("load host target failed", "error", err)
	h.internalError(w, r, "主机查询失败")
}

// writeHelperError maps agent-proxy failures to the documented API error
// codes. Helper-reported error codes are preserved and returned as 503.
func writeHelperError(w http.ResponseWriter, r *http.Request, err error) {
	var remote *agentproxy.RemoteError
	switch {
	case errors.As(err, &remote):
		code := strings.TrimSpace(remote.Code)
		if code == "" {
			code = "helper_unavailable"
		}
		msg := strings.TrimSpace(remote.Message)
		if msg == "" {
			msg = "主机 helper 执行失败"
		}
		api.WriteError(w, r, http.StatusServiceUnavailable, code, msg)
	case errors.Is(err, agentproxy.ErrHostOffline), errors.Is(err, agentproxy.ErrHostPending):
		api.WriteError(w, r, http.StatusConflict, "host_offline", "主机当前离线，无法实时读取")
	case errors.Is(err, context.DeadlineExceeded):
		api.WriteError(w, r, http.StatusServiceUnavailable, "helper_timeout", "主机 helper 响应超时")
	default:
		api.WriteError(w, r, http.StatusServiceUnavailable, "helper_unavailable", "无法连接主机 helper")
	}
}

func (h *handler) handleHostServices(w http.ResponseWriter, r *http.Request) {
	h.handleHelperList(w, r, "service.read", "services.list", "services")
}

func (h *handler) handleHostContainers(w http.ResponseWriter, r *http.Request) {
	h.handleHelperList(w, r, "container.read", "containers.list", "containers")
}

func (h *handler) handleHelperList(w http.ResponseWriter, r *http.Request, capability, kind, field string) {
	p, ok := auth.FromContext(r.Context())
	if !ok {
		api.WriteError(w, r, http.StatusUnauthorized, "auth.required", "请先登录")
		return
	}
	id := chi.URLParam(r, "id")
	if !validHostID(id) {
		api.WriteError(w, r, http.StatusUnprocessableEntity, "validation_failed", "主机 ID 非法")
		return
	}
	target, err := h.loadHostTarget(r.Context(), p, id, capability)
	if err != nil {
		h.handleHostLookupError(w, r, err)
		return
	}
	if !target.CapabilityEnabled {
		api.WriteError(w, r, http.StatusForbidden, "capability_disabled", "主机未启用该能力: "+capability)
		return
	}
	if target.Status != "online" {
		api.WriteError(w, r, http.StatusConflict, "host_offline", "主机当前离线，无法实时读取")
		return
	}
	if h.s.Proxy == nil {
		api.WriteError(w, r, http.StatusServiceUnavailable, "helper_unavailable", "主机 helper 不可用")
		return
	}
	raw, err := h.s.Proxy.Command(r.Context(), id, kind, map[string]any{}, helperCommandTimeout)
	if err != nil {
		h.warn("host helper command failed", "host_id", id, "kind", kind, "error", err)
		writeHelperError(w, r, err)
		return
	}
	var payload map[string]json.RawMessage
	if err := json.Unmarshal(raw, &payload); err != nil || payload == nil {
		h.warn("host helper returned invalid payload", "host_id", id, "kind", kind)
		api.WriteError(w, r, http.StatusServiceUnavailable, "helper_unavailable", "主机 helper 返回数据格式异常")
		return
	}
	available := false
	if v, ok := payload["available"]; ok {
		_ = json.Unmarshal(v, &available)
	}
	message := ""
	if v, ok := payload["message"]; ok {
		_ = json.Unmarshal(v, &message)
	}
	items := make([]any, 0)
	if v, ok := payload[field]; ok && len(v) > 0 && string(v) != "null" {
		var parsed []any
		if err := json.Unmarshal(v, &parsed); err == nil && parsed != nil {
			items = parsed
		}
	}
	api.WriteJSON(w, http.StatusOK, map[string]any{
		"available": available,
		field:       items,
		"message":   message,
	})
}

type logQuery struct {
	Source      string
	Unit        string
	ContainerID string
	Lines       int
}

func parseLogQuery(source, unit, containerID, linesRaw string) (logQuery, error) {
	source = strings.TrimSpace(source)
	if source == "" {
		source = "system"
	}
	switch source {
	case "service", "container", "system":
	default:
		return logQuery{}, errors.New("source 参数非法，可选 service / container / system")
	}
	unit = strings.TrimSpace(unit)
	containerID = strings.TrimSpace(containerID)
	if unit != "" && !logUnitRE.MatchString(unit) {
		return logQuery{}, errors.New("unit 参数非法")
	}
	if containerID != "" && !logContainerIDRE.MatchString(containerID) {
		return logQuery{}, errors.New("container_id 参数非法")
	}
	if source == "container" && containerID == "" {
		return logQuery{}, errors.New("source=container 时必须提供 container_id")
	}
	lines := 100
	if v := strings.TrimSpace(linesRaw); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 1 || n > 500 {
			return logQuery{}, errors.New("lines 必须为 1-500 的整数")
		}
		lines = n
	}
	return logQuery{Source: source, Unit: unit, ContainerID: containerID, Lines: lines}, nil
}

func (q logQuery) helperArgs() map[string]any {
	return map[string]any{
		"source":       q.Source,
		"unit":         q.Unit,
		"container_id": q.ContainerID,
		"lines":        q.Lines,
	}
}

func (h *handler) handleHostLogs(w http.ResponseWriter, r *http.Request) {
	p, ok := auth.FromContext(r.Context())
	if !ok {
		api.WriteError(w, r, http.StatusUnauthorized, "auth.required", "请先登录")
		return
	}
	id := chi.URLParam(r, "id")
	if !validHostID(id) {
		api.WriteError(w, r, http.StatusUnprocessableEntity, "validation_failed", "主机 ID 非法")
		return
	}
	target, err := h.loadHostTarget(r.Context(), p, id, "logs.read")
	if err != nil {
		h.handleHostLookupError(w, r, err)
		return
	}
	if !target.CapabilityEnabled {
		api.WriteError(w, r, http.StatusForbidden, "capability_disabled", "主机未启用该能力: logs.read")
		return
	}
	if target.Status != "online" {
		// Logs are fetched live; there is no cached fallback.
		api.WriteError(w, r, http.StatusConflict, "host_offline", "主机当前离线，无法实时读取日志")
		return
	}
	q := r.URL.Query()
	lq, err := parseLogQuery(q.Get("source"), q.Get("unit"), q.Get("container_id"), q.Get("lines"))
	if err != nil {
		api.WriteError(w, r, http.StatusUnprocessableEntity, "validation_failed", err.Error())
		return
	}
	if h.s.Proxy == nil {
		api.WriteError(w, r, http.StatusServiceUnavailable, "helper_unavailable", "主机 helper 不可用")
		return
	}
	raw, err := h.s.Proxy.Command(r.Context(), id, "logs.tail", lq.helperArgs(), helperCommandTimeout)
	if err != nil {
		h.warn("host logs command failed", "host_id", id, "error", err)
		writeHelperError(w, r, err)
		return
	}
	var data struct {
		Text      string `json:"text"`
		Truncated bool   `json:"truncated"`
	}
	if err := json.Unmarshal(raw, &data); err != nil {
		h.warn("host helper returned invalid logs payload", "host_id", id)
		api.WriteError(w, r, http.StatusServiceUnavailable, "helper_unavailable", "主机 helper 返回数据格式异常")
		return
	}
	// Log text is untrusted data: it is returned verbatim (both as raw text and
	// as a line array, matching the Web UI contract) and is never written to
	// the audit log.
	lines := splitLogLines(data.Text)
	api.WriteJSON(w, http.StatusOK, map[string]any{
		"text":         data.Text,
		"lines":        lines,
		"line_count":   len(lines),
		"source":       lq.Source,
		"unit":         lq.Unit,
		"container_id": lq.ContainerID,
		"available":    true,
		"truncated":    data.Truncated,
	})
}

// splitLogLines turns raw helper log output into displayable, non-empty lines.
func splitLogLines(text string) []string {
	text = strings.ReplaceAll(text, "\r\n", "\n")
	out := make([]string, 0)
	for _, line := range strings.Split(text, "\n") {
		line = strings.TrimRight(line, "\r")
		if strings.TrimSpace(line) == "" {
			continue
		}
		out = append(out, line)
	}
	return out
}
