package alerts

import (
	"bytes"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/jackc/pgx/v5"
	"github.com/mkzhou1991/micro-ops/internal/api"
	"github.com/mkzhou1991/micro-ops/internal/audit"
)

type channelRow struct {
	ID            string
	Name          string
	Type          string
	ConfigEnc     string
	Enabled       bool
	CreatedBy     *string
	CreatedAt     time.Time
	LastTestAt    *time.Time
	LastTestError string
}

const channelColumns = `id, name, type, config_enc, enabled, created_by, created_at, last_test_at, last_test_error`

func scanChannel(scanner interface{ Scan(dest ...any) error }) (channelRow, error) {
	var c channelRow
	err := scanner.Scan(&c.ID, &c.Name, &c.Type, &c.ConfigEnc, &c.Enabled,
		&c.CreatedBy, &c.CreatedAt, &c.LastTestAt, &c.LastTestError)
	return c, err
}

// channelJSON never returns config_enc or any plaintext secret. A decrypt or
// config failure is logged server-side and surfaced as an opaque mask.
func (e *Engine) channelJSON(c channelRow) map[string]any {
	mask := map[string]any{"type": c.Type, "config_error": true}
	if raw, err := decryptChannelConfig(e.s.Key, c.ID, c.ConfigEnc); err != nil {
		e.log.Warn("notification channel config unavailable", "channel_id", c.ID, "error", "decrypt_failed")
	} else if m, err := channelConfigMask(c.Type, raw); err != nil {
		e.log.Warn("notification channel config invalid", "channel_id", c.ID, "error", "invalid_config")
	} else {
		mask = m
	}
	return map[string]any{
		"id": c.ID, "name": c.Name, "type": c.Type, "enabled": c.Enabled,
		"config_masked": mask, "created_at": c.CreatedAt,
		"last_test_at": c.LastTestAt, "last_test_error": c.LastTestError,
	}
}

func (e *Engine) handleListChannels(w http.ResponseWriter, r *http.Request) {
	rows, err := e.s.Store.Pool.Query(r.Context(),
		`SELECT `+channelColumns+` FROM config.notification_channels ORDER BY created_at ASC, id ASC`)
	if err != nil {
		e.internalError(w, r, "通知渠道查询失败", err)
		return
	}
	defer rows.Close()
	items := make([]map[string]any, 0)
	for rows.Next() {
		c, err := scanChannel(rows)
		if err != nil {
			e.internalError(w, r, "通知渠道查询失败", err)
			return
		}
		items = append(items, e.channelJSON(c))
	}
	if err := rows.Err(); err != nil {
		e.internalError(w, r, "通知渠道查询失败", err)
		return
	}
	api.WriteJSON(w, http.StatusOK, map[string]any{"items": items})
}

var validChannelTypes = map[string]bool{
	channelTypeWebhook: true, channelTypeFeishu: true, channelTypeSMTP: true,
}

func (e *Engine) handleCreateChannel(w http.ResponseWriter, r *http.Request) {
	p := principalOf(r)
	var req struct {
		Name    string          `json:"name"`
		Type    string          `json:"type"`
		Config  json.RawMessage `json:"config"`
		Enabled *bool           `json:"enabled"`
	}
	if err := api.DecodeJSON(r, &req); err != nil {
		api.WriteError(w, r, http.StatusUnprocessableEntity, "validation_failed", "请求格式错误")
		return
	}
	req.Name = strings.TrimSpace(req.Name)
	req.Type = strings.TrimSpace(req.Type)
	if req.Name == "" || len(req.Name) > 128 {
		api.WriteError(w, r, http.StatusUnprocessableEntity, "validation_failed", "name 不能为空且长度不超过 128")
		return
	}
	if !validChannelTypes[req.Type] {
		api.WriteError(w, r, http.StatusUnprocessableEntity, "validation_failed", "type 必须为 webhook、feishu 或 smtp")
		return
	}
	_, plain, err := normalizeChannelConfig(req.Type, req.Config)
	if err != nil {
		api.WriteError(w, r, http.StatusUnprocessableEntity, "validation_failed", err.Error())
		return
	}
	id := newID("ch")
	enc, err := encryptChannelConfig(e.s.Key, id, plain)
	if err != nil {
		e.internalError(w, r, "通知渠道配置加密失败", err)
		return
	}
	enabled := true
	if req.Enabled != nil {
		enabled = *req.Enabled
	}
	now := time.Now().UTC()
	actor := principalName(p)
	err = e.s.Store.InTx(r.Context(), func(tx pgx.Tx) error {
		if _, err := tx.Exec(r.Context(), `INSERT INTO config.notification_channels
			(id, name, type, config_enc, enabled, created_by, created_at)
			VALUES ($1,$2,$3,$4,$5,$6,$7)`,
			id, req.Name, req.Type, enc, enabled, actor, now); err != nil {
			return err
		}
		return auditTx(r.Context(), tx, p, "NOTIFICATION_CHANNEL_CREATED", "notification_channel", id, "", map[string]any{
			"channel_id": id, "name": req.Name, "type": req.Type, "enabled": enabled,
		})
	})
	if err != nil {
		e.writeError(w, r, err)
		return
	}
	row := channelRow{ID: id, Name: req.Name, Type: req.Type, ConfigEnc: enc, Enabled: enabled,
		CreatedBy: &actor, CreatedAt: now}
	api.WriteJSON(w, http.StatusCreated, e.channelJSON(row))
}

func (e *Engine) handleUpdateChannel(w http.ResponseWriter, r *http.Request) {
	p := principalOf(r)
	id := chi.URLParam(r, "id")
	var req struct {
		Name    *string         `json:"name"`
		Type    *string         `json:"type"`
		Config  json.RawMessage `json:"config"`
		Enabled *bool           `json:"enabled"`
	}
	if err := api.DecodeJSON(r, &req); err != nil {
		api.WriteError(w, r, http.StatusUnprocessableEntity, "validation_failed", "请求格式错误")
		return
	}
	hasConfig := len(bytes.TrimSpace(req.Config)) > 0
	if req.Name == nil && req.Type == nil && req.Enabled == nil && !hasConfig {
		api.WriteError(w, r, http.StatusUnprocessableEntity, "validation_failed", "没有需要更新的字段")
		return
	}
	var updated channelRow
	err := e.s.Store.InTx(r.Context(), func(tx pgx.Tx) error {
		cur, err := scanChannel(tx.QueryRow(r.Context(),
			`SELECT `+channelColumns+` FROM config.notification_channels WHERE id=$1 FOR UPDATE`, id))
		if errors.Is(err, pgx.ErrNoRows) {
			return newAPIError(http.StatusNotFound, "not_found", "通知渠道不存在")
		}
		if err != nil {
			return err
		}
		next := cur
		if req.Name != nil {
			next.Name = strings.TrimSpace(*req.Name)
			if next.Name == "" || len(next.Name) > 128 {
				return validationError("name 不能为空且长度不超过 128")
			}
		}
		if req.Type != nil {
			next.Type = strings.TrimSpace(*req.Type)
			if !validChannelTypes[next.Type] {
				return validationError("type 必须为 webhook、feishu 或 smtp")
			}
		}
		if req.Enabled != nil {
			next.Enabled = *req.Enabled
		}
		if next.Type != cur.Type && !hasConfig {
			return validationError("修改渠道类型时必须同时提供 config")
		}
		if hasConfig {
			_, plain, err := normalizeChannelConfig(next.Type, req.Config)
			if err != nil {
				return validationError("%s", err.Error())
			}
			enc, err := encryptChannelConfig(e.s.Key, id, plain)
			if err != nil {
				return err
			}
			next.ConfigEnc = enc
		}
		if _, err := tx.Exec(r.Context(), `UPDATE config.notification_channels
			SET name=$2, type=$3, config_enc=$4, enabled=$5 WHERE id=$1`,
			id, next.Name, next.Type, next.ConfigEnc, next.Enabled); err != nil {
			return err
		}
		if err := auditTx(r.Context(), tx, p, "NOTIFICATION_CHANNEL_UPDATED", "notification_channel", id, "", map[string]any{
			"channel_id": id, "name": next.Name, "type": next.Type, "enabled": next.Enabled,
			"config_changed": hasConfig,
		}); err != nil {
			return err
		}
		updated = next
		return nil
	})
	if err != nil {
		e.writeError(w, r, err)
		return
	}
	api.WriteJSON(w, http.StatusOK, e.channelJSON(updated))
}

func (e *Engine) handleDeleteChannel(w http.ResponseWriter, r *http.Request) {
	p := principalOf(r)
	id := chi.URLParam(r, "id")
	var name, typ string
	err := e.s.Store.InTx(r.Context(), func(tx pgx.Tx) error {
		err := tx.QueryRow(r.Context(),
			`DELETE FROM config.notification_channels WHERE id=$1 RETURNING name, type`, id).Scan(&name, &typ)
		if errors.Is(err, pgx.ErrNoRows) {
			return newAPIError(http.StatusNotFound, "not_found", "通知渠道不存在")
		}
		if err != nil {
			return err
		}
		return auditTx(r.Context(), tx, p, "NOTIFICATION_CHANNEL_DELETED", "notification_channel", id, "", map[string]any{
			"channel_id": id, "name": name, "type": typ,
		})
	})
	if err != nil {
		e.writeError(w, r, err)
		return
	}
	api.WriteJSON(w, http.StatusOK, map[string]any{"ok": true, "id": id})
}

func (e *Engine) handleTestChannel(w http.ResponseWriter, r *http.Request) {
	p := principalOf(r)
	id := chi.URLParam(r, "id")
	ch, err := scanChannel(e.s.Store.Pool.QueryRow(r.Context(),
		`SELECT `+channelColumns+` FROM config.notification_channels WHERE id=$1`, id))
	if errors.Is(err, pgx.ErrNoRows) {
		api.WriteError(w, r, http.StatusNotFound, "not_found", "通知渠道不存在")
		return
	}
	if err != nil {
		e.internalError(w, r, "通知渠道查询失败", err)
		return
	}
	now := time.Now().UTC()
	payload, err := buildDeliveryPayload(eventTest, map[string]any{}, now)
	if err != nil {
		e.internalError(w, r, "测试消息构造失败", err)
		return
	}
	// Testing is allowed even while the channel is disabled so operators can
	// validate credentials before enabling it. It never creates an alert or a
	// notification_deliveries row.
	sendErr := sendChannel(r.Context(), e.allowed, e.s.Key, &channelForSend{
		ID: ch.ID, Name: ch.Name, Type: ch.Type, Enabled: true, ConfigEnc: ch.ConfigEnc,
	}, payload)
	errText := ""
	result := "success"
	resultCode := ""
	if sendErr != nil {
		result = "failure"
		resultCode = "notification_test_failed"
		errText = truncateString(sanitizeSingleLine(sendErr.Error()), 512)
	}
	err = e.s.Store.InTx(r.Context(), func(tx pgx.Tx) error {
		if _, err := tx.Exec(r.Context(),
			`UPDATE config.notification_channels SET last_test_at=$2, last_test_error=$3 WHERE id=$1`,
			id, now, errText); err != nil {
			return err
		}
		ev := audit.FromPrincipal(p, "NOTIFICATION_CHANNEL_TESTED", "notification_channel", id, "")
		ev.Result, ev.ResultCode = result, resultCode
		ev.Params = map[string]any{
			"channel_id": id, "name": ch.Name, "type": ch.Type, "test_result": result,
		}
		return audit.Insert(r.Context(), tx, ev)
	})
	if err != nil {
		// Audit failure rolls back the test bookkeeping and blocks the response.
		e.internalError(w, r, "测试结果审计写入失败", err)
		return
	}
	if sendErr != nil {
		api.WriteError(w, r, http.StatusBadGateway, "notification_test_failed", "测试消息发送失败："+errText)
		return
	}
	api.WriteJSON(w, http.StatusOK, map[string]any{"ok": true, "last_test_at": now})
}

func (e *Engine) handleListDeliveries(w http.ResponseWriter, r *http.Request) {
	limit := clampInt(queryIntDefault(r.URL.Query().Get("limit"), 50), 1, 200)
	rows, err := e.s.Store.Pool.Query(r.Context(), `
		SELECT d.id, d.channel_id, COALESCE(c.name, ''), d.alert_id, COALESCE(d.event_type, ''),
			d.status, d.attempts, d.last_error, d.created_at, d.updated_at, d.next_attempt_at, d.sent_at
		FROM config.notification_deliveries d
		LEFT JOIN config.notification_channels c ON c.id = d.channel_id
		ORDER BY d.created_at DESC, d.id DESC
		LIMIT $1`, limit)
	if err != nil {
		e.internalError(w, r, "通知投递记录查询失败", err)
		return
	}
	defer rows.Close()
	items := make([]map[string]any, 0)
	for rows.Next() {
		var id, channelID, channelName, eventType, status, lastError string
		var alertID *string
		var attempts int
		var createdAt, updatedAt, nextAttemptAt time.Time
		var sentAt *time.Time
		if err := rows.Scan(&id, &channelID, &channelName, &alertID, &eventType,
			&status, &attempts, &lastError, &createdAt, &updatedAt, &nextAttemptAt, &sentAt); err != nil {
			e.internalError(w, r, "通知投递记录查询失败", err)
			return
		}
		var alertArg any
		if alertID != nil {
			alertArg = *alertID
		}
		items = append(items, map[string]any{
			"id": id, "channel_id": channelID, "channel_name": channelName,
			"alert_id": alertArg, "event_type": eventType, "status": status,
			"attempts": attempts, "last_error": lastError,
			"created_at": createdAt, "updated_at": updatedAt,
			"next_attempt_at": nextAttemptAt, "sent_at": sentAt,
		})
	}
	if err := rows.Err(); err != nil {
		e.internalError(w, r, "通知投递记录查询失败", err)
		return
	}
	api.WriteJSON(w, http.StatusOK, map[string]any{"items": items})
}
