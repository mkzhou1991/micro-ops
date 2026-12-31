package ai

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"regexp"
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

type conversationRow struct {
	ID, UserID, Title, ContextType, ContextRef, Model string
	CreatedAt, UpdatedAt                              time.Time
	DeletedAt                                         *time.Time
}

type ConversationView struct {
	ID          string    `json:"id"`
	Title       string    `json:"title"`
	ContextType string    `json:"context_type"`
	ContextRef  string    `json:"context_ref"`
	Model       string    `json:"model"`
	CreatedAt   time.Time `json:"created_at"`
	UpdatedAt   time.Time `json:"updated_at"`
}

type ToolCallView struct {
	ID               string    `json:"id"`
	ToolName         string    `json:"tool_name"`
	ArgsJSONRedacted any       `json:"args_json_redacted"`
	ResultMetaJSON   any       `json:"result_meta_json"`
	DurationMS       int64     `json:"duration_ms"`
	Truncated        bool      `json:"truncated"`
	CreatedAt        time.Time `json:"created_at"`
}

type MessageView struct {
	ID        string         `json:"id"`
	Seq       int            `json:"seq"`
	Role      string         `json:"role"`
	Content   string         `json:"content"`
	Citations []Citation     `json:"citations"`
	ToolCalls []ToolCallView `json:"tool_calls"`
	TokenIn   int            `json:"token_in"`
	TokenOut  int            `json:"token_out"`
	CostEst   float64        `json:"cost_est"`
	ErrorCode string         `json:"error_code"`
	CreatedAt time.Time      `json:"created_at"`
}

var contextTypeRE = regexp.MustCompile(`^[A-Za-z0-9_.:-]{1,32}$`)

func titleAAD(id string) string          { return "ai.conversations.title:" + id }
func messageContentAAD(id string) string { return "ai.messages.content_enc:" + id }

func (a *AIServer) decryptTitle(id, stored string) string {
	if stored == "" {
		return "加密会话"
	}
	raw, err := secure.Decrypt(a.srv.Key, stored, titleAAD(id))
	if err != nil {
		return "加密会话"
	}
	if string(raw) == "" {
		return "新会话"
	}
	return string(raw)
}

func conversationView(conv conversationRow, title string) ConversationView {
	return ConversationView{
		ID: conv.ID, Title: title, ContextType: conv.ContextType, ContextRef: conv.ContextRef,
		Model: conv.Model, CreatedAt: conv.CreatedAt, UpdatedAt: conv.UpdatedAt,
	}
}

func loadConversationByID(ctx context.Context, a *AIServer, id string) (*conversationRow, error) {
	var c conversationRow
	err := a.srv.Store.Pool.QueryRow(ctx, `SELECT id, user_id, title, context_type, context_ref, model,
		created_at, updated_at, deleted_at FROM ai.conversations WHERE id=$1 AND deleted_at IS NULL`, id).
		Scan(&c.ID, &c.UserID, &c.Title, &c.ContextType, &c.ContextRef, &c.Model, &c.CreatedAt, &c.UpdatedAt, &c.DeletedAt)
	if err != nil {
		return nil, err
	}
	return &c, nil
}

func (a *AIServer) handleListConversations(w http.ResponseWriter, r *http.Request) {
	p, _ := auth.FromContext(r.Context())
	all := p != nil && p.Role == "admin" && (r.URL.Query().Get("all") == "1" || strings.EqualFold(r.URL.Query().Get("all"), "true"))
	args := []any{}
	where := "deleted_at IS NULL"
	if !all {
		where += " AND user_id=$1"
		args = append(args, p.UserID)
	}
	rows, err := a.srv.Store.Pool.Query(r.Context(), `SELECT id, user_id, title, context_type, context_ref, model,
		created_at, updated_at FROM ai.conversations WHERE `+where+`
		ORDER BY updated_at DESC, id DESC LIMIT 200`, args...)
	if err != nil {
		a.srv.Log.Error("list ai conversations failed", "error", err)
		api.WriteError(w, r, http.StatusInternalServerError, "internal_error", "会话列表查询失败")
		return
	}
	defer rows.Close()
	items := make([]ConversationView, 0)
	for rows.Next() {
		var c conversationRow
		if err := rows.Scan(&c.ID, &c.UserID, &c.Title, &c.ContextType, &c.ContextRef, &c.Model, &c.CreatedAt, &c.UpdatedAt); err != nil {
			api.WriteError(w, r, http.StatusInternalServerError, "internal_error", "会话列表查询失败")
			return
		}
		items = append(items, conversationView(c, a.decryptTitle(c.ID, c.Title)))
	}
	if err := rows.Err(); err != nil {
		api.WriteError(w, r, http.StatusInternalServerError, "internal_error", "会话列表查询失败")
		return
	}
	api.WriteJSON(w, http.StatusOK, map[string]any{"items": items})
}

func (a *AIServer) handleCreateConversation(w http.ResponseWriter, r *http.Request) {
	p, _ := auth.FromContext(r.Context())
	var req struct {
		Title       *string `json:"title"`
		ContextType *string `json:"context_type"`
		ContextRef  *string `json:"context_ref"`
	}
	if err := api.DecodeOptionalJSON(r, &req); err != nil {
		api.WriteError(w, r, http.StatusUnprocessableEntity, "validation_failed", "请求格式错误")
		return
	}
	title := "新会话"
	if req.Title != nil && strings.TrimSpace(*req.Title) != "" {
		title = strings.TrimSpace(*req.Title)
	}
	if utf8.RuneCountInString(title) > 120 {
		api.WriteError(w, r, http.StatusUnprocessableEntity, "validation_failed", "title 不能超过 120 字符")
		return
	}
	contextType := "chat"
	if req.ContextType != nil && strings.TrimSpace(*req.ContextType) != "" {
		contextType = strings.TrimSpace(*req.ContextType)
	}
	if !contextTypeRE.MatchString(contextType) {
		api.WriteError(w, r, http.StatusUnprocessableEntity, "validation_failed", "context_type 格式非法")
		return
	}
	contextRef := ""
	if req.ContextRef != nil {
		contextRef = strings.TrimSpace(*req.ContextRef)
	}
	if utf8.RuneCountInString(contextRef) > 256 {
		api.WriteError(w, r, http.StatusUnprocessableEntity, "validation_failed", "context_ref 不能超过 256 字符")
		return
	}
	id := newID("conv")
	encTitle, err := secure.Encrypt(a.srv.Key, []byte(title), titleAAD(id))
	if err != nil {
		api.WriteError(w, r, http.StatusInternalServerError, "internal_error", "会话创建失败")
		return
	}
	var createdAt, updatedAt time.Time
	err = a.srv.Store.Pool.QueryRow(r.Context(), `INSERT INTO ai.conversations
		(id, user_id, title, context_type, context_ref, model)
		VALUES ($1,$2,$3,$4,$5,'') RETURNING created_at, updated_at`,
		id, p.UserID, encTitle, contextType, contextRef).Scan(&createdAt, &updatedAt)
	if err != nil {
		a.srv.Log.Error("create ai conversation failed", "error", err)
		api.WriteError(w, r, http.StatusInternalServerError, "internal_error", "会话创建失败")
		return
	}
	api.WriteJSON(w, http.StatusCreated, ConversationView{
		ID: id, Title: title, ContextType: contextType, ContextRef: contextRef,
		Model: "", CreatedAt: createdAt, UpdatedAt: updatedAt,
	})
}

func (a *AIServer) handleGetConversation(w http.ResponseWriter, r *http.Request) {
	p, _ := auth.FromContext(r.Context())
	id := chi.URLParam(r, "id")
	conv, err := loadConversationByID(r.Context(), a, id)
	if errors.Is(err, pgx.ErrNoRows) {
		api.WriteError(w, r, http.StatusNotFound, "not_found", "会话不存在")
		return
	}
	if err != nil {
		a.srv.Log.Error("load ai conversation failed", "error", err)
		api.WriteError(w, r, http.StatusInternalServerError, "internal_error", "会话查询失败")
		return
	}
	if p == nil || (conv.UserID != p.UserID && p.Role != "admin") {
		api.WriteError(w, r, http.StatusForbidden, "forbidden", "无权访问该会话")
		return
	}
	limit := 200
	if raw := r.URL.Query().Get("limit"); raw != "" {
		if n, err := parsePositiveInt(raw); err == nil {
			limit = n
		}
	}
	if limit < 1 {
		limit = 1
	}
	if limit > 200 {
		limit = 200
	}
	rows, err := a.srv.Store.Pool.Query(r.Context(), `SELECT id, seq, role, content_enc, citations_json,
		token_in, token_out, cost_est, error_code, created_at
		FROM (
			SELECT id, seq, role, content_enc, citations_json, token_in, token_out, cost_est, error_code, created_at
			FROM ai.messages WHERE conversation_id=$1 AND role IN ('user','assistant')
			ORDER BY seq DESC LIMIT $2
		) recent ORDER BY seq ASC`, id, limit)
	if err != nil {
		a.srv.Log.Error("query ai messages failed", "error", err)
		api.WriteError(w, r, http.StatusInternalServerError, "internal_error", "会话消息查询失败")
		return
	}
	defer rows.Close()
	messages := make([]MessageView, 0)
	messageIDs := make([]string, 0)
	for rows.Next() {
		var mv MessageView
		var contentEnc string
		var citationsRaw []byte
		if err := rows.Scan(&mv.ID, &mv.Seq, &mv.Role, &contentEnc, &citationsRaw,
			&mv.TokenIn, &mv.TokenOut, &mv.CostEst, &mv.ErrorCode, &mv.CreatedAt); err != nil {
			api.WriteError(w, r, http.StatusInternalServerError, "internal_error", "会话消息查询失败")
			return
		}
		if raw, derr := secure.Decrypt(a.srv.Key, contentEnc, messageContentAAD(mv.ID)); derr == nil {
			mv.Content = string(raw)
		} else {
			mv.Content = "（消息解密失败）"
		}
		mv.Citations = []Citation{}
		if len(citationsRaw) > 0 {
			var cs []Citation
			if json.Unmarshal(citationsRaw, &cs) == nil && cs != nil {
				mv.Citations = cs
			}
		}
		mv.ToolCalls = []ToolCallView{}
		messages = append(messages, mv)
		messageIDs = append(messageIDs, mv.ID)
	}
	if err := rows.Err(); err != nil {
		api.WriteError(w, r, http.StatusInternalServerError, "internal_error", "会话消息查询失败")
		return
	}
	rows.Close()
	if len(messageIDs) > 0 {
		tcRows, err := a.srv.Store.Pool.Query(r.Context(), `SELECT id, message_id, tool_name, args_json_redacted,
			result_meta_json, duration_ms, truncated, created_at FROM ai.tool_calls
			WHERE conversation_id=$1 AND message_id = ANY($2) ORDER BY created_at ASC, id ASC`, id, messageIDs)
		if err == nil {
			defer tcRows.Close()
			byMsg := map[string][]ToolCallView{}
			for tcRows.Next() {
				var tv ToolCallView
				var msgID string
				var argsRaw, metaRaw []byte
				if err := tcRows.Scan(&tv.ID, &msgID, &tv.ToolName, &argsRaw, &metaRaw, &tv.DurationMS, &tv.Truncated, &tv.CreatedAt); err != nil {
					continue
				}
				tv.ArgsJSONRedacted = map[string]any{}
				if len(argsRaw) > 0 {
					var v any
					if json.Unmarshal(argsRaw, &v) == nil && v != nil {
						tv.ArgsJSONRedacted = v
					}
				}
				tv.ResultMetaJSON = map[string]any{}
				if len(metaRaw) > 0 {
					var v any
					if json.Unmarshal(metaRaw, &v) == nil && v != nil {
						tv.ResultMetaJSON = v
					}
				}
				byMsg[msgID] = append(byMsg[msgID], tv)
			}
			for i := range messages {
				if tcs, ok := byMsg[messages[i].ID]; ok && tcs != nil {
					messages[i].ToolCalls = tcs
				}
			}
		}
	}
	api.WriteJSON(w, http.StatusOK, map[string]any{
		"conversation": conversationView(*conv, a.decryptTitle(conv.ID, conv.Title)),
		"messages":     messages,
	})
}

func (a *AIServer) handleDeleteConversation(w http.ResponseWriter, r *http.Request) {
	p, _ := auth.FromContext(r.Context())
	id := chi.URLParam(r, "id")
	conv, err := loadConversationByID(r.Context(), a, id)
	if errors.Is(err, pgx.ErrNoRows) {
		api.WriteError(w, r, http.StatusNotFound, "not_found", "会话不存在")
		return
	}
	if err != nil {
		api.WriteError(w, r, http.StatusInternalServerError, "internal_error", "会话删除失败")
		return
	}
	if p == nil || (conv.UserID != p.UserID && p.Role != "admin") {
		api.WriteError(w, r, http.StatusForbidden, "forbidden", "无权访问该会话")
		return
	}
	err = a.srv.Store.InTx(r.Context(), func(tx pgx.Tx) error {
		ct, err := tx.Exec(r.Context(), `UPDATE ai.conversations SET deleted_at=now(), updated_at=now()
			WHERE id=$1 AND deleted_at IS NULL`, id)
		if err != nil {
			return err
		}
		if ct.RowsAffected() == 0 {
			return pgx.ErrNoRows
		}
		ev := audit.FromPrincipal(p, "AI_CONVERSATION_DELETED", "conversation", id, "")
		ev.Params = map[string]any{} // never store title/content
		return audit.Insert(r.Context(), tx, ev)
	})
	if errors.Is(err, pgx.ErrNoRows) {
		api.WriteError(w, r, http.StatusNotFound, "not_found", "会话不存在")
		return
	}
	if err != nil {
		a.srv.Log.Error("delete ai conversation failed", "error", err)
		api.WriteError(w, r, http.StatusInternalServerError, "internal_error", "会话删除失败")
		return
	}
	api.WriteJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func parsePositiveInt(s string) (int, error) {
	n := 0
	for _, c := range strings.TrimSpace(s) {
		if c < '0' || c > '9' {
			return 0, errors.New("not a positive integer")
		}
		n = n*10 + int(c-'0')
		if n > 1000000 {
			return 0, errors.New("too large")
		}
	}
	if n <= 0 {
		return 0, errors.New("not a positive integer")
	}
	return n, nil
}

func insertSequencedMessage(ctx context.Context, tx pgx.Tx, a *AIServer, convID, id, role, content string,
	citations []Citation, tokenIn, tokenOut int, costEst float64, errorCode string, createdAt time.Time) (int, error) {
	if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtext($1))`, convID); err != nil {
		return 0, err
	}
	var seq int
	if err := tx.QueryRow(ctx, `SELECT COALESCE(MAX(seq),0)+1 FROM ai.messages WHERE conversation_id=$1`, convID).Scan(&seq); err != nil {
		return 0, err
	}
	enc, err := secure.Encrypt(a.srv.Key, []byte(content), messageContentAAD(id))
	if err != nil {
		return 0, err
	}
	if _, err := tx.Exec(ctx, `INSERT INTO ai.messages
		(id, conversation_id, seq, role, content_enc, citations_json, token_in, token_out, cost_est, error_code, created_at)
		VALUES ($1,$2,$3,$4,$5,$6::jsonb,$7,$8,$9,$10,$11)`,
		id, convID, seq, role, enc, string(citationsJSON(citations)), tokenIn, tokenOut, costEst, errorCode, createdAt); err != nil {
		return 0, err
	}
	return seq, nil
}

func (a *AIServer) insertUserMessage(ctx context.Context, convID, content string) (string, int, time.Time, error) {
	id := newID("msg")
	createdAt := time.Now().UTC()
	tx, err := a.srv.Store.Pool.Begin(ctx)
	if err != nil {
		return "", 0, time.Time{}, err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	seq, err := insertSequencedMessage(ctx, tx, a, convID, id, "user", content, []Citation{}, 0, 0, 0, "", createdAt)
	if err != nil {
		return "", 0, time.Time{}, err
	}
	if _, err := tx.Exec(ctx, `UPDATE ai.conversations SET updated_at=now() WHERE id=$1`, convID); err != nil {
		return "", 0, time.Time{}, err
	}
	if err := tx.Commit(ctx); err != nil {
		return "", 0, time.Time{}, err
	}
	return id, seq, createdAt, nil
}

func (a *AIServer) saveAssistantMessage(ctx context.Context, p *auth.Principal, convID, assistantID, content string,
	citations []Citation, tokenIn, tokenOut int, costEst float64, errorCode, model string, records []ToolCallRecord) (MessageView, error) {
	if citations == nil {
		citations = []Citation{}
	}
	createdAt := time.Now().UTC()
	tx, err := a.srv.Store.Pool.Begin(ctx)
	if err != nil {
		return MessageView{}, err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	seq, err := insertSequencedMessage(ctx, tx, a, convID, assistantID, "assistant", content, citations, tokenIn, tokenOut, costEst, errorCode, createdAt)
	if err != nil {
		return MessageView{}, err
	}
	toolViews := make([]ToolCallView, 0, len(records))
	for _, rec := range records {
		argsRaw, _ := json.Marshal(rec.ArgsRedacted)
		if len(argsRaw) == 0 || string(argsRaw) == "null" {
			argsRaw = []byte("{}")
		}
		metaRaw, _ := json.Marshal(rec.ResultMeta)
		if len(metaRaw) == 0 || string(metaRaw) == "null" {
			metaRaw = []byte("{}")
		}
		if _, err := tx.Exec(ctx, `INSERT INTO ai.tool_calls
			(id, conversation_id, message_id, tool_name, args_json_redacted, result_meta_json, duration_ms, truncated, created_at)
			VALUES ($1,$2,$3,$4,$5::jsonb,$6::jsonb,$7,$8,$9)`,
			rec.ID, convID, assistantID, rec.ToolName, string(argsRaw), string(metaRaw), rec.DurationMS, rec.Truncated, rec.CreatedAt); err != nil {
			return MessageView{}, err
		}
		var argsAny, metaAny any
		_ = json.Unmarshal(argsRaw, &argsAny)
		_ = json.Unmarshal(metaRaw, &metaAny)
		if argsAny == nil {
			argsAny = map[string]any{}
		}
		if metaAny == nil {
			metaAny = map[string]any{}
		}
		toolViews = append(toolViews, ToolCallView{
			ID: rec.ID, ToolName: rec.ToolName, ArgsJSONRedacted: argsAny, ResultMetaJSON: metaAny,
			DurationMS: rec.DurationMS, Truncated: rec.Truncated, CreatedAt: rec.CreatedAt,
		})
	}
	if model != "" {
		if _, err := tx.Exec(ctx, `UPDATE ai.conversations SET model=$2, updated_at=now() WHERE id=$1`, convID, model); err != nil {
			return MessageView{}, err
		}
	} else {
		if _, err := tx.Exec(ctx, `UPDATE ai.conversations SET updated_at=now() WHERE id=$1`, convID); err != nil {
			return MessageView{}, err
		}
	}
	if err := tx.Commit(ctx); err != nil {
		return MessageView{}, err
	}
	mv := MessageView{
		ID: assistantID, Seq: seq, Role: "assistant", Content: content, Citations: citations,
		ToolCalls: toolViews, TokenIn: tokenIn, TokenOut: tokenOut, CostEst: costEst,
		ErrorCode: errorCode, CreatedAt: createdAt,
	}
	// AI_MESSAGE_SENT is audit metadata only and must not block the streamed
	// reply if the audit write fails.
	ev := audit.FromPrincipal(p, "AI_MESSAGE_SENT", "conversation", convID, "")
	ev.Params = map[string]any{
		"message_id": assistantID, "model": model, "token_in": tokenIn, "token_out": tokenOut,
		"error_code": errorCode, "tool_call_count": len(records),
	}
	if errorCode != "" {
		ev.Result = "error"
		ev.ResultCode = errorCode
	}
	if auditErr := audit.Log(ctx, a.srv.Store.Pool, ev); auditErr != nil && a.srv.Log != nil {
		a.srv.Log.Warn("audit ai message failed", "error", auditErr)
	}
	return mv, nil
}
