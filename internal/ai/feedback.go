package ai

import (
	"errors"
	"net/http"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/jackc/pgx/v5"
	"github.com/mkzhou1991/micro-ops/internal/api"
	"github.com/mkzhou1991/micro-ops/internal/auth"
	"github.com/mkzhou1991/micro-ops/internal/secure"
)

func feedbackCommentAAD(id string) string { return "ai.feedback.comment:" + id }

func (a *AIServer) handleCreateFeedback(w http.ResponseWriter, r *http.Request) {
	p, _ := auth.FromContext(r.Context())
	var req struct {
		MessageID string `json:"message_id"`
		Rating    string `json:"rating"`
		Comment   string `json:"comment"`
	}
	if err := api.DecodeJSON(r, &req); err != nil {
		api.WriteError(w, r, http.StatusUnprocessableEntity, "validation_failed", "请求格式错误")
		return
	}
	req.MessageID = strings.TrimSpace(req.MessageID)
	if req.MessageID == "" {
		api.WriteError(w, r, http.StatusUnprocessableEntity, "validation_failed", "message_id 必填")
		return
	}
	switch req.Rating {
	case "helpful", "not_helpful", "wrong":
	default:
		api.WriteError(w, r, http.StatusUnprocessableEntity, "validation_failed", "rating 必须为 helpful、not_helpful 或 wrong")
		return
	}
	if utf8.RuneCountInString(req.Comment) > 2000 {
		api.WriteError(w, r, http.StatusUnprocessableEntity, "validation_failed", "comment 不能超过 2000 字符")
		return
	}
	var ownerID string
	var deletedAt *time.Time
	var role string
	err := a.srv.Store.Pool.QueryRow(r.Context(), `SELECT c.user_id, c.deleted_at, m.role
		FROM ai.messages m JOIN ai.conversations c ON c.id = m.conversation_id
		WHERE m.id=$1`, req.MessageID).Scan(&ownerID, &deletedAt, &role)
	if errors.Is(err, pgx.ErrNoRows) {
		api.WriteError(w, r, http.StatusNotFound, "not_found", "消息不存在")
		return
	}
	if err != nil {
		a.srv.Log.Error("load ai feedback message failed", "error", err)
		api.WriteError(w, r, http.StatusInternalServerError, "internal_error", "反馈提交失败")
		return
	}
	if deletedAt != nil {
		api.WriteError(w, r, http.StatusNotFound, "not_found", "消息不存在")
		return
	}
	// Feedback is restricted to messages in the caller's own conversation,
	// including for administrators.
	if p == nil || ownerID != p.UserID {
		api.WriteError(w, r, http.StatusForbidden, "forbidden", "只能评价自己会话中的消息")
		return
	}
	id := newID("fb")
	storedComment := ""
	if req.Comment != "" {
		enc, err := secure.Encrypt(a.srv.Key, []byte(req.Comment), feedbackCommentAAD(id))
		if err != nil {
			api.WriteError(w, r, http.StatusInternalServerError, "internal_error", "反馈提交失败")
			return
		}
		storedComment = enc
	}
	var createdAt time.Time
	if err := a.srv.Store.Pool.QueryRow(r.Context(), `INSERT INTO ai.feedback
		(id, message_id, user_id, rating, comment) VALUES ($1,$2,$3,$4,$5) RETURNING created_at`,
		id, req.MessageID, p.UserID, req.Rating, storedComment).Scan(&createdAt); err != nil {
		a.srv.Log.Error("insert ai feedback failed", "error", err)
		api.WriteError(w, r, http.StatusInternalServerError, "internal_error", "反馈提交失败")
		return
	}
	api.WriteJSON(w, http.StatusOK, map[string]any{
		"id": id, "message_id": req.MessageID, "rating": req.Rating,
		"has_comment": req.Comment != "", "created_at": createdAt,
	})
}
