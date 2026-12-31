package iam

import (
	"encoding/base64"
	"encoding/hex"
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
	"github.com/mkzhou1991/micro-ops/internal/secure"
)

const (
	defaultTokenExpiryDays = 90
	maxTokenExpiryDays     = 365
)

type createTokenRequest struct {
	Name          string   `json:"name"`
	Scopes        []string `json:"scopes"`
	ExpiresInDays *int     `json:"expires_in_days"`
}

type normalizedTokenCreate struct {
	Name          string
	Scopes        []string
	ExpiresInDays int
}

// buildAPIToken returns the raw bearer token, its public prefix and the
// SHA-256 hex digest stored in config.api_tokens.token_hash.
func buildAPIToken(prefixRaw, secret []byte) (raw, prefix, tokenHash string) {
	prefix = "mgr_" + hex.EncodeToString(prefixRaw)
	raw = prefix + "_" + base64.RawURLEncoding.EncodeToString(secret)
	return raw, prefix, secure.SHA256Hex(raw)
}

func generateAPIToken() (raw, prefix, tokenHash string, err error) {
	prefixRaw, err := secure.RandomBytes(4)
	if err != nil {
		return "", "", "", err
	}
	secret, err := secure.RandomBytes(32)
	if err != nil {
		return "", "", "", err
	}
	raw, prefix, tokenHash = buildAPIToken(prefixRaw, secret)
	return raw, prefix, tokenHash, nil
}

func validateTokenCreate(req createTokenRequest) (normalizedTokenCreate, error) {
	var out normalizedTokenCreate
	name := strings.TrimSpace(req.Name)
	if count := utf8.RuneCountInString(name); count < 1 || count > 64 {
		return out, validationError("name 长度需为 1-64 个字符")
	}
	if hasControlChars(name) {
		return out, validationError("name 不能包含控制字符")
	}
	if len(req.Scopes) == 0 {
		return out, validationError("至少需要选择一个 scope")
	}
	if len(req.Scopes) > len(auth.TokenScopes) {
		return out, validationError("scopes 数量过多")
	}
	scopes := make([]string, 0, len(req.Scopes))
	seen := make(map[string]struct{}, len(req.Scopes))
	for _, rawScope := range req.Scopes {
		scope := strings.TrimSpace(rawScope)
		if scope == "" || !auth.ValidTokenScopes([]string{scope}) {
			label := scope
			if len(label) > 64 {
				label = label[:64]
			}
			if label == "" {
				return out, validationError("scope 不能为空")
			}
			return out, validationError("不允许的 scope: " + label)
		}
		if _, ok := seen[scope]; ok {
			continue
		}
		seen[scope] = struct{}{}
		scopes = append(scopes, scope)
	}
	days := defaultTokenExpiryDays
	if req.ExpiresInDays != nil {
		days = *req.ExpiresInDays
		if days < 1 || days > maxTokenExpiryDays {
			return out, validationError("expires_in_days 需在 1-365 天之间，且不支持永不过期")
		}
	}
	out.Name = name
	out.Scopes = scopes
	out.ExpiresInDays = days
	return out, nil
}

type apiTokenListItem struct {
	ID         string     `json:"id"`
	UserID     string     `json:"user_id"`
	Username   string     `json:"username"`
	Name       string     `json:"name"`
	Prefix     string     `json:"prefix"`
	Scopes     []string   `json:"scopes"`
	ExpiresAt  *time.Time `json:"expires_at"`
	RevokedAt  *time.Time `json:"revoked_at"`
	LastUsedAt *time.Time `json:"last_used_at"`
	CreatedAt  time.Time  `json:"created_at"`
}

func utcTimePtr(t *time.Time) *time.Time {
	if t == nil {
		return nil
	}
	v := t.UTC()
	return &v
}

func (svc *service) handleListAPITokens(w http.ResponseWriter, r *http.Request) {
	p, ok := principalFrom(r)
	if !ok {
		api.WriteError(w, r, http.StatusUnauthorized, "auth.required", "请先登录")
		return
	}
	showAll := false
	switch strings.ToLower(strings.TrimSpace(r.URL.Query().Get("all"))) {
	case "", "0", "false":
	case "1", "true":
		showAll = true
	default:
		svc.fail(w, r, validationError("all 仅支持 0 或 1"), "API Token 查询失败")
		return
	}
	showAll = showAll && p.Role == "admin"

	query := `SELECT t.id, t.user_id, u.username, t.name, t.prefix, t.scopes,
		t.expires_at, t.revoked_at, t.last_used_at, t.created_at
		FROM config.api_tokens t JOIN config.users u ON u.id=t.user_id`
	args := []any{}
	if !showAll {
		query += ` WHERE t.user_id=$1`
		args = append(args, p.UserID)
	}
	query += ` ORDER BY t.created_at DESC, t.id DESC`
	rows, err := svc.s.Store.Pool.Query(r.Context(), query, args...)
	if err != nil {
		svc.fail(w, r, err, "API Token 查询失败")
		return
	}
	defer rows.Close()

	items := make([]apiTokenListItem, 0)
	for rows.Next() {
		var item apiTokenListItem
		var scopesRaw []byte
		if err := rows.Scan(&item.ID, &item.UserID, &item.Username, &item.Name, &item.Prefix,
			&scopesRaw, &item.ExpiresAt, &item.RevokedAt, &item.LastUsedAt, &item.CreatedAt); err != nil {
			svc.fail(w, r, err, "API Token 查询失败")
			return
		}
		item.Scopes = decodeStringSlice(scopesRaw)
		item.ExpiresAt = utcTimePtr(item.ExpiresAt)
		item.RevokedAt = utcTimePtr(item.RevokedAt)
		item.LastUsedAt = utcTimePtr(item.LastUsedAt)
		item.CreatedAt = item.CreatedAt.UTC()
		items = append(items, item)
	}
	if err := rows.Err(); err != nil {
		svc.fail(w, r, err, "API Token 查询失败")
		return
	}
	api.WriteJSON(w, http.StatusOK, map[string]any{"items": items})
}

func (svc *service) handleCreateAPIToken(w http.ResponseWriter, r *http.Request) {
	p, ok := principalFrom(r)
	if !ok {
		api.WriteError(w, r, http.StatusUnauthorized, "auth.required", "请先登录")
		return
	}
	var req createTokenRequest
	if !decodeJSONBody(w, r, &req) {
		return
	}
	normalized, err := validateTokenCreate(req)
	if err != nil {
		svc.fail(w, r, err, "API Token 创建失败")
		return
	}
	raw, prefix, tokenHash, err := generateAPIToken()
	if err != nil {
		svc.fail(w, r, err, "API Token 生成失败")
		return
	}
	id := ids.New("tok")
	expiresAt := time.Now().UTC().Add(time.Duration(normalized.ExpiresInDays) * 24 * time.Hour)
	scopesJSON, err := json.Marshal(normalized.Scopes)
	if err != nil {
		svc.fail(w, r, err, "API Token 创建失败")
		return
	}

	ctx := r.Context()
	err = svc.s.Store.InTx(ctx, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `INSERT INTO config.api_tokens
			(id, user_id, name, prefix, token_hash, scopes, expires_at)
			VALUES ($1,$2,$3,$4,$5,$6::jsonb,$7)`,
			id, p.UserID, normalized.Name, prefix, tokenHash, string(scopesJSON), expiresAt); err != nil {
			return err
		}
		ev := audit.FromPrincipal(p, "API_TOKEN_CREATED", "api_token", id, "")
		ev.Params = map[string]any{
			"name": normalized.Name, "scopes": normalized.Scopes,
			"expires_at": expiresAt, "prefix": prefix,
		}
		return audit.Insert(ctx, tx, ev)
	})
	if err != nil {
		svc.fail(w, r, err, "API Token 创建失败")
		return
	}
	api.WriteJSON(w, http.StatusCreated, map[string]any{
		"id": id, "token": raw, "prefix": prefix, "scopes": normalized.Scopes,
		"expires_at": expiresAt, "user_id": p.UserID,
	})
}

func (svc *service) handleRevokeAPIToken(w http.ResponseWriter, r *http.Request) {
	p, ok := principalFrom(r)
	if !ok {
		api.WriteError(w, r, http.StatusUnauthorized, "auth.required", "请先登录")
		return
	}
	id := chi.URLParam(r, "id")
	ctx := r.Context()
	err := svc.s.Store.InTx(ctx, func(tx pgx.Tx) error {
		var ownerID, name, prefix string
		var revokedAt *time.Time
		err := tx.QueryRow(ctx, `SELECT user_id, name, prefix, revoked_at
			FROM config.api_tokens WHERE id=$1 FOR UPDATE`, id).Scan(&ownerID, &name, &prefix, &revokedAt)
		if errors.Is(err, pgx.ErrNoRows) {
			return notFoundError("API Token 不存在")
		}
		if err != nil {
			return err
		}
		if ownerID != p.UserID && p.Role != "admin" {
			return forbiddenError("只能吊销自己的 API Token")
		}
		if revokedAt != nil {
			return nil
		}
		if _, err := tx.Exec(ctx, `UPDATE config.api_tokens SET revoked_at=now() WHERE id=$1`, id); err != nil {
			return err
		}
		ev := audit.FromPrincipal(p, "API_TOKEN_REVOKED", "api_token", id, "")
		ev.Params = map[string]any{
			"name": name, "prefix": prefix, "owner_user_id": ownerID,
		}
		return audit.Insert(ctx, tx, ev)
	})
	if err != nil {
		svc.fail(w, r, err, "API Token 吊销失败")
		return
	}
	api.WriteJSON(w, http.StatusOK, map[string]any{"ok": true})
}
