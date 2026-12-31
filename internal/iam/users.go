package iam

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"regexp"
	"sort"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/go-chi/chi/v5"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/mkzhou1991/micro-ops/internal/api"
	"github.com/mkzhou1991/micro-ops/internal/audit"
	"github.com/mkzhou1991/micro-ops/internal/auth"
	"github.com/mkzhou1991/micro-ops/internal/ids"
	"github.com/mkzhou1991/micro-ops/internal/secure"
)

var (
	usernameRE = regexp.MustCompile(`^[A-Za-z0-9_.-]{3,64}$`)
	emailRE    = regexp.MustCompile(`^[A-Za-z0-9._%+\-]+@[A-Za-z0-9](?:[A-Za-z0-9\-]{0,61}[A-Za-z0-9])?(?:\.[A-Za-z0-9](?:[A-Za-z0-9\-]{0,61}[A-Za-z0-9])?)+$`)
)

const userSelectColumns = `id, username, email, display_name, role, disabled, totp_enabled, scope_groups, created_at, last_login_at`

type userDTO struct {
	ID          string     `json:"id"`
	Username    string     `json:"username"`
	Email       string     `json:"email"`
	DisplayName string     `json:"display_name"`
	Role        string     `json:"role"`
	Disabled    bool       `json:"disabled"`
	TOTPEnabled bool       `json:"totp_enabled"`
	ScopeGroups []string   `json:"scope_groups"`
	CreatedAt   time.Time  `json:"created_at"`
	LastLoginAt *time.Time `json:"last_login_at"`
}

type rowQuerier interface {
	QueryRow(ctx context.Context, sql string, args ...any) pgx.Row
}

func scanUser(row rowScanner) (*userDTO, error) {
	var u userDTO
	var groupsRaw []byte
	if err := row.Scan(&u.ID, &u.Username, &u.Email, &u.DisplayName, &u.Role, &u.Disabled,
		&u.TOTPEnabled, &groupsRaw, &u.CreatedAt, &u.LastLoginAt); err != nil {
		return nil, err
	}
	u.ScopeGroups = decodeStringSlice(groupsRaw)
	u.CreatedAt = u.CreatedAt.UTC()
	if u.LastLoginAt != nil {
		t := u.LastLoginAt.UTC()
		u.LastLoginAt = &t
	}
	return &u, nil
}

func loadUserDTO(ctx context.Context, q rowQuerier, id string) (*userDTO, error) {
	return scanUser(q.QueryRow(ctx, `SELECT `+userSelectColumns+` FROM config.users WHERE id=$1`, id))
}

func validUsername(username string) bool {
	return usernameRE.MatchString(username)
}

func validEmail(email string) bool {
	if email == "" {
		return true
	}
	return len(email) <= 254 && emailRE.MatchString(email)
}

func validRole(role string) bool {
	switch role {
	case "admin", "operator", "viewer":
		return true
	default:
		return false
	}
}

func validateNewPassword(password string) error {
	if err := auth.ValidatePasswordStrength(password); err != nil {
		return validationError(err.Error())
	}
	return nil
}

func validDisplayName(name string) bool {
	return utf8.RuneCountInString(name) <= 128 && !hasControlChars(name)
}

func hasControlChars(s string) bool {
	for _, r := range s {
		if r < 0x20 || r == 0x7f {
			return true
		}
	}
	return false
}

func normalizeScopeGroups(in []string) ([]string, error) {
	out := make([]string, 0, len(in))
	seen := make(map[string]struct{}, len(in))
	for _, raw := range in {
		group := strings.TrimSpace(raw)
		if group == "" {
			return nil, validationError("scope_groups 不能包含空分组 ID")
		}
		if len(group) > 128 || hasControlChars(group) {
			return nil, validationError("scope_groups 包含非法分组 ID")
		}
		if _, ok := seen[group]; ok {
			continue
		}
		seen[group] = struct{}{}
		out = append(out, group)
	}
	if len(out) > 128 {
		return nil, validationError("scope_groups 数量过多")
	}
	return out, nil
}

func checkScopeGroupsExist(ctx context.Context, tx pgx.Tx, groups []string) error {
	if len(groups) == 0 {
		return nil
	}
	var count int
	if err := tx.QueryRow(ctx, `SELECT count(*) FROM config.host_groups WHERE id = ANY($1::text[])`, groups).Scan(&count); err != nil {
		return err
	}
	if count != len(groups) {
		return validationError("scope_groups 包含不存在的分组")
	}
	return nil
}

// validateAdminTransition is the last-admin guard. currentRole/currentDisabled
// describe the stored account and nextRole/nextDisabled describe the requested
// state; otherActiveAdmins excludes the target account.
func validateAdminTransition(currentRole string, currentDisabled bool, nextRole string, nextDisabled bool, otherActiveAdmins int) error {
	staysActiveAdmin := nextRole == "admin" && !nextDisabled
	if currentRole == "admin" && !currentDisabled && !staysActiveAdmin && otherActiveAdmins <= 0 {
		return conflictError("不能禁用或降级最后一个管理员")
	}
	return nil
}

func totpAAD(userID string) string {
	return "config.users.totp_secret_enc:" + userID
}

func isUniqueViolation(err error) bool {
	var pgErr *pgconn.PgError
	return errors.As(err, &pgErr) && pgErr.Code == "23505"
}

func (svc *service) handleListUsers(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	page, pageSize, err := parsePagination(q)
	if err != nil {
		svc.fail(w, r, err, "用户列表查询失败")
		return
	}
	search := strings.TrimSpace(q.Get("q"))
	if utf8.RuneCountInString(search) > 128 {
		svc.fail(w, r, validationError("q 长度不能超过 128 个字符"), "用户列表查询失败")
		return
	}
	role := strings.TrimSpace(q.Get("role"))
	if role != "" && !validRole(role) {
		svc.fail(w, r, validationError("role 仅支持 admin、operator 或 viewer"), "用户列表查询失败")
		return
	}

	where := " WHERE 1=1"
	args := make([]any, 0, 2)
	if search != "" {
		args = append(args, "%"+search+"%")
		n := len(args)
		where += fmt.Sprintf(" AND (username ILIKE $%d OR email ILIKE $%d OR display_name ILIKE $%d)", n, n, n)
	}
	if role != "" {
		args = append(args, role)
		where += fmt.Sprintf(" AND role = $%d", len(args))
	}

	ctx := r.Context()
	var total int
	if err := svc.s.Store.Pool.QueryRow(ctx, `SELECT count(*) FROM config.users`+where, args...).Scan(&total); err != nil {
		svc.fail(w, r, err, "用户列表查询失败")
		return
	}
	listArgs := append(append([]any{}, args...), pageSize, (page-1)*pageSize)
	query := fmt.Sprintf(`SELECT %s FROM config.users%s ORDER BY created_at DESC, id ASC LIMIT $%d OFFSET $%d`,
		userSelectColumns, where, len(args)+1, len(args)+2)
	rows, err := svc.s.Store.Pool.Query(ctx, query, listArgs...)
	if err != nil {
		svc.fail(w, r, err, "用户列表查询失败")
		return
	}
	defer rows.Close()

	items := make([]userDTO, 0)
	for rows.Next() {
		u, err := scanUser(rows)
		if err != nil {
			svc.fail(w, r, err, "用户列表查询失败")
			return
		}
		items = append(items, *u)
	}
	if err := rows.Err(); err != nil {
		svc.fail(w, r, err, "用户列表查询失败")
		return
	}
	api.WriteJSON(w, http.StatusOK, map[string]any{
		"items": items, "total": total, "page": page, "page_size": pageSize,
	})
}

func (svc *service) handleCreateUser(w http.ResponseWriter, r *http.Request) {
	p, ok := principalFrom(r)
	if !ok {
		api.WriteError(w, r, http.StatusUnauthorized, "auth.required", "请先登录")
		return
	}
	var req struct {
		Username    string   `json:"username"`
		Email       string   `json:"email"`
		DisplayName string   `json:"display_name"`
		Role        string   `json:"role"`
		Password    string   `json:"password"`
		ScopeGroups []string `json:"scope_groups"`
	}
	if !decodeJSONBody(w, r, &req) {
		return
	}
	username := strings.TrimSpace(req.Username)
	if !validUsername(username) {
		svc.fail(w, r, validationError("用户名需为 3-64 位字母、数字、点、下划线或短横线"), "用户创建失败")
		return
	}
	email := strings.TrimSpace(req.Email)
	if !validEmail(email) {
		svc.fail(w, r, validationError("邮箱格式不正确或超过 254 个字符"), "用户创建失败")
		return
	}
	displayName := strings.TrimSpace(req.DisplayName)
	if displayName == "" {
		displayName = username
	}
	if !validDisplayName(displayName) {
		svc.fail(w, r, validationError("显示名称不能超过 128 个字符且不能包含控制字符"), "用户创建失败")
		return
	}
	role := strings.TrimSpace(req.Role)
	if !validRole(role) {
		svc.fail(w, r, validationError("role 仅支持 admin、operator 或 viewer"), "用户创建失败")
		return
	}
	if err := validateNewPassword(req.Password); err != nil {
		svc.fail(w, r, err, "用户创建失败")
		return
	}
	groups, err := normalizeScopeGroups(req.ScopeGroups)
	if err != nil {
		svc.fail(w, r, err, "用户创建失败")
		return
	}

	passwordHash, err := auth.HashPassword(req.Password)
	if err != nil {
		svc.fail(w, r, err, "密码处理失败")
		return
	}
	totpSecret, err := auth.GenerateTOTPSecret()
	if err != nil {
		svc.fail(w, r, err, "TOTP 初始化失败")
		return
	}
	userID := ids.New("u")
	secretEnc, err := secure.Encrypt(svc.s.Key, []byte(totpSecret), totpAAD(userID))
	if err != nil {
		svc.fail(w, r, err, "TOTP 加密失败")
		return
	}
	groupsJSON, err := json.Marshal(groups)
	if err != nil {
		svc.fail(w, r, err, "用户创建失败")
		return
	}

	ctx := r.Context()
	var created *userDTO
	err = svc.s.Store.InTx(ctx, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(742002)`); err != nil {
			return err
		}
		var exists bool
		if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM config.users WHERE lower(username)=lower($1))`, username).Scan(&exists); err != nil {
			return err
		}
		if exists {
			return conflictError("用户名已存在")
		}
		if err := checkScopeGroupsExist(ctx, tx, groups); err != nil {
			return err
		}
		var createdAt time.Time
		err := tx.QueryRow(ctx, `INSERT INTO config.users
			(id, username, email, display_name, password_hash, role, totp_secret_enc, totp_enabled, scope_groups)
			VALUES ($1,$2,$3,$4,$5,$6,$7,true,$8::jsonb)
			RETURNING created_at`,
			userID, username, email, displayName, passwordHash, role, secretEnc, string(groupsJSON)).Scan(&createdAt)
		if err != nil {
			if isUniqueViolation(err) {
				return conflictError("用户名已存在")
			}
			return err
		}
		created = &userDTO{
			ID: userID, Username: username, Email: email, DisplayName: displayName, Role: role,
			Disabled: false, TOTPEnabled: true, ScopeGroups: groups, CreatedAt: createdAt.UTC(), LastLoginAt: nil,
		}
		ev := audit.FromPrincipal(p, "USER_CREATED", "user", userID, "")
		ev.Params = map[string]any{
			"username": username, "email": email, "display_name": displayName,
			"role": role, "scope_groups": groups, "totp_enabled": true,
		}
		return audit.Insert(ctx, tx, ev)
	})
	if err != nil {
		svc.fail(w, r, err, "用户创建失败")
		return
	}
	api.WriteJSON(w, http.StatusCreated, map[string]any{
		"user":        created,
		"totp_secret": totpSecret,
		"otpauth_uri": auth.OTPAuthURI("MicroOps", username, totpSecret),
	})
}

func (svc *service) handlePatchUser(w http.ResponseWriter, r *http.Request) {
	p, ok := principalFrom(r)
	if !ok {
		api.WriteError(w, r, http.StatusUnauthorized, "auth.required", "请先登录")
		return
	}
	id := chi.URLParam(r, "id")
	var req struct {
		DisplayName *string   `json:"display_name"`
		Role        *string   `json:"role"`
		Disabled    *bool     `json:"disabled"`
		ScopeGroups *[]string `json:"scope_groups"`
	}
	if !decodeJSONBody(w, r, &req) {
		return
	}
	if req.DisplayName == nil && req.Role == nil && req.Disabled == nil && req.ScopeGroups == nil {
		svc.fail(w, r, validationError("没有需要更新的字段"), "用户更新失败")
		return
	}

	var displayName string
	if req.DisplayName != nil {
		displayName = strings.TrimSpace(*req.DisplayName)
		if !validDisplayName(displayName) {
			svc.fail(w, r, validationError("显示名称不能超过 128 个字符且不能包含控制字符"), "用户更新失败")
			return
		}
	}
	var requestedRole string
	if req.Role != nil {
		requestedRole = strings.TrimSpace(*req.Role)
		if !validRole(requestedRole) {
			svc.fail(w, r, validationError("role 仅支持 admin、operator 或 viewer"), "用户更新失败")
			return
		}
	}
	var normGroups []string
	if req.ScopeGroups != nil {
		var err error
		normGroups, err = normalizeScopeGroups(*req.ScopeGroups)
		if err != nil {
			svc.fail(w, r, err, "用户更新失败")
			return
		}
	}

	ctx := r.Context()
	var updated *userDTO
	err := svc.s.Store.InTx(ctx, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(742003)`); err != nil {
			return err
		}
		var currentRole string
		var currentDisabled bool
		err := tx.QueryRow(ctx, `SELECT role, disabled FROM config.users WHERE id=$1 FOR UPDATE`, id).Scan(&currentRole, &currentDisabled)
		if errors.Is(err, pgx.ErrNoRows) {
			return notFoundError("用户不存在")
		}
		if err != nil {
			return err
		}
		nextRole := currentRole
		if req.Role != nil {
			nextRole = requestedRole
		}
		nextDisabled := currentDisabled
		if req.Disabled != nil {
			nextDisabled = *req.Disabled
		}
		if id == p.UserID {
			if req.Disabled != nil && *req.Disabled {
				return conflictError("不能禁用当前登录账号")
			}
			if req.Role != nil && nextRole != currentRole {
				return conflictError("不能修改当前登录账号的角色")
			}
		}
		var otherAdmins int
		if err := tx.QueryRow(ctx, `SELECT count(*) FROM config.users WHERE role='admin' AND disabled=false AND id<>$1`, id).Scan(&otherAdmins); err != nil {
			return err
		}
		if err := validateAdminTransition(currentRole, currentDisabled, nextRole, nextDisabled, otherAdmins); err != nil {
			return err
		}
		if req.ScopeGroups != nil {
			if err := checkScopeGroupsExist(ctx, tx, normGroups); err != nil {
				return err
			}
		}

		sets := []string{"permission_version=permission_version+1"}
		args := []any{id}
		add := func(expr string, value any) {
			args = append(args, value)
			sets = append(sets, fmt.Sprintf(expr, len(args)))
		}
		if req.DisplayName != nil {
			add("display_name=$%d", displayName)
		}
		if req.Role != nil {
			add("role=$%d", nextRole)
		}
		if req.Disabled != nil {
			add("disabled=$%d", nextDisabled)
		}
		if req.ScopeGroups != nil {
			raw, err := json.Marshal(normGroups)
			if err != nil {
				return err
			}
			add("scope_groups=$%d::jsonb", string(raw))
		}
		ct, err := tx.Exec(ctx, `UPDATE config.users SET `+strings.Join(sets, ", ")+` WHERE id=$1`, args...)
		if err != nil {
			return err
		}
		if ct.RowsAffected() == 0 {
			return notFoundError("用户不存在")
		}
		if req.Disabled != nil && *req.Disabled {
			if _, err := tx.Exec(ctx, `DELETE FROM config.sessions WHERE user_id=$1`, id); err != nil {
				return err
			}
			if _, err := tx.Exec(ctx, `DELETE FROM config.auth_challenges WHERE user_id=$1`, id); err != nil {
				return err
			}
		}
		updated, err = loadUserDTO(ctx, tx, id)
		if err != nil {
			return err
		}
		params := map[string]any{}
		if req.DisplayName != nil {
			params["display_name"] = displayName
		}
		if req.Role != nil {
			params["role"] = nextRole
		}
		if req.Disabled != nil {
			params["disabled"] = nextDisabled
		}
		if req.ScopeGroups != nil {
			params["scope_groups"] = normGroups
		}
		ev := audit.FromPrincipal(p, "USER_UPDATED", "user", id, "")
		ev.Params = params
		return audit.Insert(ctx, tx, ev)
	})
	if err != nil {
		svc.fail(w, r, err, "用户更新失败")
		return
	}
	api.WriteJSON(w, http.StatusOK, map[string]any{"user": updated})
}

func (svc *service) handleResetUserPassword(w http.ResponseWriter, r *http.Request) {
	p, ok := principalFrom(r)
	if !ok {
		api.WriteError(w, r, http.StatusUnauthorized, "auth.required", "请先登录")
		return
	}
	id := chi.URLParam(r, "id")
	var req struct {
		Password string `json:"password"`
	}
	if !decodeJSONBody(w, r, &req) {
		return
	}
	if err := validateNewPassword(req.Password); err != nil {
		svc.fail(w, r, err, "用户密码重置失败")
		return
	}
	hash, err := auth.HashPassword(req.Password)
	if err != nil {
		svc.fail(w, r, err, "密码处理失败")
		return
	}

	ctx := r.Context()
	err = svc.s.Store.InTx(ctx, func(tx pgx.Tx) error {
		var existingID string
		err := tx.QueryRow(ctx, `SELECT id FROM config.users WHERE id=$1 FOR UPDATE`, id).Scan(&existingID)
		if errors.Is(err, pgx.ErrNoRows) {
			return notFoundError("用户不存在")
		}
		if err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `UPDATE config.users
			SET password_hash=$2, must_change_password=true, permission_version=permission_version+1
			WHERE id=$1`, id, hash); err != nil {
			return err
		}
		sessions, err := tx.Exec(ctx, `DELETE FROM config.sessions WHERE user_id=$1`, id)
		if err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `DELETE FROM config.auth_challenges WHERE user_id=$1`, id); err != nil {
			return err
		}
		ev := audit.FromPrincipal(p, "USER_PASSWORD_RESET", "user", id, "")
		ev.Params = map[string]any{
			"must_change_password": true,
			"sessions_revoked":     sessions.RowsAffected(),
		}
		return audit.Insert(ctx, tx, ev)
	})
	if err != nil {
		svc.fail(w, r, err, "用户密码重置失败")
		return
	}
	api.WriteJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (svc *service) handleResetUserTOTP(w http.ResponseWriter, r *http.Request) {
	p, ok := principalFrom(r)
	if !ok {
		api.WriteError(w, r, http.StatusUnauthorized, "auth.required", "请先登录")
		return
	}
	if !decodeOptionalEmptyBody(w, r) {
		return
	}
	id := chi.URLParam(r, "id")
	totpSecret, err := auth.GenerateTOTPSecret()
	if err != nil {
		svc.fail(w, r, err, "TOTP 初始化失败")
		return
	}
	secretEnc, err := secure.Encrypt(svc.s.Key, []byte(totpSecret), totpAAD(id))
	if err != nil {
		svc.fail(w, r, err, "TOTP 加密失败")
		return
	}

	ctx := r.Context()
	var username string
	err = svc.s.Store.InTx(ctx, func(tx pgx.Tx) error {
		err := tx.QueryRow(ctx, `SELECT username FROM config.users WHERE id=$1 FOR UPDATE`, id).Scan(&username)
		if errors.Is(err, pgx.ErrNoRows) {
			return notFoundError("用户不存在")
		}
		if err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `UPDATE config.users
			SET totp_secret_enc=$2, totp_enabled=true, recovery_codes_hash='[]'::jsonb,
			    permission_version=permission_version+1
			WHERE id=$1`, id, secretEnc); err != nil {
			return err
		}
		sessions, err := tx.Exec(ctx, `DELETE FROM config.sessions WHERE user_id=$1`, id)
		if err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `DELETE FROM config.auth_challenges WHERE user_id=$1`, id); err != nil {
			return err
		}
		ev := audit.FromPrincipal(p, "USER_TOTP_RESET", "user", id, "")
		ev.Params = map[string]any{
			"totp_enabled":     true,
			"sessions_revoked": sessions.RowsAffected(),
		}
		return audit.Insert(ctx, tx, ev)
	})
	if err != nil {
		svc.fail(w, r, err, "用户 TOTP 重置失败")
		return
	}
	api.WriteJSON(w, http.StatusOK, map[string]any{
		"totp_secret": totpSecret,
		"otpauth_uri": auth.OTPAuthURI("MicroOps", username, totpSecret),
	})
}

type roleItem struct {
	Role        string   `json:"role"`
	Label       string   `json:"label"`
	Permissions []string `json:"permissions"`
}

func roleItems() []roleItem {
	defs := []struct {
		role  string
		label string
	}{
		{role: "admin", label: "管理员"},
		{role: "operator", label: "运维"},
		{role: "viewer", label: "只读"},
	}
	items := make([]roleItem, 0, len(defs))
	for _, def := range defs {
		permissionSet := auth.PermissionSet(def.role)
		permissions := make([]string, 0, len(permissionSet))
		for permission := range permissionSet {
			permissions = append(permissions, permission)
		}
		sort.Strings(permissions)
		items = append(items, roleItem{Role: def.role, Label: def.label, Permissions: permissions})
	}
	return items
}

func (svc *service) handleListRoles(w http.ResponseWriter, r *http.Request) {
	if _, ok := principalFrom(r); !ok {
		api.WriteError(w, r, http.StatusUnauthorized, "auth.required", "请先登录")
		return
	}
	api.WriteJSON(w, http.StatusOK, map[string]any{"items": roleItems()})
}
