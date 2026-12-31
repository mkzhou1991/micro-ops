package auth

import "context"

type Principal struct {
	UserID      string
	Username    string
	DisplayName string
	Role        string
	AuthType    string // session | token
	TokenID     string
	Permissions map[string]bool
	ScopeGroups map[string]bool
	SourceIP    string
	RequestID   string
	CSRFToken   string
}

type ctxKey struct{}

func WithPrincipal(ctx context.Context, p *Principal) context.Context {
	return context.WithValue(ctx, ctxKey{}, p)
}

func FromContext(ctx context.Context) (*Principal, bool) {
	p, ok := ctx.Value(ctxKey{}).(*Principal)
	return p, ok && p != nil
}

func (p *Principal) Can(permission string) bool {
	if p == nil {
		return false
	}
	// API tokens never inherit the role's wildcard: their effective
	// permissions are already the intersection with the token scope list.
	if p.AuthType == "token" {
		return p.Permissions[permission]
	}
	if p.Role == "admin" {
		return true
	}
	return p.Permissions[permission]
}

func (p *Principal) HasGlobalScope() bool {
	// Only administrators have an implicit global host scope. For operator /
	// viewer accounts an empty scope_groups list means "no host groups", not
	// "all hosts"; secure-by-default scope handling relies on this method.
	return p != nil && p.Role == "admin"
}

// IsAdminSession is true only for an interactive administrator. API tokens
// never get owner-bypass or privileged admin capabilities, even when issued
// to an admin user.
func (p *Principal) IsAdminSession() bool {
	return p != nil && p.Role == "admin" && p.AuthType != "token"
}
