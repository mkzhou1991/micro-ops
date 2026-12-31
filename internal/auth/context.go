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
	if p.Role == "admin" {
		return true
	}
	return p.Permissions[permission]
}

func (p *Principal) HasGlobalScope() bool {
	return p != nil && (p.Role == "admin" || len(p.ScopeGroups) == 0)
}
