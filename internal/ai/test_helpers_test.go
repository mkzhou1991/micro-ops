package ai

import (
	"github.com/mkzhou1991/micro-ops/internal/auth"
)

func testPrincipal(role string) *auth.Principal {
	return &auth.Principal{
		UserID: "u_" + role, Username: role, Role: role,
		Permissions: auth.PermissionSet(role),
	}
}

func scopedPrincipal(role string, groups ...string) *auth.Principal {
	p := testPrincipal(role)
	p.ScopeGroups = map[string]bool{}
	for _, g := range groups {
		p.ScopeGroups[g] = true
	}
	return p
}
