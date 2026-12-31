package ai

import (
	"fmt"

	"github.com/mkzhou1991/micro-ops/internal/auth"
)

// ScopeAllowsGroup reports whether a host in groupID is inside the principal's
// scope. Global principals (admin or empty scope_groups per auth rules) see all
// hosts; scoped principals only see their allowed groups (an ungrouped host is
// never in a scoped principal's range).
func ScopeAllowsGroup(p *auth.Principal, groupID string) bool {
	if p == nil {
		return false
	}
	if p.HasGlobalScope() {
		return true
	}
	if groupID == "" {
		return false
	}
	return p.ScopeGroups[groupID]
}

// scopeGroupsList returns a deterministic list of the principal's scope
// groups (empty for global principals).
func scopeGroupsList(p *auth.Principal) []string {
	if p == nil || p.HasGlobalScope() {
		return []string{}
	}
	return sortedKeys(p.ScopeGroups)
}

// appendScopeClause appends the standard host-group scope SQL predicate for
// alias and returns the SQL fragment (empty for global principals).
func appendScopeClause(p *auth.Principal, alias string, args *[]any) string {
	if p == nil {
		return " AND FALSE"
	}
	if p.HasGlobalScope() {
		return ""
	}
	groups := scopeGroupsList(p)
	*args = append(*args, groups)
	return fmt.Sprintf(" AND %s.group_id = ANY($%d)", alias, len(*args))
}
