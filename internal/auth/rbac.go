package auth

import "sort"

const (
	PermHostsRead        = "hosts.read"
	PermHostsManage      = "hosts.manage"
	PermMetricsRead      = "metrics.read"
	PermLogsRead         = "logs.read"
	PermServiceRead      = "services.read"
	PermServiceManage    = "services.manage"
	PermContainerRead    = "containers.read"
	PermContainerManage  = "containers.manage"
	PermAlertsRead       = "alerts.read"
	PermAlertsManage     = "alerts.manage"
	PermProbesRead       = "probes.read"
	PermProbesManage     = "probes.manage"
	PermActionsRead      = "actions.read"
	PermActionsL1        = "actions.execute.l1"
	PermActionsL2        = "actions.execute.l2"
	PermBackupRead       = "backup.read"
	PermBackupManage     = "backup.manage"
	PermAuditRead        = "audit.read"
	PermAuditExport      = "audit.export"
	PermUsersManage      = "users.manage"
	PermTokensManage     = "tokens.manage"
	PermSystemManage     = "system.manage"
	PermNetworkRead      = "network.read"
	PermNetworkFlowsRead = "network.flows.read"
	PermProcessesRead    = "processes.read"
	PermPortBaseline     = "ports.baseline.manage"
	PermPortACLManage    = "ports.acl.manage"
	PermThreatsRead      = "threats.read"
	PermThreatsManage    = "threats.manage"
	PermThreatsSync      = "threats.intel.sync"
	PermAIUse            = "ai.use"
	PermAIManage         = "ai.manage"
	PermTerminalUse      = "terminal.use"
	PermTimelineRead     = "timeline.read"
)

var operatorPermissions = []string{
	PermHostsRead, PermMetricsRead, PermLogsRead, PermServiceRead, PermServiceManage,
	PermContainerRead, PermContainerManage, PermAlertsRead, PermAlertsManage,
	PermProbesRead, PermProbesManage, PermActionsRead, PermActionsL1, PermActionsL2,
	PermBackupRead, PermBackupManage, PermAuditRead, PermNetworkRead, PermNetworkFlowsRead,
	PermProcessesRead, PermPortBaseline, PermPortACLManage, PermThreatsRead,
	PermThreatsManage, PermAIUse, PermTerminalUse, PermTimelineRead,
}

var viewerPermissions = []string{
	PermHostsRead, PermMetricsRead, PermAlertsRead, PermProbesRead, PermActionsRead,
	PermBackupRead, PermAuditRead, PermNetworkRead, PermAIUse, PermTimelineRead,
}

func permissionsForRole(role string) []string {
	switch role {
	case "admin":
		return nil // admin is checked as a wildcard
	case "operator":
		return operatorPermissions
	case "viewer":
		return viewerPermissions
	default:
		return nil
	}
}

func PermissionSet(role string) map[string]bool {
	out := map[string]bool{}
	if role == "admin" {
		out["*"] = true
	}
	for _, p := range permissionsForRole(role) {
		out[p] = true
	}
	return out
}

// TokenScopes maps the closed API-token scope whitelist to permissions. No
// dangerous scopes (terminal, restore, ACL, process kill, users) are exposed.
var TokenScopes = map[string]string{
	"hosts:read":         PermHostsRead,
	"metrics:read":       PermMetricsRead,
	"alerts:read":        PermAlertsRead,
	"alerts:write":       PermAlertsManage,
	"actions:read":       PermActionsRead,
	"audit:read":         PermAuditRead,
	"network:read":       PermNetworkRead,
	"network:flows:read": PermNetworkFlowsRead,
	"processes:read":     PermProcessesRead,
	"threats:read":       PermThreatsRead,
	"probes:read":        PermProbesRead,
	"backups:read":       PermBackupRead,
}

func ValidTokenScopes(scopes []string) bool {
	for _, s := range scopes {
		if _, ok := TokenScopes[s]; !ok {
			return false
		}
	}
	return true
}

func IntersectTokenPermissions(role string, scopes []string) map[string]bool {
	roleSet := PermissionSet(role)
	out := map[string]bool{}
	for _, s := range scopes {
		p, ok := TokenScopes[s]
		if !ok {
			continue
		}
		if roleSet["*"] || roleSet[p] {
			out[p] = true
		}
	}
	return out
}

func AllTokenScopes() []string {
	out := make([]string, 0, len(TokenScopes))
	for s := range TokenScopes {
		out = append(out, s)
	}
	sort.Strings(out)
	return out
}
