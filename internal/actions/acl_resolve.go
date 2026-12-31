package actions

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"github.com/jackc/pgx/v5"
)

type aclGroupRow struct {
	ID          string
	Name        string
	Kind        string
	HostGroupID string
	CIDRs       []string
	HostIDs     []string
}

func stringSliceFromAny(v any) []string {
	switch t := v.(type) {
	case []string:
		return t
	case []any:
		out := make([]string, 0, len(t))
		for _, item := range t {
			if s, ok := item.(string); ok {
				out = append(out, s)
			}
		}
		return out
	default:
		return nil
	}
}

func uniqueStrings(items []string) []string {
	seen := map[string]bool{}
	out := make([]string, 0, len(items))
	for _, s := range items {
		if !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	return out
}

func (svc *Service) resolveACLGroupCIDRs(ctx context.Context, g aclGroupRow) ([]string, error) {
	switch g.Kind {
	case "ip":
		return g.CIDRs, nil
	case "host":
		var ips []string
		collect := func(rows pgx.Rows) error {
			defer rows.Close()
			for rows.Next() {
				var raw []byte
				if err := rows.Scan(&raw); err != nil {
					return err
				}
				var list []string
				if err := json.Unmarshal(raw, &list); err != nil {
					return err
				}
				ips = append(ips, list...)
			}
			return rows.Err()
		}
		if g.HostGroupID != "" {
			rows, err := svc.srv.Store.Pool.Query(ctx, `SELECT ip_list FROM config.hosts WHERE group_id=$1`, g.HostGroupID)
			if err != nil {
				return nil, err
			}
			if err := collect(rows); err != nil {
				return nil, err
			}
		} else if len(g.HostIDs) > 0 {
			rows, err := svc.srv.Store.Pool.Query(ctx, `SELECT ip_list FROM config.hosts WHERE id = ANY($1)`, g.HostIDs)
			if err != nil {
				return nil, err
			}
			if err := collect(rows); err != nil {
				return nil, err
			}
		}
		return HostIPsToCIDRs(ips), nil
	default:
		return nil, fmt.Errorf("unsupported acl group kind %q", g.Kind)
	}
}

// buildACLPreview validates port ownership and group existence, resolves the
// typed policy into CIDRs for the preview diff, and returns summary + diff.
func (svc *Service) buildACLPreview(ctx context.Context, target targetCheck, params map[string]any) (string, string, error) {
	portID, _ := params["port_id"].(string)
	mode, _ := params["mode"].(string)
	allowIDs := uniqueStrings(stringSliceFromAny(params["allow_group_ids"]))
	denyIDs := uniqueStrings(stringSliceFromAny(params["deny_group_ids"]))
	pool := svc.srv.Store.Pool

	var pd struct {
		ID          string
		HostID      string
		Proto       string
		BindAddr    string
		Port        int
		ProcessName string
	}
	err := pool.QueryRow(ctx, `SELECT id, host_id, proto, bind_addr, port, process_name FROM config.host_ports WHERE id=$1`, portID).
		Scan(&pd.ID, &pd.HostID, &pd.Proto, &pd.BindAddr, &pd.Port, &pd.ProcessName)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", "", newValidationError("validation_failed", "端口不存在或不属于目标主机")
	}
	if err != nil {
		return "", "", err
	}
	if pd.HostID != target.HostID {
		return "", "", newValidationError("validation_failed", "端口不属于目标主机")
	}

	allIDs := uniqueStrings(append(append([]string{}, allowIDs...), denyIDs...))
	groups := map[string]aclGroupRow{}
	if len(allIDs) > 0 {
		rows, err := pool.Query(ctx, `SELECT id, name, kind, cidrs_json, host_ids_json, COALESCE(host_group_id,'')
			FROM config.acl_groups WHERE id = ANY($1)`, allIDs)
		if err != nil {
			return "", "", err
		}
		for rows.Next() {
			var g aclGroupRow
			var cidrsRaw, hostsRaw []byte
			if err := rows.Scan(&g.ID, &g.Name, &g.Kind, &cidrsRaw, &hostsRaw, &g.HostGroupID); err != nil {
				rows.Close()
				return "", "", err
			}
			_ = json.Unmarshal(cidrsRaw, &g.CIDRs)
			_ = json.Unmarshal(hostsRaw, &g.HostIDs)
			groups[g.ID] = g
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return "", "", err
		}
		missing := make([]string, 0)
		for _, id := range allIDs {
			if _, ok := groups[id]; !ok {
				missing = append(missing, id)
			}
		}
		if len(missing) > 0 {
			return "", "", newValidationError("validation_failed", "引用的权限组不存在: %s", strings.Join(missing, ", "))
		}
	}

	allowNames := make([]string, 0, len(allowIDs))
	denyNames := make([]string, 0, len(denyIDs))
	allowCIDRs := make([]string, 0)
	denyCIDRs := make([]string, 0)
	for _, id := range allowIDs {
		g := groups[id]
		allowNames = append(allowNames, g.Name)
		cidrs, err := svc.resolveACLGroupCIDRs(ctx, g)
		if err != nil {
			return "", "", err
		}
		allowCIDRs = append(allowCIDRs, cidrs...)
	}
	for _, id := range denyIDs {
		g := groups[id]
		denyNames = append(denyNames, g.Name)
		cidrs, err := svc.resolveACLGroupCIDRs(ctx, g)
		if err != nil {
			return "", "", err
		}
		denyCIDRs = append(denyCIDRs, cidrs...)
	}

	summary, diff, err := BuildACLRulePreview(ACLRuleInput{
		HostName: target.HostName, HostID: target.HostID, PortID: pd.ID,
		Proto: pd.Proto, Port: pd.Port, BindAddr: pd.BindAddr, ProcessName: pd.ProcessName,
		Mode: mode, AllowGroupNames: allowNames, DenyGroupNames: denyNames,
		AllowCIDRs: allowCIDRs, DenyCIDRs: denyCIDRs,
	})
	if err != nil {
		return "", "", newValidationError("validation_failed", "无法生成端口访问策略预览: %v", err)
	}
	return summary, diff, nil
}
