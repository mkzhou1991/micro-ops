package actions

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"

	"github.com/jackc/pgx/v5"
	"github.com/mkzhou1991/micro-ops/internal/network"
)

func stringSliceParam(v any) []string {
	raw, ok := v.([]any)
	if !ok {
		if ss, ok2 := v.([]string); ok2 {
			return append([]string(nil), ss...)
		}
		return nil
	}
	out := make([]string, 0, len(raw))
	for _, item := range raw {
		if s, ok := item.(string); ok {
			if s = strings.TrimSpace(s); s != "" {
				out = append(out, s)
			}
		}
	}
	return out
}

// buildACLApplyPayload resolves the typed ACL intent through the network
// package and constructs the COMPLETE per-host entries list expected by the
// helper (which atomically rebuilds its dedicated nft table). Sending only the
// single changed port would drop the host's other port policies.
func (svc *Service) buildACLApplyPayload(ctx context.Context, hostID string, params map[string]any) (map[string]any, error) {
	portID, _ := params["port_id"].(string)
	mode, _ := params["mode"].(string)
	reason, _ := params["reason"].(string)
	intent, err := network.ValidateACLRequest(ctx, svc.srv.Store, hostID, portID, mode,
		stringSliceParam(params["allow_group_ids"]), stringSliceParam(params["deny_group_ids"]))
	if err != nil {
		return nil, err
	}
	intent.Reason = reason
	payload, err := network.BuildHostACLApplyPayload(ctx, svc.srv.Store, hostID, intent)
	if err != nil {
		return nil, err
	}
	return payload, nil
}

// recordACLOutcome persists the desired policy intent and an append-only
// revision row after the helper action completes. Failed results are recorded
// for audit but never advance the stored desired policy.
func (svc *Service) recordACLOutcome(ctx context.Context, jobID, hostID, reason string, params map[string]any, out targetOutcome) error {
	portID, _ := params["port_id"].(string)
	mode, _ := params["mode"].(string)
	intent, err := network.ValidateACLRequest(ctx, svc.srv.Store, hostID, portID, mode,
		stringSliceParam(params["allow_group_ids"]), stringSliceParam(params["deny_group_ids"]))
	if err != nil {
		return fmt.Errorf("resolve ACL policy for revision: %w", err)
	}
	intent.Reason = reason
	allowJSON, _ := json.Marshal(intent.AllowGroupIDs)
	denyJSON, _ := json.Marshal(intent.DenyGroupIDs)
	policyJSON := map[string]any{
		"port_id": intent.PortID, "host_id": intent.HostID, "proto": intent.Proto, "port": intent.Port,
		"mode": intent.Mode, "allow_group_ids": intent.AllowGroupIDs, "deny_group_ids": intent.DenyGroupIDs,
		"allow_cidrs": intent.AllowCIDRs, "deny_cidrs": intent.DenyCIDRs,
		"version": intent.Version, "reason": reason, "table": network.ACLTableName,
	}
	var actor string
	if err := svc.srv.Store.Pool.QueryRow(ctx, `SELECT requested_by FROM jobs.jobs WHERE id=$1`, jobID).Scan(&actor); err != nil {
		return err
	}
	return svc.srv.Store.InTx(ctx, func(tx pgx.Tx) error {
		if out.Status == TargetSuccess {
			if _, err := tx.Exec(ctx, `INSERT INTO config.port_acl_policies
				(port_id, host_id, mode, allow_group_ids_json, deny_group_ids_json, version, needs_reapply, reason, updated_by, updated_at)
				VALUES ($1,$2,$3,$4::jsonb,$5::jsonb,$6,false,$7,$8,now())
				ON CONFLICT (port_id) DO UPDATE SET
					host_id=EXCLUDED.host_id, mode=EXCLUDED.mode,
					allow_group_ids_json=EXCLUDED.allow_group_ids_json,
					deny_group_ids_json=EXCLUDED.deny_group_ids_json,
					version=EXCLUDED.version, needs_reapply=false,
					reason=EXCLUDED.reason, updated_by=EXCLUDED.updated_by, updated_at=now()`,
				intent.PortID, intent.HostID, intent.Mode, string(allowJSON), string(denyJSON),
				intent.Version, reason, actor); err != nil {
				return err
			}
			return network.RecordACLRevision(ctx, tx, hostID, intent.PortID, intent.Version, policyJSON, jobID, "applied", actor)
		}
		return network.RecordACLRevision(ctx, tx, hostID, intent.PortID, intent.Version, policyJSON, jobID, "failed", actor)
	})
}
