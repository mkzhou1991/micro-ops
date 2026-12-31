package network

import (
	"context"
	"encoding/json"
	"log/slog"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/jackc/pgx/v5"
	"github.com/mkzhou1991/micro-ops/internal/api"
	"github.com/mkzhou1991/micro-ops/internal/audit"
	"github.com/mkzhou1991/micro-ops/internal/auth"
	"github.com/mkzhou1991/micro-ops/internal/ids"
)

const (
	flowPollCommandTimeout = 3 * time.Second
	portPollCommandTimeout = 5 * time.Second
	maxPollConcurrency     = 16
)

// Service owns the in-memory flow cache and the network/port/ACL API handlers.
type Service struct {
	srv          *api.Server
	cache        *FlowCache
	log          *slog.Logger
	pollInterval time.Duration
	portInterval time.Duration
	now          func() time.Time
	sem          chan struct{}
}

// NewService builds the network service. The flow poll interval defaults to
// 2s and can be overridden with MICROMGR_FLOW_POLL_INTERVAL (clamped to 1–5s).
func NewService(s *api.Server) *Service {
	log := slog.Default()
	if s != nil && s.Log != nil {
		log = s.Log
	}
	return &Service{
		srv:          s,
		cache:        NewFlowCache(GlobalFlowLimit, PerHostFlowLimit, FlowSnapshotTTL),
		log:          log.With("component", "network"),
		pollInterval: flowPollIntervalFromEnv(),
		portInterval: PortPollInterval,
		now:          func() time.Time { return time.Now().UTC() },
		sem:          make(chan struct{}, maxPollConcurrency),
	}
}

// Register wires the network module into the API server. The lead calls
// network.Register(srv) before srv.Start(ctx).
func Register(s *api.Server) {
	svc := NewService(s)
	s.AddFeature(svc.routes, svc.Start)
}

func flowPollIntervalFromEnv() time.Duration {
	raw := strings.TrimSpace(os.Getenv("MICROMGR_FLOW_POLL_INTERVAL"))
	if raw == "" {
		return DefaultFlowPollInterval
	}
	var d time.Duration
	if n, err := strconv.Atoi(raw); err == nil {
		d = time.Duration(n) * time.Second
	} else if pd, err := time.ParseDuration(raw); err == nil {
		d = pd
	} else {
		return DefaultFlowPollInterval
	}
	if d < MinFlowPollInterval {
		d = MinFlowPollInterval
	}
	if d > MaxFlowPollInterval {
		d = MaxFlowPollInterval
	}
	return d
}

// FlowCache exposes the in-memory cache for debug/self-monitoring and tests.
func (svc *Service) FlowCache() *FlowCache { return svc.cache }

func (svc *Service) routes(r chi.Router) {
	r.Get("/network/flows", svc.srv.Require(auth.PermNetworkFlowsRead, svc.handleListFlows))
	r.Get("/network/flows/{flow_id}", svc.srv.Require(auth.PermNetworkFlowsRead, svc.handleGetFlow))
	r.Get("/network/topology", svc.srv.Require(auth.PermNetworkFlowsRead, svc.handleTopology))
	r.Get("/hosts/{id}/network/flows", svc.srv.Require(auth.PermHostsRead, svc.srv.Require(auth.PermNetworkFlowsRead, svc.handleHostFlows)))

	r.Get("/ports", svc.srv.Require(auth.PermNetworkRead, svc.handleListPorts))
	r.Get("/hosts/{id}/ports", svc.srv.Require(auth.PermNetworkRead, svc.handleHostPorts))
	r.Post("/hosts/{id}/ports/{port_id}/baseline", svc.srv.Require(auth.PermPortBaseline, svc.handleSetPortBaseline))

	r.Get("/acl-groups", svc.srv.Require(auth.PermNetworkRead, svc.handleListACLGroups))
	r.Post("/acl-groups", svc.srv.Require(auth.PermPortACLManage, svc.handleCreateACLGroup))
	r.Patch("/acl-groups/{id}", svc.srv.Require(auth.PermPortACLManage, svc.handlePatchACLGroup))
	r.Delete("/acl-groups/{id}", svc.srv.Require(auth.PermPortACLManage, svc.handleDeleteACLGroup))
	r.Get("/ports/{port_id}/acl", svc.srv.Require(auth.PermNetworkRead, svc.handleGetPortACL))
	r.Get("/ports/{port_id}/acl/revisions", svc.srv.Require(auth.PermNetworkRead, svc.handleListPortACLRevisions))
}

// Start runs the flow and port pollers until ctx is cancelled.
func (svc *Service) Start(ctx context.Context) {
	if ctx == nil {
		ctx = context.Background()
	}
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		svc.flowLoop(ctx)
	}()
	go func() {
		defer wg.Done()
		svc.portLoop(ctx)
	}()
	wg.Wait()
}

func (svc *Service) flowLoop(ctx context.Context) {
	svc.pollFlowsOnce(ctx)
	ticker := time.NewTicker(svc.pollInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			if ctx.Err() != nil {
				return
			}
			svc.pollFlowsOnce(ctx)
		}
	}
}

func (svc *Service) portLoop(ctx context.Context) {
	svc.pollPortsOnce(ctx)
	ticker := time.NewTicker(svc.portInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			if ctx.Err() != nil {
				return
			}
			svc.pollPortsOnce(ctx)
		}
	}
}

func (svc *Service) acquirePoll(ctx context.Context) bool {
	select {
	case svc.sem <- struct{}{}:
		return ctx.Err() == nil
	case <-ctx.Done():
		return false
	}
}

func (svc *Service) releasePoll() { <-svc.sem }

func (svc *Service) pollFlowsOnce(ctx context.Context) {
	if svc.srv == nil || svc.srv.Proxy == nil || svc.srv.Store == nil || svc.srv.Store.Pool == nil {
		return
	}
	svc.cache.PruneExpired(svc.now())
	hosts, err := svc.loadHostRefs(ctx, nil)
	if err != nil {
		if ctx.Err() == nil {
			svc.log.Warn("list hosts for flow poll failed", "error", err)
		}
		return
	}
	targets := make([]hostRef, 0, len(hosts))
	for _, h := range hosts {
		if h.Status == "online" || h.Online {
			targets = append(targets, h)
		}
	}
	var wg sync.WaitGroup
	for _, h := range targets {
		if ctx.Err() != nil {
			break
		}
		hv := h
		wg.Add(1)
		go func() {
			defer wg.Done()
			if !svc.acquirePoll(ctx) {
				return
			}
			defer svc.releasePoll()
			cctx, cancel := context.WithTimeout(ctx, flowPollCommandTimeout)
			defer cancel()
			raw, cmdErr := svc.srv.Proxy.Command(cctx, hv.ID, "network.flows", map[string]any{"limit": PerHostFlowLimit}, flowPollCommandTimeout)
			if cmdErr != nil {
				if ctx.Err() == nil {
					svc.log.Debug("network flow poll failed; keeping last snapshot", "host_id", hv.ID, "error", cmdErr)
				}
				return
			}
			receivedAt := svc.now()
			flows, sampledAt, collector, invalid, parseErr := parseFlowsPayload(raw, hv.ID, "helper", receivedAt)
			if parseErr != nil {
				svc.log.Warn("network flow payload parse failed; keeping last snapshot", "host_id", hv.ID, "error", parseErr)
				return
			}
			if invalid > 0 {
				svc.log.Debug("network flow payload contained invalid entries", "host_id", hv.ID, "invalid", invalid)
			}
			_ = collector
			svc.cache.ReplaceHost(hv.ID, flows, sampledAt, receivedAt)
		}()
	}
	wg.Wait()
	if ctx.Err() == nil {
		st := svc.cache.Stats()
		svc.log.Debug("network flow poll cycle finished", "hosts", len(targets), "flow_count", st.FlowCount, "dropped_entries", st.DroppedEntries)
	}
}

func (svc *Service) pollPortsOnce(ctx context.Context) {
	if svc.srv == nil || svc.srv.Proxy == nil || svc.srv.Store == nil || svc.srv.Store.Pool == nil {
		return
	}
	hosts, err := svc.loadHostRefs(ctx, nil)
	if err != nil {
		if ctx.Err() == nil {
			svc.log.Warn("list hosts for port poll failed", "error", err)
		}
		return
	}
	targets := make([]hostRef, 0, len(hosts))
	for _, h := range hosts {
		if h.Status == "online" || h.Online {
			targets = append(targets, h)
		}
	}
	type portResult struct {
		hostID string
		obs    []PortObs
	}
	results := make(chan portResult, len(targets))
	var wg sync.WaitGroup
	for _, h := range targets {
		if ctx.Err() != nil {
			break
		}
		hv := h
		wg.Add(1)
		go func() {
			defer wg.Done()
			if !svc.acquirePoll(ctx) {
				return
			}
			defer svc.releasePoll()
			cctx, cancel := context.WithTimeout(ctx, portPollCommandTimeout)
			defer cancel()
			raw, cmdErr := svc.srv.Proxy.Command(cctx, hv.ID, "network.ports", map[string]any{}, portPollCommandTimeout)
			if cmdErr != nil {
				if ctx.Err() == nil {
					svc.log.Debug("network port poll failed; keeping last presence", "host_id", hv.ID, "error", cmdErr)
				}
				return
			}
			obs, parseErr := parsePortsPayload(raw)
			if parseErr != nil {
				svc.log.Warn("network port payload parse failed; keeping last presence", "host_id", hv.ID, "error", parseErr)
				return
			}
			results <- portResult{hostID: hv.ID, obs: obs}
		}()
	}
	wg.Wait()
	close(results)
	for res := range results {
		if ctx.Err() != nil {
			return
		}
		if syncErr := svc.syncPorts(ctx, res.hostID, res.obs); syncErr != nil {
			if ctx.Err() == nil {
				svc.log.Warn("network port sync failed", "host_id", res.hostID, "error", syncErr)
			}
		}
	}
}

func nullablePortPID(pid int) any {
	if pid <= 0 {
		return nil
	}
	return pid
}

// syncPorts atomically synchronises one host's port snapshot into
// config.host_ports. Existing rows keep id/baseline/first_seen_at; ports absent
// from the successful snapshot become present=false; newly discovered ports
// get a pt_* id and an 'added' baseline event. Baselines are never auto-set.
func (svc *Service) syncPorts(ctx context.Context, hostID string, snapshot []PortObs) error {
	now := svc.now()
	return svc.srv.Store.InTx(ctx, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT id, host_id, proto, bind_addr, port, COALESCE(pid,0),
			process_name, container_id, exposed, present, baseline, baseline_reason
			FROM config.host_ports WHERE host_id=$1 FOR UPDATE`, hostID)
		if err != nil {
			return err
		}
		existing := make([]PortRow, 0)
		for rows.Next() {
			var r PortRow
			if err := rows.Scan(&r.ID, &r.HostID, &r.Proto, &r.BindAddr, &r.Port, &r.PID,
				&r.ProcessName, &r.ContainerID, &r.Exposed, &r.Present, &r.Baseline, &r.BaselineReason); err != nil {
				rows.Close()
				return err
			}
			existing = append(existing, r)
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return err
		}

		plan := PlanPortSync(hostID, existing, snapshot, now, func() string { return ids.New("pt") })
		if len(plan.Upserts) == 0 && len(plan.Missing) == 0 {
			return nil
		}
		if _, err := tx.Exec(ctx, `UPDATE config.host_ports SET present=false WHERE host_id=$1 AND present=true`, hostID); err != nil {
			return err
		}
		for _, up := range plan.Upserts {
			if _, err := tx.Exec(ctx, `INSERT INTO config.host_ports
				(id, host_id, proto, bind_addr, port, process_name, pid, container_id, exposed, present, first_seen_at, last_seen_at)
				VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,true,$10,$10)
				ON CONFLICT (host_id, proto, bind_addr, port) DO UPDATE SET
					process_name=EXCLUDED.process_name, pid=EXCLUDED.pid, container_id=EXCLUDED.container_id,
					exposed=EXCLUDED.exposed, present=true, last_seen_at=EXCLUDED.last_seen_at`,
				up.ID, hostID, up.Proto, up.BindAddr, up.Port, up.ProcessName, nullablePortPID(up.PID),
				up.ContainerID, up.Exposed, up.FirstSeenAt); err != nil {
				return err
			}
		}
		for _, added := range plan.Added {
			detail, _ := json.Marshal(map[string]any{
				"port_id": added.ID, "proto": added.Proto, "bind_addr": added.BindAddr, "port": added.Port,
				"process_name": added.ProcessName, "pid": added.PID, "container_id": added.ContainerID,
				"exposed": added.Exposed,
			})
			if _, err := tx.Exec(ctx, `INSERT INTO config.port_baseline_events
				(id, host_id, proto, port, event_type, detail_json, actor)
				VALUES ($1,$2,$3,$4,'added',$5::jsonb,$6)`,
				ids.New("pbe"), hostID, added.Proto, added.Port, string(detail), "collector"); err != nil {
				return err
			}
		}
		for _, missing := range plan.Missing {
			if !missing.Baseline {
				continue
			}
			detail, _ := json.Marshal(map[string]any{
				"port_id": missing.ID, "proto": missing.Proto, "bind_addr": missing.BindAddr, "port": missing.Port,
				"process_name": missing.ProcessName, "baseline_reason": missing.BaselineReason,
			})
			if _, err := tx.Exec(ctx, `INSERT INTO config.port_baseline_events
				(id, host_id, proto, port, event_type, detail_json, actor)
				VALUES ($1,$2,$3,$4,'baseline_removed',$5::jsonb,$6)`,
				ids.New("pbe"), hostID, missing.Proto, missing.Port, string(detail), "system"); err != nil {
				return err
			}
			ev := audit.Event{
				ActorType: "system", ActorName: "system", Action: "PORT_BASELINE_REMOVED",
				TargetType: "port", TargetID: missing.ID, HostID: hostID, Result: "success",
				Params: map[string]any{
					"port_id": missing.ID, "host_id": hostID, "proto": missing.Proto,
					"bind_addr": missing.BindAddr, "port": missing.Port,
					"process_name": missing.ProcessName, "reason": "基线端口已不再监听",
				},
			}
			if err := audit.Insert(ctx, tx, ev); err != nil {
				return err
			}
		}
		return nil
	})
}

// hostRef is the scope-checked view of one approved host.
type hostRef struct {
	ID          string
	Name        string
	DisplayName string
	Role        string
	Status      string
	GroupID     string
	IPs         []string
	Online      bool
}

func decodeHostIPs(ipRaw, infoRaw []byte) []string {
	ips := []string{}
	if len(ipRaw) > 0 {
		_ = json.Unmarshal(ipRaw, &ips)
	}
	if len(ips) > 0 {
		return ips
	}
	if len(infoRaw) > 0 {
		var info map[string]any
		if err := json.Unmarshal(infoRaw, &info); err == nil {
			if arr, ok := info["ip_addresses"].([]any); ok {
				for _, it := range arr {
					if s, ok := it.(string); ok && strings.TrimSpace(s) != "" {
						ips = append(ips, s)
					}
				}
			}
		}
	}
	return ips
}

// loadHostRefs lists approved hosts (status online/offline), optionally
// restricted to the given host groups. scopeGroups == nil means global.
func (svc *Service) loadHostRefs(ctx context.Context, scopeGroups []string) ([]hostRef, error) {
	query := `SELECT h.id, h.name, h.display_name, h.role, h.status, COALESCE(h.group_id,''),
		h.ip_list, h.host_info
		FROM config.hosts h
		WHERE h.status IN ('online','offline')`
	args := []any{}
	if scopeGroups != nil {
		query += ` AND h.group_id = ANY($1)`
		args = append(args, scopeGroups)
	}
	query += ` ORDER BY h.name ASC, h.id ASC`
	rows, err := svc.srv.Store.Pool.Query(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]hostRef, 0)
	for rows.Next() {
		var h hostRef
		var ipRaw, infoRaw []byte
		if err := rows.Scan(&h.ID, &h.Name, &h.DisplayName, &h.Role, &h.Status, &h.GroupID, &ipRaw, &infoRaw); err != nil {
			return nil, err
		}
		h.IPs = decodeHostIPs(ipRaw, infoRaw)
		h.Online = h.Status == "online" || (svc.srv.Proxy != nil && svc.srv.Proxy.Online(h.ID))
		out = append(out, h)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return out, nil
}

// visibleHosts returns the approved hosts inside the principal's host-group
// scope. A nil principal sees nothing.
func (svc *Service) visibleHosts(ctx context.Context, p *auth.Principal) ([]hostRef, map[string]hostRef, error) {
	if p == nil {
		return []hostRef{}, map[string]hostRef{}, nil
	}
	var groups []string
	if !p.HasGlobalScope() {
		groups = make([]string, 0, len(p.ScopeGroups))
		for g := range p.ScopeGroups {
			groups = append(groups, g)
		}
		if len(groups) == 0 {
			return []hostRef{}, map[string]hostRef{}, nil
		}
	}
	hosts, err := svc.loadHostRefs(ctx, groups)
	if err != nil {
		return nil, nil, err
	}
	byID := make(map[string]hostRef, len(hosts))
	for _, h := range hosts {
		byID[h.ID] = h
	}
	return hosts, byID, nil
}

// scopeHostSet returns the visible host ID set for a scoped principal, or nil
// for a global principal (meaning "no filtering"). It is used to avoid
// disclosing out-of-scope host names in ACL group member lists.
func (svc *Service) scopeHostSet(ctx context.Context, p *auth.Principal) (map[string]bool, error) {
	if p != nil && p.HasGlobalScope() {
		return nil, nil
	}
	_, byID, err := svc.visibleHosts(ctx, p)
	if err != nil {
		return nil, err
	}
	set := make(map[string]bool, len(byID))
	for id := range byID {
		set[id] = true
	}
	return set, nil
}
