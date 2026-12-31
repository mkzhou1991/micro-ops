package processes

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/jackc/pgx/v5"
	"github.com/mkzhou1991/micro-ops/internal/api"
	"github.com/mkzhou1991/micro-ops/internal/auth"
)

// collectWorkers bounds concurrent processes.list RPCs during a polling cycle.
const collectWorkers = 8

// Service owns process snapshot collection and the read-only process routes.
type Service struct {
	srv       *api.Server
	now       func() time.Time
	mu        sync.Mutex
	hostLocks map[string]*sync.Mutex
}

// Register wires the process feature into the API server. Callers only need
// to invoke processes.Register(srv) before srv.Router()/srv.Start(ctx).
func Register(s *api.Server) {
	if s == nil {
		return
	}
	svc := &Service{srv: s, now: time.Now, hostLocks: map[string]*sync.Mutex{}}
	s.AddFeature(svc.routes, svc.Start)
}

// routes registers only read endpoints. There is intentionally no direct
// kill/refresh endpoint; terminating a process must go through /actions.
func (svc *Service) routes(r chi.Router) {
	r.Get("/hosts/{id}/processes", svc.srv.Require(auth.PermProcessesRead, svc.handleList))
	r.Get("/hosts/{id}/processes/{pid}", svc.srv.Require(auth.PermProcessesRead, svc.handleDetail))
}

type snapshot struct {
	Processes    []Process
	SampledAt    time.Time
	ProcessCount int
	ThreadCount  int
	ZombieCount  int
}

type hostInfo struct {
	ID     string
	Name   string
	Status string
}

// Start runs the background 15s collection loop until ctx is cancelled. Only
// online (approved) hosts are queried. A snapshot is refreshed only after a
// successful processes.list response while the host is still online; failures
// are logged and the previous snapshot is kept.
func (svc *Service) Start(ctx context.Context) {
	if svc == nil || svc.srv == nil || svc.srv.Store == nil || svc.srv.Store.Pool == nil {
		return
	}
	svc.collectAll(ctx)
	ticker := time.NewTicker(CollectInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			svc.collectAll(ctx)
		}
	}
}

func (svc *Service) collectAll(ctx context.Context) {
	if svc.srv.Proxy == nil {
		svc.logWarn("process snapshot collection skipped: agent proxy unavailable")
		return
	}
	rows, err := svc.srv.Store.Pool.Query(ctx, `SELECT id FROM config.hosts WHERE status='online' ORDER BY id`)
	if err != nil {
		if ctx.Err() == nil {
			svc.logWarn("process snapshot host query failed", "error", err)
		}
		return
	}
	var hostIDs []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			rows.Close()
			svc.logWarn("process snapshot host scan failed", "error", err)
			return
		}
		hostIDs = append(hostIDs, id)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		if ctx.Err() == nil {
			svc.logWarn("process snapshot host query failed", "error", err)
		}
		return
	}
	if len(hostIDs) == 0 {
		return
	}

	sem := make(chan struct{}, collectWorkers)
	var wg sync.WaitGroup
	for _, id := range hostIDs {
		if ctx.Err() != nil {
			break
		}
		select {
		case sem <- struct{}{}:
		case <-ctx.Done():
			break
		}
		if ctx.Err() != nil {
			break
		}
		wg.Add(1)
		go func(hostID string) {
			defer wg.Done()
			defer func() { <-sem }()
			if _, err := svc.refreshHost(ctx, hostID); err != nil {
				if ctx.Err() == nil {
					svc.logWarn("process snapshot collection failed", "host_id", hostID, "error", err)
				}
			}
		}(id)
	}
	wg.Wait()
}

// refreshHost calls processes.list for one host and persists the sanitized
// snapshot only if the host is still online. On any failure the existing
// snapshot row is left untouched.
func (svc *Service) refreshHost(ctx context.Context, hostID string) (*snapshot, error) {
	if svc.srv.Proxy == nil {
		return nil, errors.New("agent proxy unavailable")
	}
	callCtx, cancel := context.WithTimeout(ctx, RefreshTimeout)
	defer cancel()
	raw, err := svc.srv.Proxy.Command(callCtx, hostID, "processes.list", map[string]any{"limit": MaxProcesses}, RefreshTimeout)
	if err != nil {
		return nil, err
	}
	parsed, err := ParseSnapshot(raw)
	if err != nil {
		return nil, fmt.Errorf("parse processes.list: %w", err)
	}
	now := svc.nowUTC()
	ct, err := svc.srv.Store.Pool.Exec(ctx, `
		INSERT INTO config.host_process_snapshots
			(host_id, sampled_at, process_count, thread_count, zombie_count, payload_json)
		SELECT h.id, $2, $3, $4, $5, $6::jsonb
		FROM config.hosts h
		WHERE h.id = $1 AND h.status = 'online'
		ON CONFLICT (host_id) DO UPDATE SET
			sampled_at = EXCLUDED.sampled_at,
			process_count = EXCLUDED.process_count,
			thread_count = EXCLUDED.thread_count,
			zombie_count = EXCLUDED.zombie_count,
			payload_json = EXCLUDED.payload_json`,
		hostID, now, parsed.ProcessCount, parsed.ThreadCount, parsed.ZombieCount, string(parsed.Payload))
	if err != nil {
		return nil, err
	}
	if ct.RowsAffected() == 0 {
		return nil, errors.New("host is no longer online; snapshot not refreshed")
	}
	return &snapshot{
		Processes:    parsed.Processes,
		SampledAt:    now,
		ProcessCount: parsed.ProcessCount,
		ThreadCount:  parsed.ThreadCount,
		ZombieCount:  parsed.ZombieCount,
	}, nil
}

func (svc *Service) loadSnapshot(ctx context.Context, hostID string) (*snapshot, error) {
	var snap snapshot
	var payload []byte
	err := svc.srv.Store.Pool.QueryRow(ctx, `
		SELECT sampled_at, process_count, thread_count, zombie_count, payload_json
		FROM config.host_process_snapshots WHERE host_id=$1`, hostID).
		Scan(&snap.SampledAt, &snap.ProcessCount, &snap.ThreadCount, &snap.ZombieCount, &payload)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	procs, err := DecodePayload(payload)
	if err != nil {
		return nil, fmt.Errorf("decode process snapshot: %w", err)
	}
	snap.Processes = procs
	snap.SampledAt = snap.SampledAt.UTC()
	return &snap, nil
}

// snapshotForRequest returns the current snapshot for a GET request. For an
// online host it synchronously refreshes when there is no snapshot yet or the
// snapshot is older than 15s. A failed refresh keeps the old snapshot and is
// reported as refreshFailed so the response can be marked stale.
func (svc *Service) snapshotForRequest(ctx context.Context, hostID string, online bool) (snap *snapshot, refreshFailed bool, err error) {
	snap, err = svc.loadSnapshot(ctx, hostID)
	if err != nil {
		return nil, false, err
	}
	if !online {
		return snap, false, nil
	}
	now := svc.nowUTC()
	if snap != nil && now.Sub(snap.SampledAt) <= RefreshAfter {
		return snap, false, nil
	}

	mu := svc.hostLock(hostID)
	mu.Lock()
	defer mu.Unlock()

	// Another request may have refreshed while we waited for the lock.
	snap, err = svc.loadSnapshot(ctx, hostID)
	if err != nil {
		return nil, false, err
	}
	now = svc.nowUTC()
	if snap != nil && now.Sub(snap.SampledAt) <= RefreshAfter {
		return snap, false, nil
	}
	fresh, rerr := svc.refreshHost(ctx, hostID)
	if rerr != nil {
		if ctx.Err() == nil {
			svc.logWarn("on-demand process refresh failed; serving last snapshot", "host_id", hostID, "error", rerr)
		}
		return snap, true, nil
	}
	return fresh, false, nil
}

func (svc *Service) hostLock(hostID string) *sync.Mutex {
	svc.mu.Lock()
	defer svc.mu.Unlock()
	if svc.hostLocks == nil {
		svc.hostLocks = map[string]*sync.Mutex{}
	}
	mu, ok := svc.hostLocks[hostID]
	if !ok {
		mu = &sync.Mutex{}
		svc.hostLocks[hostID] = mu
	}
	return mu
}

func (svc *Service) loadHost(ctx context.Context, p *auth.Principal, hostID string) (*hostInfo, error) {
	clause, sargs := ScopeFilter(p, "h", 2)
	args := append([]any{hostID}, sargs...)
	var h hostInfo
	err := svc.srv.Store.Pool.QueryRow(ctx, `
		SELECT h.id, h.name, h.status FROM config.hosts h WHERE h.id=$1`+clause, args...).
		Scan(&h.ID, &h.Name, &h.Status)
	if err != nil {
		return nil, err
	}
	return &h, nil
}

func (svc *Service) handleList(w http.ResponseWriter, r *http.Request) {
	p, _ := auth.FromContext(r.Context())
	ctx := r.Context()
	hostID := chi.URLParam(r, "id")
	host, err := svc.loadHost(ctx, p, hostID)
	if errors.Is(err, pgx.ErrNoRows) {
		api.WriteError(w, r, http.StatusNotFound, "not_found", "主机不存在或不在当前账号范围内")
		return
	}
	if err != nil {
		svc.logError("load host for process list failed", "host_id", hostID, "error", err)
		api.WriteError(w, r, http.StatusInternalServerError, "internal_error", "进程快照查询失败")
		return
	}
	online := host.Status == "online"
	snap, refreshFailed, err := svc.snapshotForRequest(ctx, host.ID, online)
	if err != nil {
		svc.logError("load process snapshot failed", "host_id", hostID, "error", err)
		api.WriteError(w, r, http.StatusInternalServerError, "internal_error", "进程快照查询失败")
		return
	}

	q := r.URL.Query()
	sortBy := strings.TrimSpace(q.Get("sort"))
	filter := strings.TrimSpace(q.Get("filter"))
	qText := q.Get("q")
	limit := atoiDefault(q.Get("limit"), DefaultLimit)
	offset := atoiDefault(q.Get("offset"), 0)
	limit, offset = NormalizeLimitOffset(limit, offset)

	var all []Process
	if snap != nil {
		all = snap.Processes
	}
	filtered := FilterProcesses(all, filter, qText)
	SortProcesses(filtered, sortBy)
	items := Paginate(filtered, limit, offset)

	now := svc.nowUTC()
	var sampledAt any
	stale := true
	processCount, threadCount, zombieCount := 0, 0, 0
	if snap != nil {
		t := snap.SampledAt
		sampledAt = t
		processCount, threadCount, zombieCount = snap.ProcessCount, snap.ThreadCount, snap.ZombieCount
		stale = IsStale(online, &t, now) || refreshFailed
	}
	api.WriteJSON(w, http.StatusOK, map[string]any{
		"processes":     items,
		"total":         len(filtered),
		"sampled_at":    sampledAt,
		"process_count": processCount,
		"thread_count":  threadCount,
		"zombie_count":  zombieCount,
		"stale":         stale,
		"host_online":   online,
	})
}

func (svc *Service) handleDetail(w http.ResponseWriter, r *http.Request) {
	p, _ := auth.FromContext(r.Context())
	ctx := r.Context()
	hostID := chi.URLParam(r, "id")
	host, err := svc.loadHost(ctx, p, hostID)
	if errors.Is(err, pgx.ErrNoRows) {
		api.WriteError(w, r, http.StatusNotFound, "not_found", "主机不存在或不在当前账号范围内")
		return
	}
	if err != nil {
		svc.logError("load host for process detail failed", "host_id", hostID, "error", err)
		api.WriteError(w, r, http.StatusInternalServerError, "internal_error", "进程详情查询失败")
		return
	}
	online := host.Status == "online"

	pidRaw := chi.URLParam(r, "pid")
	pid, perr := strconv.Atoi(strings.TrimSpace(pidRaw))
	if perr != nil || pid < 0 {
		api.WriteError(w, r, http.StatusNotFound, "not_found", "进程不存在或已退出")
		return
	}

	snap, refreshFailed, err := svc.snapshotForRequest(ctx, host.ID, online)
	if err != nil {
		svc.logError("load process snapshot failed", "host_id", hostID, "error", err)
		api.WriteError(w, r, http.StatusInternalServerError, "internal_error", "进程详情查询失败")
		return
	}
	if snap == nil {
		api.WriteError(w, r, http.StatusNotFound, "not_found", "进程不存在或已退出")
		return
	}
	var proc *Process
	var parent *Process
	for i := range snap.Processes {
		if snap.Processes[i].PID == pid && proc == nil {
			proc = &snap.Processes[i]
		}
	}
	if proc == nil {
		api.WriteError(w, r, http.StatusNotFound, "not_found", "进程不存在或已退出")
		return
	}
	for i := range snap.Processes {
		if snap.Processes[i].PID == proc.PPID {
			parent = &snap.Processes[i]
			break
		}
	}
	var parentOut any
	if parent != nil {
		parentOut = map[string]any{
			"pid": parent.PID, "ppid": parent.PPID, "name": parent.Name, "cmd_masked": parent.CmdMasked,
		}
	}
	now := svc.nowUTC()
	sampledAt := snap.SampledAt
	stale := IsStale(online, &sampledAt, now) || refreshFailed
	api.WriteJSON(w, http.StatusOK, map[string]any{
		"process":       *proc,
		"parent":        parentOut,
		"sampled_at":    sampledAt,
		"stale":         stale,
		"host_id":       host.ID,
		"host_online":   online,
		"related_flows": []any{},
	})
}

func (svc *Service) logWarn(msg string, args ...any) {
	if svc != nil && svc.srv != nil && svc.srv.Log != nil {
		svc.srv.Log.Warn(msg, args...)
	}
}

func (svc *Service) nowUTC() time.Time {
	if svc != nil && svc.now != nil {
		return svc.now().UTC()
	}
	return time.Now().UTC()
}

func (svc *Service) logError(msg string, args ...any) {
	if svc != nil && svc.srv != nil && svc.srv.Log != nil {
		svc.srv.Log.Error(msg, args...)
	}
}

func atoiDefault(s string, d int) int {
	s = strings.TrimSpace(s)
	if s == "" {
		return d
	}
	n, err := strconv.Atoi(s)
	if err != nil {
		return d
	}
	return n
}
