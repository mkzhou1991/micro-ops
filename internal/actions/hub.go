package actions

import (
	"context"
	"encoding/json"
	"sort"
	"sync"
	"time"

	"github.com/mkzhou1991/micro-ops/internal/auth"
)

type sseMessage struct {
	Event string
	Data  []byte
}

type hubEvent struct {
	Type         string
	JobID        string
	RequestedBy  string
	TargetGroups []string
	Payload      map[string]any
}

type hubSubscriber struct {
	id        uint64
	ch        chan sseMessage
	jobID     string
	principal *auth.Principal
}

// Hub is a small in-memory fan-out for job SSE events. Publishing is
// non-blocking: slow subscribers drop events instead of stalling workers.
type Hub struct {
	mu   sync.Mutex
	next uint64
	subs map[uint64]*hubSubscriber
}

func NewHub() *Hub {
	return &Hub{subs: map[uint64]*hubSubscriber{}}
}

func clonePrincipal(p *auth.Principal) *auth.Principal {
	if p == nil {
		return nil
	}
	cp := *p
	cp.ScopeGroups = make(map[string]bool, len(p.ScopeGroups))
	for k, v := range p.ScopeGroups {
		cp.ScopeGroups[k] = v
	}
	cp.Permissions = make(map[string]bool, len(p.Permissions))
	for k, v := range p.Permissions {
		cp.Permissions[k] = v
	}
	return &cp
}

// CanViewJob implements job visibility: global/admin sees everything; a user
// sees jobs they requested or jobs whose targets all fall in their scope.
func CanViewJob(p *auth.Principal, requestedBy string, targetGroups []string) bool {
	if p == nil {
		return false
	}
	if p.Role == "admin" || p.HasGlobalScope() {
		return true
	}
	if requestedBy != "" && requestedBy == p.UserID {
		return true
	}
	if len(targetGroups) == 0 {
		return false
	}
	for _, g := range targetGroups {
		if g == "" || !p.ScopeGroups[g] {
			return false
		}
	}
	return true
}

// Subscribe registers a filtered SSE subscriber. An empty jobID subscribes to
// all visible jobs. The returned cancel function is idempotent.
func (h *Hub) Subscribe(p *auth.Principal, jobID string) (<-chan sseMessage, func()) {
	sub := &hubSubscriber{
		ch:        make(chan sseMessage, 64),
		jobID:     jobID,
		principal: clonePrincipal(p),
	}
	h.mu.Lock()
	h.next++
	sub.id = h.next
	h.subs[sub.id] = sub
	h.mu.Unlock()
	var once sync.Once
	cancel := func() {
		once.Do(func() {
			h.mu.Lock()
			delete(h.subs, sub.id)
			h.mu.Unlock()
		})
	}
	return sub.ch, cancel
}

// Publish sends an event to every matching subscriber without blocking.
func (h *Hub) Publish(ev hubEvent) {
	if h == nil {
		return
	}
	payload, err := json.Marshal(ev.Payload)
	if err != nil {
		return
	}
	msg := sseMessage{Event: ev.Type, Data: payload}
	h.mu.Lock()
	defer h.mu.Unlock()
	for _, sub := range h.subs {
		if sub.jobID != "" && sub.jobID != ev.JobID {
			continue
		}
		if !CanViewJob(sub.principal, ev.RequestedBy, ev.TargetGroups) {
			continue
		}
		select {
		case sub.ch <- msg:
		default:
		}
	}
}

func (h *Hub) SubscriberCount() int {
	h.mu.Lock()
	defer h.mu.Unlock()
	return len(h.subs)
}

type eventMeta struct {
	RequestedBy  string
	TargetGroups []string
}

func metaFromChecks(userID string, checks []targetCheck) eventMeta {
	seen := map[string]bool{}
	groups := make([]string, 0, len(checks))
	for _, c := range checks {
		if !seen[c.GroupID] {
			seen[c.GroupID] = true
			groups = append(groups, c.GroupID)
		}
	}
	sort.Strings(groups)
	return eventMeta{RequestedBy: userID, TargetGroups: groups}
}

func (svc *Service) publish(evType, jobID, status string, meta eventMeta, extra map[string]any) {
	payload := map[string]any{
		"type":   evType,
		"job_id": jobID,
		"status": status,
		"ts":     time.Now().UTC().Format(time.RFC3339Nano),
	}
	for k, v := range extra {
		payload[k] = v
	}
	svc.hub.Publish(hubEvent{
		Type: evType, JobID: jobID, RequestedBy: meta.RequestedBy, TargetGroups: meta.TargetGroups, Payload: payload,
	})
}

func (svc *Service) loadEventMeta(ctx context.Context, jobID string) (eventMeta, error) {
	var meta eventMeta
	pctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 3*time.Second)
	defer cancel()
	if err := svc.srv.Store.Pool.QueryRow(pctx, `SELECT requested_by FROM jobs.jobs WHERE id=$1`, jobID).Scan(&meta.RequestedBy); err != nil {
		return meta, err
	}
	rows, err := svc.srv.Store.Pool.Query(pctx, `
		SELECT DISTINCT COALESCE(h.group_id,'')
		FROM jobs.job_targets t LEFT JOIN config.hosts h ON h.id=t.host_id
		WHERE t.job_id=$1`, jobID)
	if err != nil {
		return meta, err
	}
	defer rows.Close()
	for rows.Next() {
		var g string
		if err := rows.Scan(&g); err != nil {
			return meta, err
		}
		meta.TargetGroups = append(meta.TargetGroups, g)
	}
	sort.Strings(meta.TargetGroups)
	return meta, rows.Err()
}
