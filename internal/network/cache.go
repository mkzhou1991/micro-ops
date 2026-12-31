package network

import (
	"sort"
	"sync"
	"time"
)

const (
	// DefaultFlowPollInterval is the default per-host flow polling interval.
	DefaultFlowPollInterval = 2 * time.Second
	MinFlowPollInterval     = 1 * time.Second
	MaxFlowPollInterval     = 5 * time.Second
	// PortPollInterval is the port snapshot refresh interval (15s).
	PortPollInterval = 15 * time.Second
	// FlowSnapshotTTL is how long the last successful snapshot of an offline or
	// failing host is retained before it is treated as expired.
	FlowSnapshotTTL = 15 * time.Minute
	// PerHostFlowLimit is the maximum number of flows kept per host.
	PerHostFlowLimit = 2000
	// GlobalFlowLimit is the in-memory cap across all hosts.
	GlobalFlowLimit = 600_000
	// FlowListDefaultLimit / FlowListMaxLimit bound GET /network/flows.
	FlowListDefaultLimit = 100
	FlowListMaxLimit     = 2000
)

// CacheStats is exposed for debug/self-monitoring of the in-memory cache.
type CacheStats struct {
	FlowCount      int    `json:"flow_count"`
	HostCount      int    `json:"host_count"`
	DroppedEntries uint64 `json:"dropped_entries"`
	ExpiredEntries uint64 `json:"expired_entries"`
	MaxEntries     int    `json:"max_entries"`
	MaxPerHost     int    `json:"max_per_host"`
}

type hostSnapshot struct {
	hostID     string
	flows      []Flow
	byKey      map[string]int
	sampledAt  time.Time
	receivedAt time.Time
	expired    bool
}

// HostFlowsView is a read-only view of one host's latest snapshot.
type HostFlowsView struct {
	Flows     []Flow
	SampledAt time.Time
	Fresh     bool
	Exists    bool
	Expired   bool
}

// FlowCache keeps the latest successful flow snapshot per host entirely in
// memory. Nothing is written to disk, the database or VM. It enforces the
// per-host and global caps by evicting the oldest entries (by last_seen_at)
// and counts those evictions in dropped_entries.
type FlowCache struct {
	mu         sync.RWMutex
	maxEntries int
	maxPerHost int
	ttl        time.Duration
	hosts      map[string]*hostSnapshot
	byID       map[string]string
	total      int
	dropped    uint64
	expired    uint64
}

func NewFlowCache(maxEntries, maxPerHost int, ttl time.Duration) *FlowCache {
	if maxEntries <= 0 {
		maxEntries = GlobalFlowLimit
	}
	if maxPerHost <= 0 {
		maxPerHost = PerHostFlowLimit
	}
	if ttl <= 0 {
		ttl = FlowSnapshotTTL
	}
	return &FlowCache{
		maxEntries: maxEntries, maxPerHost: maxPerHost, ttl: ttl,
		hosts: map[string]*hostSnapshot{}, byID: map[string]string{},
	}
}

func (c *FlowCache) TTL() time.Duration {
	if c == nil || c.ttl <= 0 {
		return FlowSnapshotTTL
	}
	return c.ttl
}

func flowActivityBytes(f Flow) int64 { return f.BytesIn + f.BytesOut }

// sortFlowsForList orders flows by recent rate, then total bytes, then last
// seen time (all descending) with the deterministic flow id as final tie-break.
func sortFlowsForList(flows []Flow) {
	sort.SliceStable(flows, func(i, j int) bool {
		a, b := flows[i], flows[j]
		if a.RateBps != b.RateBps {
			return a.RateBps > b.RateBps
		}
		ab, bb := flowActivityBytes(a), flowActivityBytes(b)
		if ab != bb {
			return ab > bb
		}
		if !a.LastSeenAt.Equal(b.LastSeenAt) {
			return a.LastSeenAt.After(b.LastSeenAt)
		}
		return a.ID < b.ID
	})
}

// betterFlow reports whether a should be preferred over b for two
// observations of the same connection from the same host.
func betterFlow(a, b Flow) bool {
	ab, bb := flowActivityBytes(a), flowActivityBytes(b)
	if ab != bb {
		return ab > bb
	}
	if a.RateBps != b.RateBps {
		return a.RateBps > b.RateBps
	}
	return a.ID <= b.ID
}

// mergeDuplicateFlows merges two observations of the same connection within
// one host sample. The preferred (busier) observation supplies counters and
// process; first/last seen span both observations.
func mergeDuplicateFlows(a, b Flow) Flow {
	winner, other := a, b
	if betterFlow(b, a) {
		winner, other = b, a
	}
	if other.FirstSeenAt.Before(winner.FirstSeenAt) {
		winner.FirstSeenAt = other.FirstSeenAt
	}
	if other.LastSeenAt.After(winner.LastSeenAt) {
		winner.LastSeenAt = other.LastSeenAt
	}
	if winner.ProcessName == "" {
		winner.ProcessName = other.ProcessName
	}
	if winner.Service == "" {
		winner.Service = other.Service
	}
	if winner.ContainerID == "" {
		winner.ContainerID = other.ContainerID
	}
	if winner.PID == 0 {
		winner.PID = other.PID
	}
	if other.IntelHit && !winner.IntelHit {
		winner.IntelHit = true
		if winner.Verdict == "" || winner.Verdict == "normal" {
			winner.Verdict = "intel"
		}
	}
	if winner.RelatedThreatID == "" {
		winner.RelatedThreatID = other.RelatedThreatID
	}
	return winner
}

// mergeWithPrevious carries forward the earliest first_seen and the stable id
// of a connection already observed in the previous successful snapshot of the
// same host. Counters always come from the newest sample.
func mergeWithPrevious(incoming, prev Flow, hostID string) Flow {
	f := incoming
	if !prev.FirstSeenAt.IsZero() && (f.FirstSeenAt.IsZero() || prev.FirstSeenAt.Before(f.FirstSeenAt)) {
		f.FirstSeenAt = prev.FirstSeenAt
	}
	if f.LastSeenAt.Before(f.FirstSeenAt) {
		f.LastSeenAt = f.FirstSeenAt
	}
	if prev.LastSeenAt.After(f.LastSeenAt) {
		f.LastSeenAt = prev.LastSeenAt
	}
	if f.ProcessName == "" {
		f.ProcessName = prev.ProcessName
	}
	if f.ContainerID == "" {
		f.ContainerID = prev.ContainerID
	}
	if f.Service == "" {
		f.Service = prev.Service
	}
	if f.State == "" {
		f.State = prev.State
	}
	if f.PID == 0 {
		f.PID = prev.PID
	}
	f.ID = FlowID(hostID, f.SrcIP, f.SrcPort, f.DstIP, f.DstPort, f.Proto, f.FirstSeenAt)
	return f
}

// ReplaceHost atomically replaces one host's snapshot with a new successful
// sample. Flows absent from the new sample disappear; the earliest first_seen
// and the flow id of repeated connections stay stable.
func (c *FlowCache) ReplaceHost(hostID string, incoming []Flow, sampledAt, receivedAt time.Time) {
	if hostID == "" {
		return
	}
	if receivedAt.IsZero() {
		receivedAt = time.Now().UTC()
	}
	receivedAt = receivedAt.UTC()
	if sampledAt.IsZero() {
		sampledAt = receivedAt
	}
	sampledAt = sampledAt.UTC()

	c.mu.Lock()
	defer c.mu.Unlock()
	c.expireLocked(receivedAt)

	prev := c.hosts[hostID]
	var prevFresh *hostSnapshot
	if prev != nil && !prev.expired {
		prevFresh = prev
	}

	deduped := make([]Flow, 0, len(incoming))
	index := make(map[string]int, len(incoming))
	for _, raw := range incoming {
		f := raw
		if f.HostID != hostID || f.ID == "" {
			f.HostID = hostID
			f.ID = FlowID(f.HostID, f.SrcIP, f.SrcPort, f.DstIP, f.DstPort, f.Proto, f.FirstSeenAt)
		}
		key := flowKeyOf(f)
		if at, ok := index[key]; ok {
			deduped[at] = mergeDuplicateFlows(deduped[at], f)
			continue
		}
		index[key] = len(deduped)
		deduped = append(deduped, f)
	}
	if prevFresh != nil {
		prevByKey := make(map[string]Flow, len(prevFresh.flows))
		for _, pf := range prevFresh.flows {
			prevByKey[flowKeyOf(pf)] = pf
		}
		for i := range deduped {
			if pf, ok := prevByKey[flowKeyOf(deduped[i])]; ok {
				deduped[i] = mergeWithPrevious(deduped[i], pf, hostID)
			}
		}
	}
	// Rebuild the per-key index (ids may have changed above).
	index = make(map[string]int, len(deduped))
	for i, f := range deduped {
		index[flowKeyOf(f)] = i
	}
	if len(deduped) > c.maxPerHost {
		// Keep the busiest flows when a collector exceeds the per-host cap.
		sortFlowsForList(deduped)
		excess := len(deduped) - c.maxPerHost
		c.dropped += uint64(excess)
		deduped = deduped[:c.maxPerHost]
		index = make(map[string]int, len(deduped))
		for i, f := range deduped {
			index[flowKeyOf(f)] = i
		}
	}

	if prev != nil {
		for _, f := range prev.flows {
			delete(c.byID, f.ID)
		}
		c.total -= len(prev.flows)
	}
	snap := &hostSnapshot{hostID: hostID, flows: deduped, byKey: index, sampledAt: sampledAt, receivedAt: receivedAt}
	c.hosts[hostID] = snap
	c.total += len(deduped)
	for _, f := range deduped {
		c.byID[f.ID] = hostID
	}
	if c.total > c.maxEntries {
		c.evictLocked(c.total - c.maxEntries)
	}
}

func (c *FlowCache) rebuildKeysLocked(snap *hostSnapshot) {
	byKey := make(map[string]int, len(snap.flows))
	for i, f := range snap.flows {
		byKey[flowKeyOf(f)] = i
	}
	snap.byKey = byKey
}

// evictLocked removes need flows with the oldest last_seen_at across all hosts
// and increments dropped_entries for each removed flow.
func (c *FlowCache) evictLocked(need int) {
	if need <= 0 {
		return
	}
	type victim struct {
		hostID string
		id     string
		last   time.Time
		rate   float64
		bytes  int64
	}
	candidates := make([]victim, 0, c.total)
	for hid, snap := range c.hosts {
		if snap == nil || snap.expired {
			continue
		}
		for _, f := range snap.flows {
			candidates = append(candidates, victim{hostID: hid, id: f.ID, last: f.LastSeenAt, rate: f.RateBps, bytes: flowActivityBytes(f)})
		}
	}
	sort.Slice(candidates, func(i, j int) bool {
		a, b := candidates[i], candidates[j]
		if !a.last.Equal(b.last) {
			return a.last.Before(b.last)
		}
		if a.hostID != b.hostID {
			return a.hostID < b.hostID
		}
		return a.id < b.id
	})
	if need > len(candidates) {
		need = len(candidates)
	}
	victims := make(map[string]map[string]bool)
	for _, v := range candidates[:need] {
		set := victims[v.hostID]
		if set == nil {
			set = map[string]bool{}
			victims[v.hostID] = set
		}
		set[v.id] = true
	}
	for hid, set := range victims {
		snap := c.hosts[hid]
		if snap == nil {
			continue
		}
		kept := make([]Flow, 0, len(snap.flows))
		removed := 0
		for _, f := range snap.flows {
			if set[f.ID] {
				delete(c.byID, f.ID)
				removed++
				continue
			}
			kept = append(kept, f)
		}
		snap.flows = kept
		c.rebuildKeysLocked(snap)
		c.total -= removed
		c.dropped += uint64(removed)
	}
}

// expireLocked frees the flows of snapshots older than the TTL while keeping
// the snapshot metadata so callers can still report sampled_at + stale=true.
func (c *FlowCache) expireLocked(now time.Time) {
	for _, snap := range c.hosts {
		if snap == nil || snap.expired {
			continue
		}
		if now.Sub(snap.receivedAt) <= c.ttl {
			continue
		}
		for _, f := range snap.flows {
			delete(c.byID, f.ID)
		}
		c.expired += uint64(len(snap.flows))
		c.total -= len(snap.flows)
		snap.flows = nil
		snap.byKey = nil
		snap.expired = true
	}
}

// PruneExpired frees expired flow slices; safe to call periodically.
func (c *FlowCache) PruneExpired(now time.Time) {
	if c == nil {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.expireLocked(now.UTC())
}

// HostSnapshot returns the latest snapshot for one host. An expired snapshot
// yields an empty flow list with Fresh=false while SampledAt is preserved.
func (c *FlowCache) HostSnapshot(hostID string, now time.Time) HostFlowsView {
	if c == nil {
		return HostFlowsView{Exists: false}
	}
	c.mu.RLock()
	defer c.mu.RUnlock()
	snap := c.hosts[hostID]
	if snap == nil {
		return HostFlowsView{Exists: false}
	}
	fresh := !snap.expired && now.Sub(snap.receivedAt) <= c.ttl
	view := HostFlowsView{SampledAt: snap.sampledAt, Fresh: fresh, Exists: true, Expired: !fresh}
	if fresh {
		view.Flows = append([]Flow(nil), snap.flows...)
	}
	return view
}

// FlowsForHosts returns copies of all fresh flows for the given hosts plus the
// newest sampled_at among their fresh snapshots.
func (c *FlowCache) FlowsForHosts(hostIDs []string, now time.Time) ([]Flow, time.Time) {
	if c == nil {
		return nil, time.Time{}
	}
	c.mu.RLock()
	defer c.mu.RUnlock()
	out := []Flow{}
	var newest time.Time
	for _, hid := range hostIDs {
		snap := c.hosts[hid]
		if snap == nil || snap.expired || now.Sub(snap.receivedAt) > c.ttl {
			continue
		}
		out = append(out, snap.flows...)
		if snap.sampledAt.After(newest) {
			newest = snap.sampledAt
		}
	}
	return out, newest
}

// Find returns one fresh flow by id if its host is in the visible set.
func (c *FlowCache) Find(flowID string, visible map[string]bool, now time.Time) (Flow, bool) {
	if c == nil || flowID == "" {
		return Flow{}, false
	}
	c.mu.RLock()
	defer c.mu.RUnlock()
	hid, ok := c.byID[flowID]
	if !ok {
		return Flow{}, false
	}
	if visible != nil && !visible[hid] {
		return Flow{}, false
	}
	snap := c.hosts[hid]
	if snap == nil || snap.expired || now.Sub(snap.receivedAt) > c.ttl {
		return Flow{}, false
	}
	for _, f := range snap.flows {
		if f.ID == flowID {
			return f, true
		}
	}
	return Flow{}, false
}

// Stats reports current cache counters.
func (c *FlowCache) Stats() CacheStats {
	if c == nil {
		return CacheStats{}
	}
	c.mu.RLock()
	defer c.mu.RUnlock()
	return CacheStats{
		FlowCount: c.total, HostCount: len(c.hosts),
		DroppedEntries: c.dropped, ExpiredEntries: c.expired,
		MaxEntries: c.maxEntries, MaxPerHost: c.maxPerHost,
	}
}
