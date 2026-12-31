package network

import (
	"crypto/sha1"
	"encoding/hex"
	"net"
	"sort"
	"time"
)

// TopoHostInfo is the minimal visible-host description used to build the
// topology. Only hosts in the caller's scope are ever supplied.
type TopoHostInfo struct {
	ID     string
	Name   string
	Status string
	Role   string
	IPs    []string
	Online bool
}

type Topology struct {
	SampledAt time.Time      `json:"sampled_at"`
	RefreshMS int            `json:"refresh_ms"`
	Nodes     []TopologyNode `json:"nodes"`
	Edges     []TopologyEdge `json:"edges"`
}

type TopologyNode struct {
	ID     string `json:"id"`
	Name   string `json:"name"`
	Status string `json:"status"`
	Role   string `json:"role"`
	IP     string `json:"ip"`
}

type TopologyEdge struct {
	ID          string   `json:"id"`
	SrcHostID   string   `json:"src_host_id"`
	DstHostID   string   `json:"dst_host_id"`
	SrcName     string   `json:"src_name"`
	DstName     string   `json:"dst_name"`
	RateBps     float64  `json:"rate_bps"`
	Connections int      `json:"connections"`
	Packets     int64    `json:"packets"`
	Bytes       int64    `json:"bytes"`
	Processes   []string `json:"processes"`
	ThreatIDs   []string `json:"threat_ids"`
	Verdict     string   `json:"verdict"`
}

// PortKey identifies the listening port of one host for exposure lookups.
type PortKey struct {
	HostID string
	Proto  string
	Port   int
}

// PortExposure summarizes host_ports flags for one (host, proto, port).
type PortExposure struct {
	Exposed  bool // any bind address exposed
	Baseline bool // all rows are marked baseline
}

// TopoEdgeID is the stable edge identifier derived from the host pair.
func TopoEdgeID(srcHostID, dstHostID string) string {
	sum := sha1.Sum([]byte(srcHostID + "|" + dstHostID))
	return "edge_" + hex.EncodeToString(sum[:])[:16]
}

func isUsableHostIP(raw string) (string, net.IP, bool) {
	c := canonicalIP(raw)
	if c == "" {
		return "", nil, false
	}
	ip := net.ParseIP(c)
	if ip == nil || ip.IsLoopback() || ip.IsUnspecified() {
		return "", nil, false
	}
	return c, ip, true
}

// pickPrimaryIP chooses the last known host IP: first non-loopback IPv4, else
// first non-loopback IP, else the first IP of any kind.
func pickPrimaryIP(ips []string) string {
	first := ""
	firstNonLoop := ""
	firstV4 := ""
	for _, raw := range ips {
		c := canonicalIP(raw)
		if c == "" {
			continue
		}
		if first == "" {
			first = c
		}
		ip := net.ParseIP(c)
		if ip == nil || ip.IsLoopback() || ip.IsUnspecified() {
			continue
		}
		if firstNonLoop == "" {
			firstNonLoop = c
		}
		if firstV4 == "" && ip.To4() != nil {
			firstV4 = c
		}
	}
	if firstV4 != "" {
		return firstV4
	}
	if firstNonLoop != "" {
		return firstNonLoop
	}
	return first
}

// BuildTopology aggregates the in-memory flow snapshots of visible hosts into
// a directed managed-host topology.
//
//   - nodes: every supplied (visible, approved) host, including offline ones.
//   - edges: only flows where both src_ip and dst_ip belong to a supplied
//     managed host; loop and external-peer flows never enter the graph.
//   - dual-end observations of the same connection (host A out / host B in) are
//     deduplicated by the 5-tuple + proto; counters/rate come from the preferred
//     observation (online side first), processes and threat_ids are merged.
//   - verdict: intel > exposed (exposed or non-baseline port) > normal.
func BuildTopology(hosts []TopoHostInfo, flows []Flow, exposures map[PortKey]PortExposure,
	portThreats map[PortKey][]string, now time.Time, refreshMS int) Topology {
	if refreshMS <= 0 {
		refreshMS = int(DefaultFlowPollInterval.Milliseconds())
	}
	topo := Topology{
		SampledAt: now.UTC(), RefreshMS: refreshMS,
		Nodes: make([]TopologyNode, 0, len(hosts)), Edges: []TopologyEdge{},
	}
	hostByID := make(map[string]TopoHostInfo, len(hosts))
	ipOwner := make(map[string]string, len(hosts)*2)
	for _, h := range hosts {
		hostByID[h.ID] = h
		topo.Nodes = append(topo.Nodes, TopologyNode{
			ID: h.ID, Name: h.Name, Status: h.Status, Role: h.Role, IP: pickPrimaryIP(h.IPs),
		})
		for _, raw := range h.IPs {
			c, _, ok := isUsableHostIP(raw)
			if !ok {
				continue
			}
			if _, exists := ipOwner[c]; !exists {
				ipOwner[c] = h.ID
			}
		}
	}

	type connObs struct {
		flow   Flow
		online bool
	}
	type connAgg struct {
		srcHost string
		dstHost string
		obs     []connObs
	}
	conns := map[string]*connAgg{}
	for _, f := range flows {
		if normalizeDirection(f.Direction) == "loop" {
			continue
		}
		local, ok := hostByID[f.HostID]
		if !ok {
			continue
		}
		srcIP := canonicalIP(f.SrcIP)
		dstIP := canonicalIP(f.DstIP)
		srcHost := ipOwner[srcIP]
		dstHost := ipOwner[dstIP]
		if srcHost == "" || dstHost == "" || srcHost == dstHost {
			continue
		}
		if f.HostID != srcHost && f.HostID != dstHost {
			continue
		}
		key := flowKey(srcIP, f.SrcPort, dstIP, f.DstPort, normalizeProto(f.Proto))
		agg := conns[key]
		if agg == nil {
			agg = &connAgg{srcHost: srcHost, dstHost: dstHost}
			conns[key] = agg
		}
		agg.obs = append(agg.obs, connObs{flow: f, online: local.Online})
	}

	preferObs := func(a, b connObs) bool {
		if a.online != b.online {
			return a.online
		}
		ab, bb := flowActivityBytes(a.flow), flowActivityBytes(b.flow)
		if ab != bb {
			return ab > bb
		}
		if a.flow.RateBps != b.flow.RateBps {
			return a.flow.RateBps > b.flow.RateBps
		}
		if a.flow.HostID != b.flow.HostID {
			return a.flow.HostID < b.flow.HostID
		}
		return a.flow.ID < b.flow.ID
	}

	type edgeAgg struct {
		srcHost, dstHost string
		connections      int
		rate             float64
		packets          int64
		bytes            int64
		processes        map[string]bool
		threats          map[string]bool
		intel            bool
		exposed          bool
	}
	edges := map[string]*edgeAgg{}
	for _, agg := range conns {
		pref := agg.obs[0]
		for _, o := range agg.obs[1:] {
			if preferObs(o, pref) {
				pref = o
			}
		}
		ek := agg.srcHost + "|" + agg.dstHost
		ea := edges[ek]
		if ea == nil {
			ea = &edgeAgg{
				srcHost: agg.srcHost, dstHost: agg.dstHost,
				processes: map[string]bool{}, threats: map[string]bool{},
			}
			edges[ek] = ea
		}
		ea.connections++
		ea.rate += pref.flow.RateBps
		ea.packets += pref.flow.PacketsIn + pref.flow.PacketsOut
		ea.bytes += pref.flow.BytesIn + pref.flow.BytesOut

		connIntel := false
		connExposed := false
		for _, o := range agg.obs {
			f := o.flow
			if f.ProcessName != "" {
				ea.processes[f.ProcessName] = true
			}
			if f.RelatedThreatID != "" {
				ea.threats[f.RelatedThreatID] = true
				connIntel = true
			}
			if f.IntelHit || f.Verdict == "intel" {
				connIntel = true
			}
		}
		proto := normalizeProto(pref.flow.Proto)
		if ids := portThreats[PortKey{HostID: agg.dstHost, Proto: proto, Port: pref.flow.DstPort}]; len(ids) > 0 {
			for _, id := range ids {
				ea.threats[id] = true
			}
			connIntel = true
		}
		for _, pk := range []PortKey{
			{HostID: agg.dstHost, Proto: proto, Port: pref.flow.DstPort},
			{HostID: agg.srcHost, Proto: proto, Port: pref.flow.SrcPort},
		} {
			if ex, ok := exposures[pk]; ok && (ex.Exposed || !ex.Baseline) {
				connExposed = true
			}
		}
		if connIntel {
			ea.intel = true
		}
		if connExposed {
			ea.exposed = true
		}
	}

	keys := make([]string, 0, len(edges))
	for k := range edges {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		ea := edges[k]
		srcName := hostByID[ea.srcHost].Name
		dstName := hostByID[ea.dstHost].Name
		verdict := "normal"
		if ea.intel {
			verdict = "intel"
		} else if ea.exposed {
			verdict = "exposed"
		}
		topo.Edges = append(topo.Edges, TopologyEdge{
			ID:        TopoEdgeID(ea.srcHost, ea.dstHost),
			SrcHostID: ea.srcHost, DstHostID: ea.dstHost,
			SrcName: srcName, DstName: dstName,
			RateBps: ea.rate, Connections: ea.connections,
			Packets: ea.packets, Bytes: ea.bytes,
			Processes: sortedKeys(ea.processes), ThreatIDs: sortedKeys(ea.threats),
			Verdict: verdict,
		})
	}
	return topo
}

func sortedKeys(m map[string]bool) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}
