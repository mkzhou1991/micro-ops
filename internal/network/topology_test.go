package network

import (
	"testing"
	"time"
)

func edgeByPair(t *testing.T, topo Topology, src, dst string) TopologyEdge {
	t.Helper()
	for _, e := range topo.Edges {
		if e.SrcHostID == src && e.DstHostID == dst {
			return e
		}
	}
	t.Fatalf("edge %s -> %s not found in %+v", src, dst, topo.Edges)
	return TopologyEdge{}
}

func strSet(items []string) map[string]bool {
	out := map[string]bool{}
	for _, s := range items {
		out[s] = true
	}
	return out
}

func TestBuildTopologyDualEndDedupPrefersOnlineSide(t *testing.T) {
	t0 := time.Date(2026, 1, 2, 3, 0, 0, 0, time.UTC)
	hosts := []TopoHostInfo{
		{ID: "A", Name: "alpha", Status: "online", Role: "web", IPs: []string{"10.0.0.1"}, Online: true},
		{ID: "B", Name: "beta", Status: "online", Role: "app", IPs: []string{"10.0.0.2"}, Online: true},
		{ID: "C", Name: "gamma", Status: "offline", Role: "svc", IPs: []string{"10.0.0.3"}, Online: false},
		{ID: "D", Name: "delta", Status: "online", Role: "db", IPs: []string{"10.0.0.4", "10.0.0.40"}, Online: true},
	}
	// A and B both observe the same connection; B's numbers are larger and
	// both are online, so B's observation wins (one connection, not two).
	aOut := mkFlow("A", "out", "10.0.0.1", 40000, "10.0.0.2", 443, "tcp", t0, t0, 100, 1000, 2000, "nginx")
	aOut.PacketsIn, aOut.PacketsOut = 10, 20
	aOut.BytesIn, aOut.BytesOut = 1000, 2000
	bIn := mkFlow("B", "in", "10.0.0.1", 40000, "10.0.0.2", 443, "tcp", t0, t0, 500, 10000, 20000, "app")
	bIn.PacketsIn, bIn.PacketsOut = 100, 200
	bIn.BytesIn, bIn.BytesOut = 10000, 20000
	// C is offline, B is online: the C->B connection must take B's counters.
	cOut := mkFlow("C", "out", "10.0.0.3", 50001, "10.0.0.2", 8080, "tcp", t0, t0, 10, 100, 100, "svc-c")
	cOut.PacketsIn, cOut.PacketsOut = 1, 2
	bIn2 := mkFlow("B", "in", "10.0.0.3", 50001, "10.0.0.2", 8080, "tcp", t0, t0, 40, 400, 400, "svc-b")
	bIn2.PacketsIn, bIn2.PacketsOut = 40, 60
	// Loopback and external peers must never create edges.
	loop := mkFlow("A", "loop", "127.0.0.1", 41000, "127.0.0.1", 80, "tcp", t0, t0, 999, 999, 999, "local")
	ext := mkFlow("A", "out", "10.0.0.1", 41001, "198.51.100.9", 4444, "tcp", t0, t0, 900, 900, 900, "curl")
	flows := []Flow{aOut, bIn, cOut, bIn2, loop, ext}

	topo := BuildTopology(hosts, flows, nil, nil, t0, 2000)
	if len(topo.Nodes) != 4 {
		t.Fatalf("expected 4 nodes, got %d", len(topo.Nodes))
	}
	if topo.RefreshMS != 2000 || !topo.SampledAt.Equal(t0) {
		t.Fatalf("unexpected meta: %+v", topo)
	}
	if len(topo.Edges) != 2 {
		t.Fatalf("expected exactly 2 edges (dedup, no loop, no external), got %d: %+v", len(topo.Edges), topo.Edges)
	}

	ab := edgeByPair(t, topo, "A", "B")
	if ab.Connections != 1 {
		t.Fatalf("dual-end observed connection must count once, got %d", ab.Connections)
	}
	if ab.RateBps != 500 || ab.Packets != 300 || ab.Bytes != 30000 {
		t.Fatalf("expected online/busier B counters (500/300/30000), got rate=%v packets=%d bytes=%d", ab.RateBps, ab.Packets, ab.Bytes)
	}
	if ab.SrcName != "alpha" || ab.DstName != "beta" {
		t.Fatalf("edge names wrong: %+v", ab)
	}
	procs := strSet(ab.Processes)
	if len(ab.Processes) != 2 || !procs["nginx"] || !procs["app"] {
		t.Fatalf("processes should be merged from both ends, got %v", ab.Processes)
	}
	if ab.ID != TopoEdgeID("A", "B") {
		t.Fatalf("edge id not stable: %s", ab.ID)
	}
	if len(ab.ThreatIDs) != 0 || ab.Verdict != "normal" {
		t.Fatalf("unexpected verdict/threats: %+v", ab)
	}

	cb := edgeByPair(t, topo, "C", "B")
	if cb.Connections != 1 || cb.RateBps != 40 || cb.Packets != 100 || cb.Bytes != 800 {
		t.Fatalf("online side (B) should win over offline C: %+v", cb)
	}
	procs = strSet(cb.Processes)
	if !procs["svc-b"] || !procs["svc-c"] {
		t.Fatalf("processes should merge both ends: %v", cb.Processes)
	}

	// D's second IP and primary IP selection.
	for _, n := range topo.Nodes {
		if n.ID == "D" && n.IP != "10.0.0.4" {
			t.Fatalf("primary IP should prefer first non-loopback IPv4, got %q", n.IP)
		}
	}
}

func TestBuildTopologyDirectionFromSingleReceiverAndExternalOrOutOfScopeExcluded(t *testing.T) {
	t0 := time.Date(2026, 1, 2, 3, 0, 0, 0, time.UTC)
	// Only A and B are visible managed hosts; host X is out of scope and must
	// behave like any external peer (no node, no edge, no name leak).
	hosts := []TopoHostInfo{
		{ID: "A", Name: "alpha", Status: "online", IPs: []string{"10.0.0.1"}, Online: true},
		{ID: "B", Name: "beta", Status: "online", IPs: []string{"10.0.0.2"}, Online: true},
	}
	// Observed only on the receiver side, as real /proc collectors do.
	recv := mkFlow("B", "in", "10.0.0.1", 40000, "10.0.0.2", 443, "tcp", t0, t0, 77, 700, 700, "nginx")
	// Peer belongs to a host that is not visible in this scope.
	toOutOfScope := mkFlow("A", "out", "10.0.0.1", 40001, "10.0.0.9", 5432, "tcp", t0, t0, 88, 800, 800, "psql")
	// Host whose id is not among supplied hosts is dropped too.
	ghost := mkFlow("GHOST", "out", "10.0.0.1", 40002, "10.0.0.2", 22, "tcp", t0, t0, 99, 900, 900, "ssh")
	topo := BuildTopology(hosts, []Flow{recv, toOutOfScope, ghost}, nil, nil, t0, 0)
	if len(topo.Nodes) != 2 {
		t.Fatalf("only visible hosts may be nodes: %+v", topo.Nodes)
	}
	if len(topo.Edges) != 1 {
		t.Fatalf("expected only A->B edge, got %+v", topo.Edges)
	}
	ab := edgeByPair(t, topo, "A", "B")
	if ab.SrcHostID != "A" || ab.DstHostID != "B" || ab.RateBps != 77 || ab.Connections != 1 {
		t.Fatalf("direction/aggregation wrong: %+v", ab)
	}
	if topo.RefreshMS != 2000 {
		t.Fatalf("default refresh_ms should be 2000, got %d", topo.RefreshMS)
	}
}

func TestBuildTopologyAggregatesConnectionsAndVerdicts(t *testing.T) {
	t0 := time.Date(2026, 1, 2, 3, 0, 0, 0, time.UTC)
	hosts := []TopoHostInfo{
		{ID: "A", Name: "alpha", Status: "online", IPs: []string{"10.0.0.1"}, Online: true},
		{ID: "B", Name: "beta", Status: "online", IPs: []string{"10.0.0.2"}, Online: true},
		{ID: "C", Name: "gamma", Status: "online", IPs: []string{"10.0.0.3"}, Online: true},
		{ID: "D", Name: "delta", Status: "online", IPs: []string{"10.0.0.4"}, Online: true},
	}
	var flows []Flow
	// A->B: intel flow (related threat) plus port-linked threat.
	ab := mkFlow("A", "out", "10.0.0.1", 40000, "10.0.0.2", 443, "tcp", t0, t0, 10, 10, 10, "curl")
	ab.Verdict, ab.IntelHit, ab.RelatedThreatID = "intel", true, "th_1"
	flows = append(flows, ab)
	// A->C: two distinct connections, non-baseline port on C => exposed.
	ac1 := mkFlow("A", "out", "10.0.0.1", 40001, "10.0.0.3", 8080, "tcp", t0, t0, 10, 100, 200, "curl")
	ac1.PacketsIn, ac1.PacketsOut = 100, 150
	ac2 := mkFlow("A", "out", "10.0.0.1", 40002, "10.0.0.3", 8080, "tcp", t0, t0, 5, 50, 50, "wget")
	ac2.PacketsIn, ac2.PacketsOut = 100, 100
	flows = append(flows, ac1, ac2)
	// A->D: two connections, flagged port is baseline+not exposed => normal.
	ad1 := mkFlow("A", "out", "10.0.0.1", 40003, "10.0.0.4", 5432, "tcp", t0, t0, 100, 1000, 1000, "psql")
	ad1.PacketsIn, ad1.PacketsOut = 10, 20
	ad2 := mkFlow("A", "out", "10.0.0.1", 40004, "10.0.0.4", 6432, "tcp", t0, t0, 50, 2000, 2000, "psql")
	ad2.PacketsIn, ad2.PacketsOut = 20, 30
	flows = append(flows, ad1, ad2)
	// D->C: normal flow but port link maps to an open threat alert.
	dc := mkFlow("D", "out", "10.0.0.4", 40005, "10.0.0.3", 443, "tcp", t0, t0, 7, 70, 70, "curl")
	flows = append(flows, dc)

	exposures := map[PortKey]PortExposure{
		{HostID: "C", Proto: "tcp", Port: 8080}: {Exposed: true, Baseline: false},
		{HostID: "D", Proto: "tcp", Port: 5432}: {Exposed: false, Baseline: true},
		{HostID: "C", Proto: "tcp", Port: 443}:  {Exposed: false, Baseline: true},
	}
	threats := map[PortKey][]string{
		{HostID: "B", Proto: "tcp", Port: 443}: {"th_2"},
		{HostID: "C", Proto: "tcp", Port: 443}: {"th_9"},
	}
	topo := BuildTopology(hosts, flows, exposures, threats, t0, 2000)
	if len(topo.Edges) != 4 {
		t.Fatalf("expected 4 edges, got %d: %+v", len(topo.Edges), topo.Edges)
	}

	abEdge := edgeByPair(t, topo, "A", "B")
	if abEdge.Verdict != "intel" {
		t.Fatalf("A->B should be intel, got %s", abEdge.Verdict)
	}
	ts := strSet(abEdge.ThreatIDs)
	if len(abEdge.ThreatIDs) != 2 || !ts["th_1"] || !ts["th_2"] {
		t.Fatalf("threat ids should merge flow and port links: %v", abEdge.ThreatIDs)
	}

	acEdge := edgeByPair(t, topo, "A", "C")
	if acEdge.Connections != 2 || acEdge.RateBps != 15 || acEdge.Packets != 450 || acEdge.Bytes != 400 {
		t.Fatalf("A->C aggregation wrong: %+v", acEdge)
	}
	if acEdge.Verdict != "exposed" {
		t.Fatalf("A->C should be exposed due to non-baseline port, got %s", acEdge.Verdict)
	}
	ps := strSet(acEdge.Processes)
	if len(acEdge.Processes) != 2 || !ps["curl"] || !ps["wget"] {
		t.Fatalf("A->C processes wrong: %v", acEdge.Processes)
	}

	adEdge := edgeByPair(t, topo, "A", "D")
	if adEdge.Connections != 2 || adEdge.RateBps != 150 || adEdge.Packets != 80 || adEdge.Bytes != 6000 {
		t.Fatalf("A->D aggregation wrong: %+v", adEdge)
	}
	if adEdge.Verdict != "normal" || len(adEdge.ThreatIDs) != 0 {
		t.Fatalf("A->D should stay normal (baseline, not exposed): %+v", adEdge)
	}

	dcEdge := edgeByPair(t, topo, "D", "C")
	if dcEdge.Verdict != "intel" || len(dcEdge.ThreatIDs) != 1 || dcEdge.ThreatIDs[0] != "th_9" {
		t.Fatalf("D->C should be intel via port-linked threat alert: %+v", dcEdge)
	}
}

func TestBuildTopologyEmptyFlowsStillReturnsNodes(t *testing.T) {
	t0 := time.Date(2026, 1, 2, 3, 0, 0, 0, time.UTC)
	hosts := []TopoHostInfo{
		{ID: "A", Name: "alpha", Status: "offline", Role: "web", IPs: []string{"10.0.0.1"}, Online: false},
		{ID: "B", Name: "beta", Status: "online", Role: "db", IPs: []string{"10.0.0.2"}, Online: true},
	}
	topo := BuildTopology(hosts, nil, nil, nil, t0, 2000)
	if len(topo.Nodes) != 2 {
		t.Fatalf("nodes must be returned even without flows: %+v", topo.Nodes)
	}
	if topo.Edges == nil || len(topo.Edges) != 0 {
		t.Fatalf("edges must be an empty array, not nil: %#v", topo.Edges)
	}
	if topo.Nodes[0].Name != "alpha" || topo.Nodes[0].Status != "offline" || topo.Nodes[0].IP != "10.0.0.1" || topo.Nodes[0].Role != "web" {
		t.Fatalf("node fields wrong: %+v", topo.Nodes[0])
	}
}

func TestTopoEdgeIDScalar(t *testing.T) {
	id1 := TopoEdgeID("h_a", "h_b")
	if id1 != TopoEdgeID("h_a", "h_b") {
		t.Fatal("edge id must be deterministic")
	}
	if id1 == TopoEdgeID("h_b", "h_a") {
		t.Fatal("directed edges must have distinct ids")
	}
	if len(id1) != len("edge_")+16 {
		t.Fatalf("unexpected edge id length: %s", id1)
	}
}
