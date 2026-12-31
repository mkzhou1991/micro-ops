package network

import (
	"encoding/json"
	"fmt"
	"testing"
	"time"
)

func TestPlanPortSyncUpsertPlan(t *testing.T) {
	now := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	existing := []PortRow{
		{ID: "pt_old80", HostID: "h1", Proto: "tcp", BindAddr: "0.0.0.0", Port: 80, PID: 100, ProcessName: "nginx", Exposed: true, Present: true, Baseline: true, BaselineReason: "web"},
		{ID: "pt_old443", HostID: "h1", Proto: "tcp", BindAddr: "0.0.0.0", Port: 443, PID: 100, ProcessName: "nginx", Exposed: true, Present: true, Baseline: false},
		{ID: "pt_old8080", HostID: "h1", Proto: "tcp", BindAddr: "0.0.0.0", Port: 8080, ProcessName: "old", Exposed: true, Present: false, Baseline: false},
	}
	snapshot := []PortObs{
		{Proto: "tcp", BindAddr: "0.0.0.0", Port: 80, PID: 200, ProcessName: "nginx-new", ContainerID: "c1"},
		{Proto: "tcp", BindAddr: "127.0.0.1", Port: 6379, PID: 300, ProcessName: "redis"},
		{Proto: "tcp", BindAddr: "127.0.0.1", Port: 6379, PID: 301, ProcessName: "dup-ignored"},
		{Proto: "tcp", BindAddr: "0.0.0.0", Port: 99999, PID: 1, ProcessName: "invalid-port"},
		{Proto: "udp", BindAddr: "::1", Port: 53, PID: 400, ProcessName: "dns"},
	}
	seq := 0
	plan := PlanPortSync("h1", existing, snapshot, now, func() string {
		seq++
		return fmt.Sprintf("pt_new%d", seq)
	})
	if !plan.Now.Equal(now) || plan.HostID != "h1" {
		t.Fatalf("plan metadata wrong: %+v", plan)
	}
	if seq != 2 {
		t.Fatalf("expected 2 new ids, got %d", seq)
	}
	if len(plan.Added) != 2 {
		t.Fatalf("expected 2 added ports, got %d: %+v", len(plan.Added), plan.Added)
	}
	if len(plan.Upserts) != 3 {
		t.Fatalf("expected 3 upserts (80, 6379, 53udp), got %d: %+v", len(plan.Upserts), plan.Upserts)
	}
	byID := map[string]PortUpsert{}
	for _, up := range plan.Upserts {
		byID[up.ID] = up
	}
	p80, ok := byID["pt_old80"]
	if !ok {
		t.Fatal("existing baseline port 80 must keep its id")
	}
	if p80.New || p80.PID != 200 || p80.ProcessName != "nginx-new" || p80.ContainerID != "c1" || !p80.Exposed {
		t.Fatalf("existing port upsert wrong: %+v", p80)
	}
	if _, ok := byID["pt_old443"]; ok {
		t.Fatal("absent port 443 must not be upserted")
	}
	p6379, ok := byID["pt_new1"]
	if !ok {
		t.Fatalf("new loopback port should get generated id pt_new1: %+v", plan.Upserts)
	}
	if !p6379.New || p6379.Exposed || p6379.ProcessName != "redis" || !p6379.FirstSeenAt.Equal(now) {
		t.Fatalf("new port fields wrong: %+v", p6379)
	}
	p53, ok := byID["pt_new2"]
	if !ok || p53.Proto != "udp" || p53.BindAddr != "::1" || p53.Port != 53 || p53.Exposed {
		t.Fatalf("new ipv6 loopback udp port wrong: %+v", p53)
	}
	if len(plan.Missing) != 1 || plan.Missing[0].ID != "pt_old443" {
		t.Fatalf("only the previously-present absent port should be Missing: %+v", plan.Missing)
	}
	// Existing already-missing port stays out of Missing (no repeated events).
	for _, m := range plan.Missing {
		if m.ID == "pt_old8080" {
			t.Fatal("already-missing port must not be reported missing again")
		}
	}
}

func TestPlanPortSyncEmptySnapshotMarksAllPresentMissing(t *testing.T) {
	now := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	existing := []PortRow{
		{ID: "pt_a", HostID: "h1", Proto: "tcp", BindAddr: "0.0.0.0", Port: 80, Present: true, Baseline: true},
		{ID: "pt_b", HostID: "h1", Proto: "tcp", BindAddr: "0.0.0.0", Port: 443, Present: false, Baseline: true},
	}
	plan := PlanPortSync("h1", existing, []PortObs{}, now, nil)
	if len(plan.Upserts) != 0 || len(plan.Added) != 0 {
		t.Fatalf("empty snapshot must not upsert: %+v", plan)
	}
	if len(plan.Missing) != 1 || plan.Missing[0].ID != "pt_a" || !plan.Missing[0].Baseline {
		t.Fatalf("expected baseline port pt_a missing, got %+v", plan.Missing)
	}
}

func TestPlanPortSyncNormalizesLegacyRowKey(t *testing.T) {
	now := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	// A legacy row stored with an uppercase proto and 0.0.0.0 should still be
	// matched to the normalized observation (no duplicate row).
	existing := []PortRow{{ID: "pt_legacy", HostID: "h1", Proto: "TCP", BindAddr: "0.0.0.0", Port: 80, Present: true}}
	plan := PlanPortSync("h1", existing, []PortObs{{Proto: "tcp", BindAddr: "0.0.0.0", Port: 80, ProcessName: "nginx"}}, now, nil)
	if len(plan.Added) != 0 || len(plan.Upserts) != 1 || plan.Upserts[0].ID != "pt_legacy" || plan.Upserts[0].Proto != "TCP" {
		t.Fatalf("legacy row should be matched and kept on its stored key: %+v", plan)
	}
	if len(plan.Missing) != 0 {
		t.Fatalf("matched legacy row must not be missing: %+v", plan.Missing)
	}
}

func TestPortBindExposed(t *testing.T) {
	cases := map[string]bool{
		"127.0.0.1": false, "127.0.0.2": false, "::1": false,
		"0.0.0.0": true, "::": true, "10.0.0.5": true, "2001:db8::1": true, "localhost": true,
	}
	for bind, want := range cases {
		if got := portBindExposed(bind); got != want {
			t.Fatalf("portBindExposed(%q) = %v, want %v", bind, got, want)
		}
	}
}

func TestParsePortsPayload(t *testing.T) {
	helperRaw := json.RawMessage(`{"ports":[{"proto":"tcp","bind_addr":"0.0.0.0","port":80,"pid":1200,"process_name":"nginx","container_id":""},{"proto":"tcp","bind_addr":"127.0.0.1","port":6379,"pid":0,"process_name":"redis","container_id":""}]}`)
	obs, err := parsePortsPayload(helperRaw)
	if err != nil || len(obs) != 2 {
		t.Fatalf("helper ports parse failed: %v len=%d", err, len(obs))
	}
	if obs[0].Proto != "tcp" || obs[0].BindAddr != "0.0.0.0" || obs[0].Port != 80 || obs[0].PID != 1200 || obs[0].ProcessName != "nginx" {
		t.Fatalf("unexpected obs: %+v", obs[0])
	}

	simRaw := json.RawMessage(`{"ports":[{"proto":"tcp","bind_addr":"0.0.0.0","port":443,"pid":1498,"process_name":"caddy","container_id":""}],"simulated":true}`)
	obs, err = parsePortsPayload(simRaw)
	if err != nil || len(obs) != 1 || obs[0].Port != 443 {
		t.Fatalf("simulator ports parse failed: %v %+v", err, obs)
	}

	// Direct array, numeric strings and legacy proto/IPv4-mapped forms.
	obs, err = parsePortsPayload(json.RawMessage(`[{"proto":"TCP6","bind_addr":"::ffff:127.0.0.1","port":"8080","pid":"55","process_name":"web"}]`))
	if err != nil || len(obs) != 1 {
		t.Fatalf("array ports parse failed: %v", err)
	}
	if obs[0].Proto != "tcp" || obs[0].BindAddr != "127.0.0.1" || obs[0].Port != 8080 || obs[0].PID != 55 {
		t.Fatalf("normalization wrong: %+v", obs[0])
	}

	// Empty snapshots are valid.
	for _, raw := range []string{`{"ports":[]}`, `[]`} {
		if obs, err := parsePortsPayload(json.RawMessage(raw)); err != nil || len(obs) != 0 {
			t.Fatalf("empty snapshot %s should be valid: %v %v", raw, obs, err)
		}
	}
	// Missing ports field and all-invalid payloads are errors.
	for _, raw := range []string{`{"simulated":true}`, `null`, ``, `{"ports":[{"proto":"tcp","bind_addr":"0.0.0.0","port":0}]}`, `{"ports":[{"proto":"tcp","bind_addr":"0.0.0.0","port":"abc"}]}`} {
		if _, err := parsePortsPayload(json.RawMessage(raw)); err == nil {
			t.Fatalf("expected parse error for %q", raw)
		}
	}
}
