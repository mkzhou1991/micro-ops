package processes

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/mkzhou1991/micro-ops/internal/api"
	"github.com/mkzhou1991/micro-ops/internal/auth"
)

func TestParseSnapshotWhitelistAndSanitize(t *testing.T) {
	raw := []byte(`{
	  "processes": [
	    {"pid": 1, "ppid": 0, "user": "root", "state": "S", "name": "systemd", "cmd_masked": "/sbin/init", "cpu_pct": 0.1, "rss_bytes": 12582912, "threads": 1, "started_at": "2026-01-01T00:00:00Z", "runtime_seconds": 100, "start_ticks": 1000, "unit": "", "container": "", "ports": [22, 80, 80, 0, 70000], "cgroup": "/init.scope", "protected": false, "status": "running"},
	    {"pid": 1201, "ppid": 1, "user": "root", "state": "S", "name": "nginx", "cmd_masked": "nginx: master process --password=***", "cmd": "/usr/sbin/nginx --password=SUPERSECRET", "cmdline": "/usr/sbin/nginx --password=SUPERSECRET", "environ": "API_TOKEN=SUPERSECRET", "env": {"API_TOKEN": "SUPERSECRET"}, "cpu_pct": 12.5, "rss_bytes": 46137344, "threads": 4, "started_at": "2026-01-01T00:00:01Z", "runtime_seconds": 3600.5, "start_ticks": 2400000, "unit": "nginx.service", "container": "", "ports": [443, 80, 80], "cgroup": "/system.slice/nginx.service", "protected": false},
	    {"pid": 1488, "ppid": 1, "name": "sshd", "cmd_masked": "/usr/sbin/sshd -D", "protected": false, "ports": []},
	    {"pid": 2000, "ppid": 1, "name": "helper", "cmd_masked": "   ", "protected": false},
	    {"pid": 2001, "ppid": 1, "name": "weird", "cmd_masked": "ok\nnext", "cpu_pct": -3, "rss_bytes": -1, "threads": -2, "start_ticks": -9, "runtime_seconds": -1, "protected": true},
	    {"pid": -5, "name": "bad"}
	  ],
	  "sampled_at": "2026-01-01T00:00:00Z",
	  "process_count": 6,
	  "collector": "procfs"
	}`)
	ps, err := ParseSnapshot(raw)
	if err != nil {
		t.Fatalf("ParseSnapshot: %v", err)
	}
	if ps.ProcessCount != 5 || len(ps.Processes) != 5 {
		t.Fatalf("want 5 processes (negative pid dropped), got count=%d len=%d", ps.ProcessCount, len(ps.Processes))
	}
	if ps.ThreadCount != 1+4 || ps.ZombieCount != 0 {
		t.Fatalf("unexpected counts: threads=%d zombies=%d", ps.ThreadCount, ps.ZombieCount)
	}
	if ps.Collector != "procfs" {
		t.Fatalf("collector: got %q", ps.Collector)
	}

	// Field whitelist and privacy: no raw cmd, cmdline, environ or env may leak
	// into the persisted payload.
	payload := string(ps.Payload)
	for _, forbidden := range []string{"SUPERSECRET", "environ", `"env"`, "cmdline", `"cmd":`, `"status":`} {
		if strings.Contains(payload, forbidden) {
			t.Fatalf("payload leaked forbidden token %q: %s", forbidden, payload)
		}
	}
	for _, required := range []string{`"cmd_masked":"nginx: master process --password=***"`} {
		if !strings.Contains(payload, required) {
			t.Fatalf("payload missing %s", required)
		}
	}

	init := ps.Processes[0]
	if init.PID != 1 || !init.Protected {
		t.Fatalf("pid 1 must be protected: %+v", init)
	}
	if !reflect.DeepEqual(init.Ports, []int{22, 80}) {
		t.Fatalf("ports must be deduped, filtered and sorted: %v", init.Ports)
	}

	nginx := ps.Processes[1]
	if nginx.PID != 1201 || nginx.PPID != 1 || nginx.User != "root" || nginx.State != "S" || nginx.Name != "nginx" {
		t.Fatalf("unexpected nginx identity: %+v", nginx)
	}
	if nginx.CmdMasked != "nginx: master process --password=***" {
		t.Fatalf("cmd_masked changed: %q", nginx.CmdMasked)
	}
	if nginx.CPUPct != 12.5 || nginx.RSSBytes != 46137344 || nginx.Threads != 4 || nginx.StartTicks != 2400000 {
		t.Fatalf("unexpected nginx metrics: %+v", nginx)
	}
	if nginx.RuntimeSeconds != 3600.5 || nginx.StartedAt != "2026-01-01T00:00:01Z" {
		t.Fatalf("unexpected nginx time fields: %+v", nginx)
	}
	if nginx.Unit != "nginx.service" || nginx.Cgroup != "/system.slice/nginx.service" || nginx.Container != "" {
		t.Fatalf("unexpected nginx association fields: %+v", nginx)
	}
	if nginx.Protected {
		t.Fatal("normal nginx process should not be protected")
	}
	if !reflect.DeepEqual(nginx.Ports, []int{80, 443}) {
		t.Fatalf("nginx ports: %v", nginx.Ports)
	}

	if !ps.Processes[2].Protected {
		t.Fatal("sshd must be protected by server fallback")
	}
	if !ps.Processes[3].Protected {
		t.Fatal("empty cmd_masked must be protected by server fallback")
	}
	weird := ps.Processes[4]
	if !weird.Protected {
		t.Fatal("helper-provided protected=true must be preserved")
	}
	if weird.CPUPct != 0 || weird.RSSBytes != 0 || weird.Threads != 0 || weird.StartTicks != 0 || weird.RuntimeSeconds != 0 {
		t.Fatalf("negative metrics must be clamped: %+v", weird)
	}
	if weird.CmdMasked != "ok next" {
		t.Fatalf("control characters must be normalized: %q", weird.CmdMasked)
	}

	// The persisted payload must decode back with all whitelisted fields.
	decoded, err := DecodePayload(ps.Payload)
	if err != nil {
		t.Fatalf("DecodePayload: %v", err)
	}
	if !reflect.DeepEqual(decoded, ps.Processes) {
		t.Fatalf("decoded payload differs from parsed processes")
	}
}

func TestParseSnapshotPayloadShape(t *testing.T) {
	// Missing processes field is an error so a malformed response never wipes a
	// healthy snapshot with an empty list.
	if _, err := ParseSnapshot([]byte(`{"sampled_at":"2026-01-01T00:00:00Z"}`)); err == nil {
		t.Fatal("payload without processes field should fail")
	}
	if _, err := ParseSnapshot([]byte(`not json`)); err == nil {
		t.Fatal("invalid JSON should fail")
	}
	if _, err := ParseSnapshot(nil); err == nil {
		t.Fatal("empty payload should fail")
	}
	// Bare array is accepted for compatibility.
	ps, err := ParseSnapshot([]byte(`[{"pid": 42, "name": "app", "cmd_masked": "/usr/bin/app", "ports": null}]`))
	if err != nil {
		t.Fatalf("bare array: %v", err)
	}
	if ps.ProcessCount != 1 || ps.Processes[0].PID != 42 || ps.Processes[0].Ports == nil || len(ps.Processes[0].Ports) != 0 {
		t.Fatalf("unexpected bare array parse: %+v", ps.Processes)
	}
	if string(ps.Payload) == "null" || !strings.HasPrefix(string(ps.Payload), "[") {
		t.Fatalf("payload must be a JSON array, got %q", ps.Payload)
	}
	// Empty list.
	empty, err := ParseSnapshot([]byte(`{"processes": []}`))
	if err != nil {
		t.Fatalf("empty list: %v", err)
	}
	if empty.ProcessCount != 0 || len(empty.Processes) != 0 || string(empty.Payload) != "[]" {
		t.Fatalf("empty list snapshot: %+v payload=%q", empty, empty.Payload)
	}
	// Numeric strings are tolerated defensively.
	str, err := ParseSnapshot([]byte(`{"processes":[{"pid":"7","ppid":"1","name":"app","cmd_masked":"/bin/app","cpu_pct":"1.5","threads":"3","ports":["80",443]}]}`))
	if err != nil {
		t.Fatalf("string numbers: %v", err)
	}
	if str.Processes[0].PID != 7 || str.Processes[0].Threads != 3 || !reflect.DeepEqual(str.Processes[0].Ports, []int{80, 443}) {
		t.Fatalf("string numbers not parsed: %+v", str.Processes[0])
	}
}

func TestParseSnapshotTruncatesAtMaxProcesses(t *testing.T) {
	const total = MaxProcesses + 5
	items := make([]map[string]any, 0, total)
	for i := 1; i <= total; i++ {
		state := "S"
		if i%10 == 0 {
			state = "Z"
		}
		items = append(items, map[string]any{
			"pid": i, "ppid": 1, "user": "root", "state": state, "name": fmt.Sprintf("proc-%d", i),
			"cmd_masked": fmt.Sprintf("/usr/bin/proc-%d", i), "cpu_pct": 0.5, "rss_bytes": 1024, "threads": 1,
			"started_at": "2026-01-01T00:00:00Z", "runtime_seconds": 10.0, "start_ticks": int64(i), "ports": []int{},
			"cgroup": "/", "protected": false,
		})
	}
	raw, err := json.Marshal(map[string]any{"processes": items, "process_count": total})
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	ps, err := ParseSnapshot(raw)
	if err != nil {
		t.Fatalf("ParseSnapshot: %v", err)
	}
	if !ps.Truncated {
		t.Fatal("expected truncated flag")
	}
	if ps.ProcessCount != MaxProcesses || len(ps.Processes) != MaxProcesses {
		t.Fatalf("want %d processes, got count=%d len=%d", MaxProcesses, ps.ProcessCount, len(ps.Processes))
	}
	if ps.Processes[0].PID != 1 || ps.Processes[MaxProcesses-1].PID != MaxProcesses {
		t.Fatalf("expected prefix of first %d processes, got first=%d last=%d", MaxProcesses, ps.Processes[0].PID, ps.Processes[MaxProcesses-1].PID)
	}
	if ps.ThreadCount != MaxProcesses {
		t.Fatalf("thread_count should be recomputed for retained processes: %d", ps.ThreadCount)
	}
	if ps.ZombieCount != MaxProcesses/10 {
		t.Fatalf("zombie_count should be recomputed for retained processes: %d", ps.ZombieCount)
	}
	if len(ps.Payload) > MaxSnapshotBytes {
		t.Fatalf("payload exceeds 1MiB: %d", len(ps.Payload))
	}
	var out []Process
	if err := json.Unmarshal(ps.Payload, &out); err != nil {
		t.Fatalf("payload is not a JSON array: %v", err)
	}
	if len(out) != MaxProcesses {
		t.Fatalf("payload length: %d", len(out))
	}
}

func TestParseSnapshotEnforcesByteLimit(t *testing.T) {
	const total = MaxProcesses
	longCmd := strings.Repeat("A", maxCmdMaskedBytes)
	items := make([]map[string]any, 0, total)
	for i := 1; i <= total; i++ {
		items = append(items, map[string]any{
			"pid": i, "ppid": 1, "name": fmt.Sprintf("p%d", i), "cmd_masked": longCmd,
			"threads": 2, "state": "S", "ports": []int{80, 443}, "protected": false,
		})
	}
	raw, err := json.Marshal(map[string]any{"processes": items})
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	ps, err := ParseSnapshot(raw)
	if err != nil {
		t.Fatalf("ParseSnapshot: %v", err)
	}
	if !ps.Truncated {
		t.Fatal("expected size truncation flag")
	}
	if len(ps.Payload) > MaxSnapshotBytes {
		t.Fatalf("payload exceeds 1MiB: %d", len(ps.Payload))
	}
	if ps.ProcessCount >= total || ps.ProcessCount == 0 || ps.ProcessCount != len(ps.Processes) {
		t.Fatalf("unexpected retained count: %d (len %d)", ps.ProcessCount, len(ps.Processes))
	}
	if ps.ThreadCount != ps.ProcessCount*2 {
		t.Fatalf("thread_count must match retained processes: %d vs %d", ps.ThreadCount, ps.ProcessCount*2)
	}
	var out []Process
	if err := json.Unmarshal(ps.Payload, &out); err != nil {
		t.Fatalf("payload invalid: %v", err)
	}
	if len(out) != ps.ProcessCount {
		t.Fatalf("payload count %d != process_count %d", len(out), ps.ProcessCount)
	}
	// The retained processes must be a contiguous prefix.
	for i, p := range out {
		if p.PID != i+1 {
			t.Fatalf("payload is not a prefix: index %d has pid %d", i, p.PID)
		}
	}
}

func TestParseSnapshotDropsOversizedIndividualFields(t *testing.T) {
	huge := strings.Repeat("B", 100*1024)
	raw, _ := json.Marshal(map[string]any{"processes": []map[string]any{{
		"pid": 9, "name": strings.Repeat("N", 5000), "user": huge, "cmd_masked": huge,
		"unit": huge, "container": huge, "cgroup": huge, "ports": []int{8080},
	}}})
	ps, err := ParseSnapshot(raw)
	if err != nil {
		t.Fatalf("ParseSnapshot: %v", err)
	}
	p := ps.Processes[0]
	if len(p.Name) > maxNameBytes || len(p.User) > maxUserBytes || len(p.CmdMasked) > maxCmdMaskedBytes ||
		len(p.Unit) > maxUnitBytes || len(p.Container) > maxContainerBytes || len(p.Cgroup) > maxCgroupBytes {
		t.Fatalf("field caps not enforced: name=%d user=%d cmd=%d unit=%d container=%d cgroup=%d",
			len(p.Name), len(p.User), len(p.CmdMasked), len(p.Unit), len(p.Container), len(p.Cgroup))
	}
	if len(ps.Payload) > 64*1024 {
		t.Fatalf("single entry payload unexpectedly large: %d", len(ps.Payload))
	}
}

func TestSortFilterAndQueryEscaping(t *testing.T) {
	base := []Process{
		{PID: 30, Name: "nginx", CmdMasked: "nginx --port=80 100% legit", CPUPct: 5, RSSBytes: 100, Ports: []int{80}, Unit: "nginx.service"},
		{PID: 10, Name: "redis-server", CmdMasked: `redis --token=*** path=C:\data`, CPUPct: 10, RSSBytes: 50, Ports: []int{}, Container: "cache-1"},
		{PID: 20, Name: "worker", CmdMasked: "worker --flag_x --load=50%", CPUPct: 5, RSSBytes: 300, Ports: []int{8080}, Unit: "worker.service", Container: "app"},
		{PID: 40, Name: "sshd", CmdMasked: "/usr/sbin/sshd -D", CPUPct: 10, RSSBytes: 20, User: "root"},
	}
	pids := func(procs []Process) []int {
		out := make([]int, 0, len(procs))
		for _, p := range procs {
			out = append(out, p.PID)
		}
		return out
	}
	clone := func() []Process {
		out := make([]Process, len(base))
		copy(out, base)
		return out
	}

	cases := []struct {
		sort string
		want []int
	}{
		{"", []int{10, 40, 20, 30}},
		{"cpu", []int{10, 40, 20, 30}},
		{"mem", []int{20, 30, 10, 40}},
		{"pid", []int{10, 20, 30, 40}},
		{"name; DROP TABLE config.hosts;--", []int{10, 40, 20, 30}},
		{"CPU", []int{10, 40, 20, 30}},
	}
	for _, tc := range cases {
		procs := clone()
		SortProcesses(procs, tc.sort)
		if got := pids(procs); !reflect.DeepEqual(got, tc.want) {
			t.Errorf("sort %q: got %v want %v", tc.sort, got, tc.want)
		}
	}

	filterCases := []struct {
		filter string
		q      string
		want   []int
	}{
		{"", "", []int{30, 10, 20, 40}},
		{"all", "", []int{30, 10, 20, 40}},
		{"port", "", []int{30, 20}},
		{"container", "", []int{10, 20}},
		{"service", "", []int{30, 20}},
		{"unknown", "", []int{30, 10, 20, 40}},
		{"all", "NGINX", []int{30}},
		{"all", "redis", []int{10}},
		{"all", "ROOT", []int{}}, // q matches only name and cmd_masked, not user
		{"all", "100%", []int{30}},
		{"all", "50%", []int{20}},
		{"all", "%", []int{30, 20}},
		{"all", "flag_x", []int{20}},
		{"all", "_", []int{20}},
		{"all", `c:\data`, []int{10}},
		{"all", `\`, []int{10}},
		{"all", "sshd -d", []int{40}},
		{"port", "worker", []int{20}},
		{"container", "nginx", []int{}},
		{"service", "nothing-like-this", []int{}},
	}
	for _, tc := range filterCases {
		got := pids(FilterProcesses(base, tc.filter, tc.q))
		if !reflect.DeepEqual(got, tc.want) {
			t.Errorf("filter=%q q=%q: got %v want %v", tc.filter, tc.q, got, tc.want)
		}
	}
	// FilterProcesses must return a non-nil empty slice and must not reorder the
	// input slice.
	empty := FilterProcesses(nil, "all", "")
	if empty == nil || len(empty) != 0 {
		t.Fatal("expected non-nil empty result")
	}
	_ = FilterProcesses(base, "all", "nginx")
	if base[0].PID != 30 || base[2].PID != 20 {
		t.Fatal("FilterProcesses must not mutate the input slice")
	}
}

func TestLimitOffsetAndPagination(t *testing.T) {
	cases := []struct {
		limit, offset, wantLimit, wantOffset int
	}{
		{0, 0, DefaultLimit, 0},
		{-1, -5, DefaultLimit, 0},
		{1, 0, 1, 0},
		{500, 10, 500, 10},
		{MaxLimit, 0, MaxLimit, 0},
		{MaxLimit + 1, 3, MaxLimit, 3},
	}
	for _, tc := range cases {
		limit, offset := NormalizeLimitOffset(tc.limit, tc.offset)
		if limit != tc.wantLimit || offset != tc.wantOffset {
			t.Errorf("NormalizeLimitOffset(%d,%d) = (%d,%d), want (%d,%d)", tc.limit, tc.offset, limit, offset, tc.wantLimit, tc.wantOffset)
		}
	}
	procs := []Process{{PID: 1}, {PID: 2}, {PID: 3}, {PID: 4}}
	got := Paginate(procs, 2, 1)
	if len(got) != 2 || got[0].PID != 2 || got[1].PID != 3 {
		t.Fatalf("Paginate window: %+v", got)
	}
	if tail := Paginate(procs, 10, 3); len(tail) != 1 || tail[0].PID != 4 {
		t.Fatalf("Paginate tail: %+v", tail)
	}
	if none := Paginate(procs, 10, 99); none == nil || len(none) != 0 {
		t.Fatalf("Paginate past end must be empty non-nil: %#v", none)
	}
}

func TestIsStale(t *testing.T) {
	now := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	at := func(d time.Duration) *time.Time {
		v := now.Add(-d)
		return &v
	}
	cases := []struct {
		name    string
		online  bool
		sampled *time.Time
		want    bool
	}{
		{"fresh online", true, at(10 * time.Second), false},
		{"exactly 30s online", true, at(30 * time.Second), false},
		{"31s online", true, at(31 * time.Second), true},
		{"offline fresh snapshot", false, at(1 * time.Second), true},
		{"offline old snapshot", false, at(time.Hour), true},
		{"online no snapshot", true, nil, true},
		{"offline no snapshot", false, nil, true},
		{"online future timestamp (clock skew)", true, at(-5 * time.Second), false},
	}
	for _, tc := range cases {
		if got := IsStale(tc.online, tc.sampled, now); got != tc.want {
			t.Errorf("%s: IsStale = %v, want %v", tc.name, got, tc.want)
		}
	}
}

func TestServerProtectedFallback(t *testing.T) {
	cases := []struct {
		name string
		proc Process
		want bool
	}{
		{"pid 1", Process{PID: 1, Name: "whatever", CmdMasked: "/bin/whatever"}, true},
		{"pid 0", Process{PID: 0, Name: "kernel", CmdMasked: "x"}, true},
		{"systemd", Process{PID: 99, Name: "systemd", CmdMasked: "/sbin/init"}, true},
		{"sshd", Process{PID: 1488, Name: "sshd", CmdMasked: "/usr/sbin/sshd -D"}, true},
		{"SSHD mixed case", Process{PID: 1488, Name: "SSHD", CmdMasked: "/usr/sbin/sshd -D"}, true},
		{"micromgr-agent", Process{PID: 3000, Name: "micromgr-agent", CmdMasked: "/usr/local/bin/micromgr-agent"}, true},
		{"micromgr-helper", Process{PID: 3001, Name: "micromgr-helper", CmdMasked: "/usr/local/bin/micromgr-helper"}, true},
		{"empty cmd_masked", Process{PID: 4000, Name: "kworker/0:1", CmdMasked: "   "}, true},
		{"helper protected flag preserved", Process{PID: os.Getpid(), Name: "my-helper-child", CmdMasked: "/opt/tool --token=***", Protected: true}, true},
		{"normal process", Process{PID: 5000, Name: "nginx", CmdMasked: "nginx: master process"}, false},
		{"name contains sshd but not equal", Process{PID: 5001, Name: "sshd-worker", CmdMasked: "/opt/worker"}, false},
	}
	for _, tc := range cases {
		if got := ServerProtected(tc.proc); got != tc.want {
			t.Errorf("%s: ServerProtected = %v, want %v", tc.name, got, tc.want)
		}
	}

	// DecodePayload re-applies protection to snapshots written before the
	// fallback existed (or tampered with).
	raw := []byte(`[{"pid":1488,"ppid":1,"name":"sshd","cmd_masked":"/usr/sbin/sshd -D","protected":false},{"pid":3001,"name":"micromgr-helper","cmd_masked":"/usr/local/bin/micromgr-helper","protected":false},{"pid":5000,"name":"app","cmd_masked":"/opt/app","protected":false}]`)
	procs, err := DecodePayload(raw)
	if err != nil {
		t.Fatalf("DecodePayload: %v", err)
	}
	if !procs[0].Protected || !procs[1].Protected || procs[2].Protected {
		t.Fatalf("DecodePayload protection fallback failed: %+v", procs)
	}
	if nilProcs, err := DecodePayload(nil); err != nil || nilProcs == nil || len(nilProcs) != 0 {
		t.Fatalf("DecodePayload(nil) = %#v, %v", nilProcs, err)
	}
	if nullProcs, err := DecodePayload([]byte("null")); err != nil || nullProcs == nil || len(nullProcs) != 0 {
		t.Fatalf("DecodePayload(null) = %#v, %v", nullProcs, err)
	}
}

func TestScopeFilter(t *testing.T) {
	if clause, args := ScopeFilter(nil, "h", 2); clause != "" || args != nil {
		t.Fatalf("nil principal must be global: %q %v", clause, args)
	}
	admin := &auth.Principal{Role: "admin", Permissions: auth.PermissionSet("admin"), ScopeGroups: map[string]bool{"grp_a": true}}
	if clause, args := ScopeFilter(admin, "h", 2); clause != "" || args != nil {
		t.Fatalf("admin must be global: %q %v", clause, args)
	}
	// Matches auth.Principal.HasGlobalScope: a non-admin with no groups is global.
	empty := &auth.Principal{Role: "operator", Permissions: auth.PermissionSet("operator")}
	if clause, args := ScopeFilter(empty, "h", 2); clause != "" || args != nil {
		t.Fatalf("empty scope_groups is global per HasGlobalScope: %q %v", clause, args)
	}
	scoped := &auth.Principal{Role: "operator", Permissions: auth.PermissionSet("operator"), ScopeGroups: map[string]bool{"grp_b": true, "grp_a": true}}
	clause, args := ScopeFilter(scoped, "h", 3)
	if clause != " AND h.group_id = ANY($3)" {
		t.Fatalf("unexpected scope clause: %q", clause)
	}
	want := []any{[]string{"grp_a", "grp_b"}}
	if !reflect.DeepEqual(args, want) {
		t.Fatalf("scope args = %#v, want %#v", args, want)
	}
	// Callers must pass a fixed alias; anything else is still safely quoted into
	// SQL as an identifier the caller controls, never user input.
	if c, _ := ScopeFilter(scoped, "hosts", 1); c != " AND hosts.group_id = ANY($1)" {
		t.Fatalf("alias handling: %q", c)
	}
}

func TestProcessRoutesAreReadOnly(t *testing.T) {
	svc := &Service{srv: &api.Server{}, now: time.Now, hostLocks: map[string]*sync.Mutex{}}
	r := chi.NewRouter()
	svc.routes(r)
	var got []string
	if err := chi.Walk(r, func(method, route string, _ http.Handler, _ ...func(http.Handler) http.Handler) error {
		got = append(got, method+" "+route)
		return nil
	}); err != nil {
		t.Fatalf("walk routes: %v", err)
	}
	want := []string{
		"GET /hosts/{id}/processes",
		"GET /hosts/{id}/processes/{pid}",
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("process routes = %v, want %v", got, want)
	}
	for _, rt := range got {
		if !strings.HasPrefix(rt, "GET ") {
			t.Fatalf("unexpected non-GET process route: %s", rt)
		}
		for _, bad := range []string{"kill", "signal", "exec", "refresh", "delete", "terminate"} {
			if strings.Contains(strings.ToLower(rt), bad) {
				t.Fatalf("dangerous process route registered: %s", rt)
			}
		}
	}
}

func TestPayloadNeverContainsRawCommandOrEnvironment(t *testing.T) {
	raw := []byte(`{"processes":[{"pid":10,"name":"app","cmd_masked":"app --token=***","cmd":"app --token=PLAINTEXT_TOKEN","environ":"TOKEN=PLAINTEXT_TOKEN","env":"TOKEN=PLAINTEXT_TOKEN","cmdline":"app --token=PLAINTEXT_TOKEN"}]}`)
	ps, err := ParseSnapshot(raw)
	if err != nil {
		t.Fatalf("ParseSnapshot: %v", err)
	}
	if bytes.Contains(ps.Payload, []byte("PLAINTEXT_TOKEN")) || bytes.Contains(ps.Payload, []byte("environ")) {
		t.Fatalf("sanitized payload leaked sensitive fields: %s", ps.Payload)
	}
}
