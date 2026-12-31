package threats

import (
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"reflect"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/mkzhou1991/micro-ops/internal/api"
	"github.com/mkzhou1991/micro-ops/internal/auth"
)

func TestAckDecision(t *testing.T) {
	cases := []struct {
		status string
		want   TransitionDecision
	}{
		{StatusOpen, TransitionApply},
		{StatusAcked, TransitionIdempotent},
		{StatusFalsePositive, TransitionConflict},
		{"unknown", TransitionConflict},
		{"", TransitionConflict},
	}
	for _, tc := range cases {
		got, msg := AckDecision(tc.status)
		if got != tc.want {
			t.Errorf("AckDecision(%q) = %v, want %v", tc.status, got, tc.want)
		}
		if got == TransitionConflict && msg == "" {
			t.Errorf("AckDecision(%q) conflict must carry a message", tc.status)
		}
	}
}

func TestFalsePositiveDecision(t *testing.T) {
	cases := []struct {
		status string
		want   TransitionDecision
	}{
		{StatusOpen, TransitionApply},
		{StatusAcked, TransitionApply},
		{StatusFalsePositive, TransitionIdempotent},
		{"unknown", TransitionConflict},
		{"", TransitionConflict},
	}
	for _, tc := range cases {
		got, msg := FalsePositiveDecision(tc.status)
		if got != tc.want {
			t.Errorf("FalsePositiveDecision(%q) = %v, want %v", tc.status, got, tc.want)
		}
		if got == TransitionConflict && msg == "" {
			t.Errorf("FalsePositiveDecision(%q) conflict must carry a message", tc.status)
		}
	}
}

func TestValidateFPReason(t *testing.T) {
	cases := []struct {
		name    string
		reason  string
		want    string
		wantErr error
	}{
		{"empty", "", "", ErrFPReasonRequired},
		{"whitespace only", "   \t\n ", "", ErrFPReasonRequired},
		{"one char", "a", "", ErrFPReasonLength},
		{"one char padded", "  a  ", "", ErrFPReasonLength},
		{"two chars", "ab", "ab", nil},
		{"two chars padded", "  ab  ", "ab", nil},
		{"two CJK chars", "误报", "误报", nil},
		{"512 ascii", strings.Repeat("x", 512), strings.Repeat("x", 512), nil},
		{"513 ascii", strings.Repeat("x", 513), "", ErrFPReasonLength},
		{"512 CJK", strings.Repeat("中", 512), strings.Repeat("中", 512), nil},
		{"513 CJK", strings.Repeat("中", 513), "", ErrFPReasonLength},
		{"multi line allowed", "  正常任务\n误报  ", "正常任务\n误报", nil},
	}
	for _, tc := range cases {
		got, err := ValidateFPReason(tc.reason)
		if !errors.Is(err, tc.wantErr) {
			t.Errorf("%s: err = %v, want %v", tc.name, err, tc.wantErr)
			continue
		}
		if err == nil && got != tc.want {
			t.Errorf("%s: got %q, want %q", tc.name, got, tc.want)
		}
		if err != nil && got != "" {
			t.Errorf("%s: value should be empty on error, got %q", tc.name, got)
		}
	}
}

func TestPaginationParams(t *testing.T) {
	cases := []struct {
		pageRaw, sizeRaw   string
		wantPage, wantSize int
	}{
		{"", "", 1, 20},
		{"0", "0", 1, 20},
		{"-3", "-5", 1, 20},
		{"abc", "xyz", 1, 20},
		{"2", "50", 2, 50},
		{"3", "100", 3, 100},
		{"3", "101", 3, 100},
		{"3", "10000", 3, 100},
		{" 2 ", " 30 ", 2, 30},
		{"999999999999999999999", "20", 1, 20},
		{"2000000", "20", 100000, 20},
	}
	for _, tc := range cases {
		got := ParsePagination(tc.pageRaw, tc.sizeRaw)
		if got.Page != tc.wantPage || got.PageSize != tc.wantSize {
			t.Errorf("ParsePagination(%q,%q) = %+v, want page=%d size=%d", tc.pageRaw, tc.sizeRaw, got, tc.wantPage, tc.wantSize)
		}
	}
	if off := (PageParams{Page: 3, PageSize: 20}).Offset(); off != 40 {
		t.Fatalf("Offset = %d, want 40", off)
	}
}

func TestEscapeLike(t *testing.T) {
	if got, want := EscapeLike(`50%_off\`), `50\%\_off\\`; got != want {
		t.Fatalf("EscapeLike = %q, want %q", got, want)
	}
	if got, want := LikePattern(`50%_off\`), `%50\%\_off\\%`; got != want {
		t.Fatalf("LikePattern = %q, want %q", got, want)
	}
	if got, want := LikePattern("  hello  "), "%hello%"; got != want {
		t.Fatalf("LikePattern trim = %q, want %q", got, want)
	}
	if got, want := LikePattern("plain"), "%plain%"; got != want {
		t.Fatalf("LikePattern plain = %q, want %q", got, want)
	}
}

func TestScopeFilter(t *testing.T) {
	if clause, args := ScopeFilter(nil, "h", 1); clause != "" || args != nil {
		t.Fatalf("nil principal must be global: %q %v", clause, args)
	}
	admin := &auth.Principal{Role: "admin", Permissions: auth.PermissionSet("admin"), ScopeGroups: map[string]bool{"grp_a": true}}
	if clause, args := ScopeFilter(admin, "h", 1); clause != "" || args != nil {
		t.Fatalf("admin must be global: %q %v", clause, args)
	}
	noGroups := &auth.Principal{Role: "operator", Permissions: auth.PermissionSet("operator")}
	if clause, args := ScopeFilter(noGroups, "h", 1); clause != "" || args != nil {
		t.Fatalf("empty scope_groups is global per HasGlobalScope: %q %v", clause, args)
	}
	scoped := &auth.Principal{Role: "operator", Permissions: auth.PermissionSet("operator"), ScopeGroups: map[string]bool{"grp_b": true, "grp_a": true}}
	clause, args := ScopeFilter(scoped, "h", 4)
	if clause != " AND h.group_id = ANY($4)" {
		t.Fatalf("unexpected clause: %q", clause)
	}
	if !reflect.DeepEqual(args, []any{[]string{"grp_a", "grp_b"}}) {
		t.Fatalf("unexpected args: %#v", args)
	}
}

func TestBuildThreatWhereIsParameterized(t *testing.T) {
	admin := &auth.Principal{Role: "admin", Permissions: auth.PermissionSet("admin")}

	clause, args := BuildThreatWhere(admin, ThreatFilters{}, 1)
	if clause != "" || len(args) != 0 {
		t.Fatalf("empty filters: clause=%q args=%v", clause, args)
	}

	f := ThreatFilters{Severity: "high", Status: "open", Type: "intel_c2", HostID: "h_1", Q: `a%b_c\d`}
	clause, args = BuildThreatWhere(admin, f, 1)
	wantArgs := []any{"high", "open", "intel_c2", "h_1", `%a\%b\_c\\d%`}
	if !reflect.DeepEqual(args, wantArgs) {
		t.Fatalf("args = %#v, want %#v", args, wantArgs)
	}
	for _, piece := range []string{
		" AND t.severity = $1", " AND t.status = $2", " AND t.type = $3", " AND t.host_id = $4",
		"t.title ILIKE $5 ESCAPE '\\'", "t.type ILIKE $5 ESCAPE '\\'", "t.intel ILIKE $5 ESCAPE '\\'",
	} {
		if !strings.Contains(clause, piece) {
			t.Errorf("clause missing %q: %s", piece, clause)
		}
	}
	// No user value may be interpolated into SQL text.
	for _, leaked := range []string{"high", "intel_c2", "h_1", "a%b", "a\\%"} {
		if strings.Contains(clause, leaked) {
			t.Errorf("filter value %q leaked into SQL text: %s", leaked, clause)
		}
	}
	if strings.Contains(clause, "description ILIKE") {
		t.Errorf("q must match only title/type/intel: %s", clause)
	}
	if strings.Contains(clause, "ORDER BY") {
		t.Errorf("where builder must not contain ordering: %s", clause)
	}

	scoped := &auth.Principal{Role: "operator", Permissions: auth.PermissionSet("operator"), ScopeGroups: map[string]bool{"grp_b": true, "grp_a": true}}
	clause, args = BuildThreatWhere(scoped, ThreatFilters{Severity: "medium"}, 1)
	if len(args) != 2 || args[0] != "medium" {
		t.Fatalf("scoped args = %#v", args)
	}
	if !reflect.DeepEqual(args[1], []string{"grp_a", "grp_b"}) {
		t.Fatalf("scope groups = %#v", args[1])
	}
	if !strings.Contains(clause, " AND h.group_id = ANY($2)") {
		t.Fatalf("missing scope clause: %s", clause)
	}

	// startArg offsets every placeholder.
	clause, args = BuildThreatWhere(scoped, ThreatFilters{Status: "acked"}, 5)
	if !strings.Contains(clause, " AND t.status = $5") || !strings.Contains(clause, " AND h.group_id = ANY($6)") {
		t.Fatalf("startArg not honored: %s", clause)
	}
	if len(args) != 2 || args[0] != "acked" {
		t.Fatalf("startArg args = %#v", args)
	}
}

func TestGenerateIOCsDeterministicAndUnique(t *testing.T) {
	now := time.Date(2026, 2, 3, 4, 5, 6, 789, time.UTC)
	iocs := GenerateIOCs("sync_fixed", 7, now)
	if len(iocs) != 3 {
		t.Fatalf("want 3 IOCs, got %d", len(iocs))
	}
	wantKinds := []string{"ip", "domain", "hash"}
	for i, ioc := range iocs {
		if ioc.Kind != wantKinds[i] {
			t.Fatalf("ioc[%d].Kind = %q, want %q", i, ioc.Kind, wantKinds[i])
		}
		if ioc.Source != "local-sync" {
			t.Errorf("ioc[%d].Source = %q", i, ioc.Source)
		}
		if ioc.Confidence < 70 || ioc.Confidence > 85 {
			t.Errorf("ioc[%d].Confidence = %d, want 70..85", i, ioc.Confidence)
		}
		if ioc.Value == "" || ioc.ID == "" || !strings.HasPrefix(ioc.ID, "ioc_") {
			t.Errorf("ioc[%d] missing id/value: %+v", i, ioc)
		}
		hasDemo, hasSync := false, false
		for _, tag := range ioc.Tags {
			if tag == "demo" {
				hasDemo = true
			}
			if tag == "local-sync" {
				hasSync = true
			}
		}
		if !hasDemo || !hasSync {
			t.Errorf("ioc[%d].Tags = %v, want demo + local-sync", i, ioc.Tags)
		}
	}

	// Value formats.
	ip := net.ParseIP(iocs[0].Value)
	if ip == nil || ip.To4() == nil {
		t.Fatalf("ip IOC is not an IPv4 address: %q", iocs[0].Value)
	}
	v4 := ip.To4()
	if v4[0] != 198 || (v4[1] != 18 && v4[1] != 19) {
		t.Fatalf("ip IOC %q outside 198.18.0.0/15", iocs[0].Value)
	}
	if !strings.HasSuffix(iocs[1].Value, ".intel.example") || !strings.Contains(iocs[1].Value, "sync-7-") {
		t.Fatalf("unexpected domain IOC: %q", iocs[1].Value)
	}
	if len(iocs[2].Value) != 64 {
		t.Fatalf("hash IOC should be sha256 hex (64 chars), got %d: %q", len(iocs[2].Value), iocs[2].Value)
	}
	if _, err := hex.DecodeString(iocs[2].Value); err != nil {
		t.Fatalf("hash IOC is not hex: %v", err)
	}

	// Deterministic for identical inputs.
	again := GenerateIOCs("sync_fixed", 7, now)
	if !reflect.DeepEqual(again, iocs) {
		t.Fatal("GenerateIOCs must be deterministic for identical (runID, seq, now)")
	}
	// Different seq changes every value and id.
	next := GenerateIOCs("sync_fixed", 8, now)
	for i := range iocs {
		if next[i].Value == iocs[i].Value {
			t.Errorf("seq change did not change ioc[%d] value: %q", i, iocs[i].Value)
		}
		if next[i].ID == iocs[i].ID {
			t.Errorf("seq change did not change ioc[%d] id: %q", i, iocs[i].ID)
		}
	}
	// Different runID (random suffix) changes domain/hash values and all ids.
	other := GenerateIOCs("sync_other", 7, now)
	for _, i := range []int{1, 2} {
		if other[i].Value == iocs[i].Value {
			t.Errorf("runID change did not change ioc[%d] value: %q", i, iocs[i].Value)
		}
	}
	for i := range iocs {
		if other[i].ID == iocs[i].ID {
			t.Errorf("runID change did not change ioc[%d] id", i)
		}
	}

	// No duplicates across many sequential runs.
	values := map[string]string{}
	ids := map[string]bool{}
	for seq := int64(1); seq <= 300; seq++ {
		runID := fmt.Sprintf("sync_run_%d", seq)
		batch := GenerateIOCs(runID, seq, now.Add(time.Duration(seq)*time.Second))
		if len(batch) != 3 {
			t.Fatalf("seq %d: got %d iocs", seq, len(batch))
		}
		for _, ioc := range batch {
			key := ioc.Kind + "|" + ioc.Value
			if prev, dup := values[key]; dup {
				t.Fatalf("duplicate IOC value %q across %s and %s", ioc.Value, prev, runID)
			}
			values[key] = runID
			if ids[ioc.ID] {
				t.Fatalf("duplicate IOC id %q", ioc.ID)
			}
			ids[ioc.ID] = true
		}
	}
}

func TestExposureCandidateDecision(t *testing.T) {
	all := []PortCandidate{
		{PortID: "p445", HostID: "h1", HostName: "nas-01", Proto: "tcp", BindAddr: "0.0.0.0", Port: 445, ProcessName: "smbd", Present: true, Exposed: true, Baseline: false},
		{PortID: "p3389", HostID: "h1", Port: 3389, Proto: "tcp", Present: true, Exposed: true, Baseline: false},
		{PortID: "p8080", HostID: "h2", Port: 8080, Proto: "tcp", Present: true, Exposed: true, Baseline: false},
		{PortID: "p80", HostID: "h2", Port: 80, Proto: "tcp", Present: true, Exposed: true, Baseline: true},
		{PortID: "p443", HostID: "h3", Port: 443, Proto: "tcp", Present: true, Exposed: false, Baseline: false},
		{PortID: "p22", HostID: "h3", Port: 22, Proto: "tcp", Present: false, Exposed: true, Baseline: false},
		{PortID: "p8080", HostID: "h2", Port: 8080, Proto: "tcp", Present: true, Exposed: true, Baseline: false}, // duplicate in batch
		{PortID: "p999", HostID: "h4", Port: 999, Proto: "tcp", Present: true, Exposed: true, Baseline: false},
	}
	existing := map[ExposureKey]bool{{HostID: "h4", PortID: "p999"}: true}

	ids := func(cs []PortCandidate) []string {
		out := make([]string, 0, len(cs))
		for _, c := range cs {
			out = append(out, c.PortID)
		}
		return out
	}

	got := SelectExposureCandidates(all, existing, true, MaxExposurePerCycle)
	if want := []string{"p445", "p3389", "p8080"}; !reflect.DeepEqual(ids(got), want) {
		t.Fatalf("selected = %v, want %v", ids(got), want)
	}
	if disabled := SelectExposureCandidates(all, existing, false, MaxExposurePerCycle); len(disabled) != 0 {
		t.Fatalf("disabled rule must select nothing: %v", ids(disabled))
	}
	if zero := SelectExposureCandidates(all, existing, true, 0); len(zero) != 0 {
		t.Fatalf("max=0 must select nothing: %v", ids(zero))
	}
	if capped := SelectExposureCandidates(all, existing, true, 2); !reflect.DeepEqual(ids(capped), []string{"p445", "p3389"}) {
		t.Fatalf("capped = %v", ids(capped))
	}
	if noneExisting := SelectExposureCandidates(all, nil, true, 10); !reflect.DeepEqual(ids(noneExisting), []string{"p445", "p3389", "p8080", "p999"}) {
		t.Fatalf("without existing = %v", ids(noneExisting))
	}

	// Never more than 20 per cycle.
	many := make([]PortCandidate, 0, 25)
	for i := 0; i < 25; i++ {
		many = append(many, PortCandidate{PortID: fmt.Sprintf("px%d", i), HostID: fmt.Sprintf("hx%d", i), Port: 9000 + i, Present: true, Exposed: true})
	}
	if manySel := SelectExposureCandidates(many, nil, true, MaxExposurePerCycle); len(manySel) != 20 {
		t.Fatalf("cap = %d, want 20", len(manySel))
	}

	sev := map[int]string{445: "high", 3389: "high", 8080: "medium", 22: "medium", 80: "medium"}
	for port, want := range sev {
		if got := SeverityForExposedPort(port); got != want {
			t.Errorf("SeverityForExposedPort(%d) = %q, want %q", port, got, want)
		}
	}
	if got, want := ExposureTitle("tcp", 8080), "非基线端口暴露 · tcp/8080"; got != want {
		t.Errorf("ExposureTitle = %q, want %q", got, want)
	}
	if got, want := ExposureTitle("", 445), "非基线端口暴露 · tcp/445"; got != want {
		t.Errorf("ExposureTitle empty proto = %q, want %q", got, want)
	}
	if got, want := ExposureTitle("UDP", 53), "非基线端口暴露 · udp/53"; got != want {
		t.Errorf("ExposureTitle udp = %q, want %q", got, want)
	}
}

func TestBuildExposedPortThreat(t *testing.T) {
	now := time.Date(2026, 2, 3, 4, 5, 6, 0, time.UTC)
	c := PortCandidate{
		PortID: "port_1", HostID: "h_1", HostName: "nas-01", Proto: "tcp", BindAddr: "0.0.0.0",
		Port: 445, ProcessName: "smbd", Present: true, Exposed: true,
	}
	nt := BuildExposedPortThreat(c, "thr_1", now)
	if nt.ID != "thr_1" || !nt.TS.Equal(now) {
		t.Fatalf("identity: %+v", nt)
	}
	if nt.Severity != "high" || nt.Type != TypeExposedPort || nt.Title != "非基线端口暴露 · tcp/445" {
		t.Fatalf("severity/type/title: %+v", nt)
	}
	if nt.HostID != "h_1" || nt.Source != "port-baseline" || nt.Confidence != 85 || nt.Intel != "本地端口基线" {
		t.Fatalf("source/confidence/intel: %+v", nt)
	}
	if nt.RelatedPort == nil || *nt.RelatedPort != "port_1" {
		t.Fatalf("related port = %v, want port_1", nt.RelatedPort)
	}
	if nt.IntelSyncID != nil {
		t.Fatalf("exposed port threat must not carry intel_sync_id: %v", *nt.IntelSyncID)
	}
	var indicators []PortIndicator
	if err := json.Unmarshal(nt.IndicatorsJSON, &indicators); err != nil {
		t.Fatalf("indicators JSON: %v", err)
	}
	wantInd := []PortIndicator{{Kind: "port", Value: "tcp/445"}}
	if !reflect.DeepEqual(indicators, wantInd) {
		t.Fatalf("indicators = %+v, want %+v", indicators, wantInd)
	}
	for _, raw := range [][]byte{nt.EvidenceJSON, nt.AdviceJSON} {
		var arr []string
		if err := json.Unmarshal(raw, &arr); err != nil {
			t.Fatalf("evidence/advice must be a JSON string array: %v (%s)", err, raw)
		}
		if len(arr) == 0 {
			t.Fatal("evidence/advice must not be empty")
		}
	}
	var advice []string
	_ = json.Unmarshal(nt.AdviceJSON, &advice)
	joinedAdvice := strings.Join(advice, "\n")
	if !strings.Contains(joinedAdvice, "人工核查") || !strings.Contains(joinedAdvice, "不会自动封禁") {
		t.Fatalf("advice must suggest manual review and no auto-block: %q", joinedAdvice)
	}
	if !strings.Contains(nt.Description, "nas-01") || !strings.Contains(nt.Description, "tcp/445") {
		t.Fatalf("description: %q", nt.Description)
	}
	if high := BuildExposedPortThreat(PortCandidate{PortID: "p", HostID: "h", Port: 3389, Proto: "tcp", Present: true, Exposed: true}, "thr_2", now); high.Severity != "high" {
		t.Fatalf("3389 severity = %q, want high", high.Severity)
	}
	if med := BuildExposedPortThreat(PortCandidate{PortID: "p", HostID: "h", Port: 8080, Proto: "tcp", Present: true, Exposed: true}, "thr_3", now); med.Severity != "medium" {
		t.Fatalf("8080 severity = %q, want medium", med.Severity)
	}
}

func TestBuildSyncThreat(t *testing.T) {
	now := time.Date(2026, 2, 3, 4, 5, 6, 0, time.UTC)
	iocs := GenerateIOCs("sync_1", 1, now)
	nt := BuildSyncThreat("thr_sync", "sync_1", "h_1", "web-01", iocs, now)
	if nt.ID != "thr_sync" || !nt.TS.Equal(now) {
		t.Fatalf("identity: %+v", nt)
	}
	if nt.Severity != "high" || nt.Type != TypeIntelC2 || nt.Title != "C2 可疑外联命中（本地情报同步）" {
		t.Fatalf("severity/type/title: %+v", nt)
	}
	if nt.HostID != "h_1" || nt.Source != "local-sync" || nt.Confidence != 85 {
		t.Fatalf("source/confidence: %+v", nt)
	}
	if nt.RelatedPort != nil {
		t.Fatalf("sync threat must not have related_port, got %v", *nt.RelatedPort)
	}
	if nt.IntelSyncID == nil || *nt.IntelSyncID != "sync_1" {
		t.Fatalf("intel_sync_id = %v", nt.IntelSyncID)
	}
	if nt.Intel != iocs[1].Value {
		t.Fatalf("intel = %q, want domain IOC %q", nt.Intel, iocs[1].Value)
	}
	var indicators, evidence, advice []string
	if err := json.Unmarshal(nt.IndicatorsJSON, &indicators); err != nil {
		t.Fatalf("indicators must be JSON string array: %v (%s)", err, nt.IndicatorsJSON)
	}
	if err := json.Unmarshal(nt.EvidenceJSON, &evidence); err != nil {
		t.Fatalf("evidence must be JSON string array: %v", err)
	}
	if err := json.Unmarshal(nt.AdviceJSON, &advice); err != nil {
		t.Fatalf("advice must be JSON string array: %v", err)
	}
	if len(indicators) != 3 || len(evidence) == 0 || len(advice) == 0 {
		t.Fatalf("unexpected arrays: indicators=%v evidence=%v advice=%v", indicators, evidence, advice)
	}
	for i, ioc := range iocs {
		if want := ioc.Kind + ":" + ioc.Value; indicators[i] != want {
			t.Errorf("indicator[%d] = %q, want %q", i, indicators[i], want)
		}
	}
	if !strings.Contains(strings.Join(advice, "\n"), "不会自动封禁") {
		t.Fatalf("advice must state no auto-block: %v", advice)
	}
	if !strings.Contains(nt.Description, "web-01") {
		t.Fatalf("description should name host: %q", nt.Description)
	}
}

func TestRoutesContainNoDangerousEndpoints(t *testing.T) {
	svc := &Service{srv: &api.Server{}, now: time.Now}
	r := chi.NewRouter()
	svc.routes(r)

	var got []string
	if err := chi.Walk(r, func(method, route string, _ http.Handler, _ ...func(http.Handler) http.Handler) error {
		got = append(got, method+" "+route)
		return nil
	}); err != nil {
		t.Fatalf("walk routes: %v", err)
	}
	sort.Strings(got)
	want := []string{
		"GET /threat-intel",
		"GET /threats",
		"GET /threats/summary",
		"GET /threats/{id}",
		"POST /threats/intel/sync",
		"POST /threats/{id}/ack",
		"POST /threats/{id}/false-positive",
	}
	sort.Strings(want)
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("threat routes = %v, want %v", got, want)
	}
	forbidden := []string{
		"block", "ban", "isolate", "quarantine", "fix", "delete", "remove", "kill", "exec",
		"nft", "firewall", "apply", "resolve", "close", "drop", "deny", "action", "process",
		"signal", "restart", "remediation", "enforce",
	}
	for _, rt := range got {
		method := strings.SplitN(rt, " ", 2)[0]
		if method != http.MethodGet && method != http.MethodPost {
			t.Errorf("unexpected HTTP method in threat routes: %s", rt)
		}
		lower := strings.ToLower(rt)
		for _, word := range forbidden {
			if strings.Contains(lower, word) {
				t.Errorf("route %q contains forbidden capability word %q", rt, word)
			}
		}
	}

	// Static routes must win over /threats/{id} for their exact paths.
	match := func(method, path string) string {
		rctx := chi.NewRouteContext()
		if !r.Match(rctx, method, path) {
			return ""
		}
		return rctx.RoutePattern()
	}
	if p := match(http.MethodGet, "/threats/summary"); p != "/threats/summary" {
		t.Errorf("GET /threats/summary matched %q", p)
	}
	if p := match(http.MethodPost, "/threats/intel/sync"); p != "/threats/intel/sync" {
		t.Errorf("POST /threats/intel/sync matched %q", p)
	}
	if p := match(http.MethodGet, "/threat-intel"); p != "/threat-intel" {
		t.Errorf("GET /threat-intel matched %q", p)
	}
	if p := match(http.MethodGet, "/threats/thr_abc"); p != "/threats/{id}" {
		t.Errorf("GET /threats/thr_abc matched %q", p)
	}
	if p := match(http.MethodPost, "/threats/thr_abc/ack"); p != "/threats/{id}/ack" {
		t.Errorf("POST /threats/thr_abc/ack matched %q", p)
	}
	if p := match(http.MethodDelete, "/threats/thr_abc"); p != "" {
		t.Errorf("DELETE must not match anything, got %q", p)
	}
	// There must be no intel list alias or wildcard route with a dangerous verb.
	for _, method := range []string{http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete} {
		for _, path := range []string{"/threats/thr_abc", "/threats", "/threat-intel", "/threats/thr_abc/resolve"} {
			if p := match(method, path); p != "" {
				t.Errorf("%s %s unexpectedly matched %q", method, path, p)
			}
		}
	}
}

func TestThreatModelJSONShape(t *testing.T) {
	nt := BuildSyncThreat("thr_1", "sync_1", "h_1", "web-01", GenerateIOCs("sync_1", 1, time.Now().UTC()), time.Now().UTC())
	th := Threat{
		ID: "thr_1", Severity: "high", Type: TypeIntelC2, Title: nt.Title, HostID: "h_1", HostName: "web-01",
		Status: StatusOpen, Source: nt.Source, Confidence: nt.Confidence, Intel: nt.Intel, Description: nt.Description,
		IndicatorsJSON: nt.IndicatorsJSON, EvidenceJSON: nt.EvidenceJSON, AdviceJSON: nt.AdviceJSON,
		Indicators: nt.IndicatorsJSON, Evidence: nt.EvidenceJSON, Advice: adviceText(nt.AdviceJSON),
		IntelSyncID: nt.IntelSyncID,
	}
	raw, err := json.Marshal(th)
	if err != nil {
		t.Fatalf("marshal threat: %v", err)
	}
	var m map[string]any
	if err := json.Unmarshal(raw, &m); err != nil {
		t.Fatalf("unmarshal threat: %v", err)
	}
	for _, key := range []string{
		"id", "ts", "severity", "type", "title", "host_id", "host_name", "status", "source", "confidence",
		"intel", "description", "indicators_json", "evidence_json", "advice_json", "related_port",
		"related_port_info", "ack_by", "ack_at", "fp_reason", "fp_by", "fp_at", "intel_sync_id",
		"indicators", "evidence", "advice",
	} {
		if _, ok := m[key]; !ok {
			t.Errorf("threat JSON missing key %q", key)
		}
	}
	if _, ok := m["host"]; ok {
		t.Error("host summary must be omitted unless set (detail only)")
	}
	if _, ok := m["related_port"]; !ok || m["related_port"] != nil {
		t.Errorf("related_port should be present and null, got %v", m["related_port"])
	}
	if _, ok := m["related_port_info"]; !ok || m["related_port_info"] != nil {
		t.Errorf("related_port_info should be present and null, got %v", m["related_port_info"])
	}
	var arr []string
	if err := json.Unmarshal(raw, &struct {
		Indicators *[]string `json:"indicators"`
	}{Indicators: &arr}); err != nil {
		t.Fatalf("indicators alias should be a JSON string array: %v", err)
	}
	if len(arr) != 3 {
		t.Fatalf("indicators alias length = %d, want 3", len(arr))
	}
	if m["advice"] == "" {
		t.Error("advice compatibility alias should be non-empty text")
	}
}
