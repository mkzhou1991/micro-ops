package dashboard

import (
	"errors"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/mkzhou1991/micro-ops/internal/auth"
)

func TestHostScopeSQLGlobal(t *testing.T) {
	p := &auth.Principal{UserID: "u_admin", Role: "admin", ScopeGroups: map[string]bool{"grp_a": true}}
	sc := newHostScope(p, "", "")
	if !sc.global {
		t.Fatal("admin must have global host scope")
	}
	a := &argList{}
	if conds := sc.hostWhere("h", a); len(conds) != 0 || len(a.args) != 0 {
		t.Fatalf("global hostWhere = %v args=%v, want empty", conds, a.args)
	}
	a = &argList{}
	if conds := sc.groupWhere("g", a); len(conds) != 0 || len(a.args) != 0 {
		t.Fatalf("global groupWhere = %v args=%v, want empty", conds, a.args)
	}
	a = &argList{}
	pred := sc.alertPredicate(a)
	if !strings.Contains(pred, "a.host_id IS NULL") {
		t.Fatalf("global alert predicate should include host-less alerts: %s", pred)
	}
	if !strings.Contains(pred, "a.host_id IS NOT NULL") {
		t.Fatalf("global alert predicate should include host-bound alerts: %s", pred)
	}
	if len(a.args) != 0 {
		t.Fatalf("global alert predicate args = %v, want none", a.args)
	}
	a = &argList{}
	if got := sc.jobVisibility("j", a, []string{"u_admin"}); got != "" || len(a.args) != 0 {
		t.Fatalf("global unfiltered jobVisibility = %q args=%v, want empty", got, a.args)
	}
	a = &argList{}
	if got := sc.auditPredicate("e", a); got != "TRUE" {
		t.Fatalf("global auditPredicate = %q, want TRUE", got)
	}
}

func TestHostScopeSQLScopedAndFilters(t *testing.T) {
	// Operators/viewers with configured scope_groups are not global even though
	// their role is not admin.
	p := &auth.Principal{UserID: "u_op", Username: "op", Role: "operator", ScopeGroups: map[string]bool{"grp_b": true, "grp_a": true}}
	sc := newHostScope(p, "grp_a", "staging")
	if sc.global {
		t.Fatal("principal with scope_groups must not be global")
	}
	if !reflect.DeepEqual(sc.scopeGroups, []string{"grp_a", "grp_b"}) {
		t.Fatalf("scopeGroups = %v, want sorted [grp_a grp_b]", sc.scopeGroups)
	}

	a := &argList{}
	conds := sc.hostWhere("h", a)
	wantConds := []string{"h.group_id = ANY($1)", "h.group_id = $2", "h.env = $3"}
	if !reflect.DeepEqual(conds, wantConds) {
		t.Fatalf("hostWhere = %v, want %v", conds, wantConds)
	}
	if len(a.args) != 3 {
		t.Fatalf("args count = %d, want 3", len(a.args))
	}
	if !reflect.DeepEqual(a.args[0], []string{"grp_a", "grp_b"}) || a.args[1] != "grp_a" || a.args[2] != "staging" {
		t.Fatalf("args = %#v", a.args)
	}

	a = &argList{}
	conds = sc.groupWhere("g", a)
	wantConds = []string{"g.id = ANY($1)", "g.id = $2", "g.env = $3"}
	if !reflect.DeepEqual(conds, wantConds) {
		t.Fatalf("groupWhere = %v, want %v", conds, wantConds)
	}

	// With a group/env filter host-less (global) alerts must be excluded.
	a = &argList{}
	pred := sc.alertPredicate(a)
	if strings.Contains(pred, "a.host_id IS NULL") {
		t.Fatalf("filtered alert predicate must exclude host-less alerts: %s", pred)
	}
	for _, want := range []string{"a.host_id IS NOT NULL", "h.group_id = ANY($1)", "h.group_id = $2", "h.env = $3"} {
		if !strings.Contains(pred, want) {
			t.Fatalf("alert predicate %q missing %q", pred, want)
		}
	}
}

func TestHostScopeSQLAlertPredicateScopedWithoutFilter(t *testing.T) {
	p := &auth.Principal{UserID: "u_viewer", Role: "viewer", ScopeGroups: map[string]bool{"grp_a": true}}
	sc := newHostScope(p, "", "")
	a := &argList{}
	pred := sc.alertPredicate(a)
	if !strings.Contains(pred, "a.host_id IS NULL") {
		t.Fatalf("unfiltered scoped summary should count host-less alerts: %s", pred)
	}
	if !strings.Contains(pred, "h.group_id = ANY($1)") {
		t.Fatalf("scoped alert predicate missing scope filter: %s", pred)
	}
	if !reflect.DeepEqual(a.args, []any{[]string{"grp_a"}}) {
		t.Fatalf("args = %#v", a.args)
	}
}

func TestHostScopeSQLJobVisibility(t *testing.T) {
	p := &auth.Principal{UserID: "u_op", Username: "op", Role: "operator", ScopeGroups: map[string]bool{"grp_a": true}}
	sc := newHostScope(p, "", "")
	a := &argList{}
	vis := sc.jobVisibility("j", a, []string{"u_op", "op"})
	for _, want := range []string{
		"EXISTS (SELECT 1 FROM jobs.job_targets jt",
		"NOT EXISTS (SELECT 1 FROM jobs.job_targets jt",
		"j.requested_by = ANY($2)",
		"h.group_id = ANY($1)",
	} {
		if !strings.Contains(vis, want) {
			t.Fatalf("scoped jobVisibility %q missing %q", vis, want)
		}
	}
	if !reflect.DeepEqual(a.args[0], []string{"grp_a"}) {
		t.Fatalf("first job arg = %#v, want scope groups", a.args[0])
	}
	if !reflect.DeepEqual(a.args[1], []string{"u_op", "op"}) {
		t.Fatalf("second job arg = %#v, want self identifiers", a.args[1])
	}

	// Global principal with a group/env filter must not bypass the filter via
	// requested_by; only all-targets-in-filter jobs are counted.
	admin := &auth.Principal{UserID: "u_admin", Role: "admin"}
	sc = newHostScope(admin, "grp_a", "prod")
	a = &argList{}
	vis = sc.jobVisibility("j", a, []string{"u_admin"})
	if vis == "" {
		t.Fatal("filtered global jobVisibility must not be empty")
	}
	if strings.Contains(vis, "requested_by") {
		t.Fatalf("filtered global jobVisibility should not bypass filters: %q", vis)
	}
	for _, want := range []string{"h.group_id = $1", "h.env = $2"} {
		if !strings.Contains(vis, want) {
			t.Fatalf("filtered jobVisibility %q missing %q", vis, want)
		}
	}
}

func TestHostScopeSQLAuditPredicate(t *testing.T) {
	p := &auth.Principal{UserID: "u_op", Role: "operator", ScopeGroups: map[string]bool{"grp_a": true}}
	sc := newHostScope(p, "", "")
	a := &argList{}
	pred := sc.auditPredicate("e", a)
	for _, want := range []string{"e.host_id = ''", "EXISTS (SELECT 1 FROM config.hosts h", "h.group_id = ANY($1)"} {
		if !strings.Contains(pred, want) {
			t.Fatalf("auditPredicate %q missing %q", pred, want)
		}
	}
	if !reflect.DeepEqual(a.args, []any{[]string{"grp_a"}}) {
		t.Fatalf("audit args = %#v", a.args)
	}

	// A global principal with a group filter still restricts host-bound events.
	admin := &auth.Principal{UserID: "u_admin", Role: "admin"}
	sc = newHostScope(admin, "grp_x", "")
	a = &argList{}
	pred = sc.auditPredicate("e", a)
	if !strings.Contains(pred, "h.group_id = $1") || !reflect.DeepEqual(a.args, []any{"grp_x"}) {
		t.Fatalf("filtered global auditPredicate = %q args=%#v", pred, a.args)
	}
}

func TestHostScopeWithoutScopeGroupsMatchesNothing(t *testing.T) {
	// HasGlobalScope treats an empty scope_groups set as global; this guards the
	// explicit non-global structure by checking the group list helper never
	// invents groups.
	p := &auth.Principal{UserID: "u_viewer", Role: "viewer", ScopeGroups: map[string]bool{}}
	if got := scopeGroupList(p); len(got) != 0 {
		t.Fatalf("scopeGroupList(empty) = %v", got)
	}
	sc := hostScope{global: false, scopeGroups: []string{}}
	a := &argList{}
	conds := sc.hostWhere("h", a)
	if len(conds) != 1 || conds[0] != "h.group_id = ANY($1)" {
		t.Fatalf("hostWhere = %v", conds)
	}
	if groups, ok := a.args[0].([]string); !ok || len(groups) != 0 {
		t.Fatalf("empty scope must bind an empty text[] argument, got %#v", a.args[0])
	}
}

func TestHostFilterMetricQuery(t *testing.T) {
	global := hostFilter{}
	got, err := global.metricQuery("micromgr_network_receive_bytes_per_second")
	if err != nil {
		t.Fatalf("global query error: %v", err)
	}
	if want := "sum(micromgr_network_receive_bytes_per_second)"; got != want {
		t.Fatalf("global query = %q, want %q", got, want)
	}

	scoped := hostFilter{scoped: true, ids: []string{"h_b", "h_a", "h_b"}}
	got, err = scoped.metricQuery("micromgr_tcp_connections")
	if err != nil {
		t.Fatalf("scoped query error: %v", err)
	}
	if want := `sum(micromgr_tcp_connections{host_id=~"h_a|h_b"})`; got != want {
		t.Fatalf("scoped query = %q, want %q", got, want)
	}

	// A scoped principal with no visible hosts must never fall back to an
	// unfiltered cluster query.
	for name, f := range map[string]hostFilter{
		"nil ids":   {scoped: true},
		"empty ids": {scoped: true, ids: []string{}},
	} {
		if q, err := f.metricQuery("micromgr_tcp_connections"); !errors.Is(err, errNoVisibleHosts) || q != "" {
			t.Fatalf("%s: query=%q err=%v, want errNoVisibleHosts", name, q, err)
		}
	}

	// Host IDs containing PromQL syntax must be rejected, never escaped into a
	// selector.
	badIDs := []string{
		`h1"} or vector(1) #`,
		`h1|h2`,
		`h1"`,
		`h1} )`,
		`h1;drop`,
		`h1 space`,
		`h1\n`,
	}
	for _, id := range badIDs {
		f := hostFilter{scoped: true, ids: []string{"h_ok", id}}
		q, err := f.metricQuery("micromgr_tcp_connections")
		if !errors.Is(err, errHostIDInvalid) || q != "" {
			t.Fatalf("id %q: query=%q err=%v, want errHostIDInvalid", id, q, err)
		}
	}
}

func TestParseRange(t *testing.T) {
	if key, d, ok := parseRange("", summaryRanges); !ok || key != "1h" || d != time.Hour {
		t.Fatalf("default summary range = %q %v %v", key, d, ok)
	}
	for _, tc := range []struct {
		raw  string
		want time.Duration
	}{
		{"1h", time.Hour}, {"6h", 6 * time.Hour}, {"24h", 24 * time.Hour}, {"7d", 7 * 24 * time.Hour},
	} {
		if key, d, ok := parseRange(tc.raw, seriesRanges); !ok || key != tc.raw || d != tc.want {
			t.Fatalf("parseRange(%q) = %q %v %v", tc.raw, key, d, ok)
		}
	}
	if _, _, ok := parseRange("7d", summaryRanges); ok {
		t.Fatal("7d must be rejected for summary")
	}
	if _, _, ok := parseRange("2h", seriesRanges); ok {
		t.Fatal("2h must be rejected")
	}
	if _, _, ok := parseRange("1h; drop table", seriesRanges); ok {
		t.Fatal("arbitrary range must be rejected")
	}
}

func TestComputeStep(t *testing.T) {
	cases := []struct {
		r    time.Duration
		want time.Duration
	}{
		{time.Hour, 15 * time.Second},
		{6 * time.Hour, 45 * time.Second},
		{24 * time.Hour, 150 * time.Second},
		{7 * 24 * time.Hour, 1020 * time.Second},
	}
	for _, tc := range cases {
		got := computeStep(tc.r)
		if got != tc.want {
			t.Fatalf("computeStep(%v) = %v, want %v", tc.r, got, tc.want)
		}
		if got%stepGranularity != 0 {
			t.Fatalf("computeStep(%v) = %v not aligned to 15s", tc.r, got)
		}
		points := int(tc.r/got) + 1
		if points > maxSeriesPoints {
			t.Fatalf("computeStep(%v) yields %d points > %d", tc.r, points, maxSeriesPoints)
		}
	}
	// Pathological ranges still must not exceed the point budget.
	for _, r := range []time.Duration{time.Second, 30 * 24 * time.Hour, 365 * 24 * time.Hour} {
		step := computeStep(r)
		points := int(r/step) + 1
		if step < stepGranularity || step%stepGranularity != 0 || points > maxSeriesPoints {
			t.Fatalf("computeStep(%v) = %v (%d points)", r, step, points)
		}
	}
}

func TestRangeWindow(t *testing.T) {
	now := time.Date(2026, 3, 4, 5, 6, 7, 987654321, time.UTC)
	from, to := rangeWindow(now, 6*time.Hour)
	if !to.Equal(time.Date(2026, 3, 4, 5, 6, 7, 0, time.UTC)) {
		t.Fatalf("to = %v", to)
	}
	if !from.Equal(to.Add(-6 * time.Hour)) {
		t.Fatalf("from = %v, want to-6h", from)
	}
}
