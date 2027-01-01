package dashboard

import (
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/mkzhou1991/micro-ops/internal/metrics"
)

func TestExploreNiceStepBounds(t *testing.T) {
	cases := []struct {
		span time.Duration
		max  int
	}{
		{time.Hour, 600}, {24 * time.Hour, 600}, {7 * 24 * time.Hour, 600},
		{30 * 24 * time.Hour, 600}, {90 * 24 * time.Hour, 600}, {180 * 24 * time.Hour, 600},
		{365 * 24 * time.Hour, 600}, {90 * 24 * time.Hour, 1500},
	}
	for _, tc := range cases {
		step := exploreNiceStep(tc.span, tc.max)
		points := int(tc.span/step) + 1
		if points > tc.max {
			t.Errorf("span=%v step=%v => %d points > %d", tc.span, step, points, tc.max)
		}
		if step < 15*time.Second {
			t.Errorf("step below granularity: %v", step)
		}
	}
	if got := exploreNiceStep(90*24*time.Hour, 600); got != 6*time.Hour {
		t.Errorf("90d step = %v, want 6h", got)
	}
	if got := exploreNiceStep(365*24*time.Hour, 600); got != 24*time.Hour {
		t.Errorf("365d step = %v, want 24h", got)
	}
}

func TestResolveExploreWindow(t *testing.T) {
	now := time.Date(2027, 1, 1, 12, 0, 0, 0, time.UTC)
	cases := []struct {
		q    url.Values
		ret  int
		ok   bool
		code string
		key  string
		from time.Time
		to   time.Time
	}{
		{url.Values{}, 400, true, "", "24h", now.Add(-24 * time.Hour), now},
		{url.Values{"range": {"90d"}}, 400, true, "", "90d", now.Add(-90 * 24 * time.Hour), now},
		{url.Values{"range": {"365d"}}, 400, true, "", "365d", now.Add(-365 * 24 * time.Hour), now},
		{url.Values{"range": {"90d"}}, 30, false, "range_exceeds_retention", "", time.Time{}, time.Time{}},
		{url.Values{"range": {"2h"}}, 400, false, "validation_failed", "", time.Time{}, time.Time{}},
		{url.Values{"from": {"2026-12-01T00:00:00Z"}, "to": {"2026-12-31T00:00:00Z"}}, 400, true, "", "custom",
			time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC), time.Date(2026, 12, 31, 0, 0, 0, 0, time.UTC)},
		{url.Values{"from": {"1764547200"}, "to": {"1767225600"}}, 400, true, "", "custom",
			time.Unix(1764547200, 0).UTC(), time.Unix(1767225600, 0).UTC()},
		{url.Values{"from": {"2026-12-01T00:00:00Z"}}, 400, false, "validation_failed", "", time.Time{}, time.Time{}},
		{url.Values{"from": {"2027-02-01T00:00:00Z"}, "to": {"2026-12-01T00:00:00Z"}}, 400, false, "validation_failed", "", time.Time{}, time.Time{}},
		{url.Values{"from": {"2026-01-01T00:00:00Z"}, "to": {"2026-12-31T00:00:00Z"}}, 90, false, "range_exceeds_retention", "", time.Time{}, time.Time{}},
		{url.Values{"from": {"2023-01-01T00:00:00Z"}, "to": {"2023-01-02T00:00:00Z"}}, 400, false, "range_exceeds_retention", "", time.Time{}, time.Time{}},
		{url.Values{"from": {"2027-01-01T12:10:00Z"}, "to": {"2027-01-01T12:20:00Z"}}, 400, false, "validation_failed", "", time.Time{}, time.Time{}},
	}
	for i, tc := range cases {
		win, code, msg := resolveExploreWindow(tc.q, now, tc.ret)
		if tc.ok {
			if code != "" {
				t.Errorf("case %d: unexpected error %s %s", i, code, msg)
				continue
			}
			if win.RangeKey != tc.key || !win.From.Equal(tc.from) || !win.To.Equal(tc.to) {
				t.Errorf("case %d: got %+v, want key=%s from=%v to=%v", i, win, tc.key, tc.from, tc.to)
			}
		} else if code != tc.code {
			t.Errorf("case %d: code=%q want %q (%s)", i, code, tc.code, msg)
		}
	}
}

func TestBuildExploreQueryTemplates(t *testing.T) {
	cpu, _ := metrics.ByKey("cpu_percent")
	q, unit, rate := buildExploreQuery(cpu, "h_1|h_2", 5*time.Minute, 15*time.Second)
	if q != `micromgr_cpu_usage_percent{host_id=~"h_1|h_2"}` || unit != "%" || rate != "" {
		t.Fatalf("cpu query = %q unit=%q rate=%q", q, unit, rate)
	}
	netKey, _ := metrics.ByKey("net_rx_bps")
	q, _, _ = buildExploreQuery(netKey, "", 5*time.Minute, 15*time.Second)
	if q != `sum by (host_id, host_name) (micromgr_network_receive_bytes_per_second)` {
		t.Fatalf("net query = %q", q)
	}
	tcp, _ := metrics.ByKey("tcp_connections")
	q, _, _ = buildExploreQuery(tcp, "h1", 5*time.Minute, 15*time.Second)
	if q != `sum by (host_id, host_name, state) (micromgr_tcp_connections{host_id=~"h1"})` {
		t.Fatalf("tcp query = %q", q)
	}
	counter, _ := metrics.ByKey("disk_read_bytes_total")
	q, unit, rate = buildExploreQuery(counter, "", time.Hour, 15*time.Second)
	if q != `rate(node_disk_read_bytes_total[3600s])` || unit != "B/s" || rate != "1h0m0s" {
		t.Fatalf("counter query = %q unit=%q rate=%q", q, unit, rate)
	}
}

func TestComputeExploreStats(t *testing.T) {
	st := computeExploreStats([][2]float64{{1, 10}, {2, 30}, {3, 20}})
	if st.Count != 3 || *st.Last != 20 || *st.Min != 10 || *st.Max != 30 || *st.Avg != 20 {
		t.Fatalf("unexpected stats: %+v", st)
	}
	empty := computeExploreStats(nil)
	if empty.Count != 0 || empty.Last != nil {
		t.Fatalf("unexpected empty stats: %+v", empty)
	}
}

func TestCounterRateUnit(t *testing.T) {
	if counterRateUnit("bytes") != "B/s" || counterRateUnit("count") != "/s" || counterRateUnit("s") != "s/s" {
		t.Fatal("unexpected rate units")
	}
	if !strings.Contains(buildExploreQueryMust(t, "net_receive_bytes_total"), "rate(node_network_receive_bytes_total") {
		t.Fatal("counter template missing rate()")
	}
}

func buildExploreQueryMust(t *testing.T, key string) string {
	t.Helper()
	def, ok := metrics.ByKey(key)
	if !ok {
		t.Fatalf("missing key %s", key)
	}
	q, _, _ := buildExploreQuery(def, "", 5*time.Minute, 15*time.Second)
	return q
}
