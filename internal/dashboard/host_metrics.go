package dashboard

import (
	"context"
	"errors"
	"fmt"
	"math"
	"net/http"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/mkzhou1991/micro-ops/internal/api"
	"github.com/mkzhou1991/micro-ops/internal/auth"
	"github.com/mkzhou1991/micro-ops/internal/metrics"
	"github.com/mkzhou1991/micro-ops/internal/vmetrics"
)

var (
	errVMUnavailable = errors.New("victoriametrics unavailable")

	catalogByKey = func() map[string]metrics.MetricDef {
		m := make(map[string]metrics.MetricDef, len(metrics.Catalog))
		for _, d := range metrics.Catalog {
			m[d.Key] = d
		}
		return m
	}()

	defaultMetricKeys = []string{"cpu_percent", "memory_percent", "disk_percent", "net_rx_bps", "net_tx_bps"}
)

type metricSeriesItem struct {
	Metric string            `json:"metric"`
	Key    string            `json:"key"`
	Unit   string            `json:"unit"`
	Title  string            `json:"title"`
	Labels map[string]string `json:"labels"`
	Points [][2]float64      `json:"points"`
}

type hostMetricSeriesResponse struct {
	HostID      string             `json:"host_id"`
	Metric      string             `json:"metric"`
	Unit        string             `json:"unit"`
	Range       string             `json:"range"`
	From        time.Time          `json:"from"`
	To          time.Time          `json:"to"`
	StepSeconds int                `json:"step_seconds"`
	Series      []metricSeriesItem `json:"series"`
}

// parseMetricKeys expands repeated and/or comma-separated metric parameters,
// keeping only keys from internal/metrics.Catalog. Empty input selects the
// documented defaults.
func parseMetricKeys(values []string) ([]string, error) {
	out := make([]string, 0)
	seen := make(map[string]struct{})
	for _, v := range values {
		for _, part := range strings.Split(v, ",") {
			key := strings.TrimSpace(part)
			if key == "" {
				continue
			}
			if _, ok := catalogByKey[key]; !ok {
				return nil, fmt.Errorf("%w: %s", errUnknownMetric, key)
			}
			if _, dup := seen[key]; dup {
				continue
			}
			seen[key] = struct{}{}
			out = append(out, key)
		}
	}
	if len(out) == 0 {
		return append([]string(nil), defaultMetricKeys...), nil
	}
	return out, nil
}

// buildHostMetricQuery maps a catalog key to a fixed server-side PromQL
// template. hostID is validated against [A-Za-z0-9_-]+ before interpolation, so
// callers can never inject arbitrary PromQL. Network rates are summed across
// NICs; filesystem metrics intentionally return one series per mountpoint.
func buildHostMetricQuery(key, hostID string) (string, metrics.MetricDef, error) {
	def, ok := catalogByKey[key]
	if !ok {
		return "", metrics.MetricDef{}, fmt.Errorf("%w: %s", errUnknownMetric, key)
	}
	if !validHostID(hostID) {
		return "", metrics.MetricDef{}, errHostIDInvalid
	}
	if strings.HasPrefix(key, "net_") {
		return fmt.Sprintf("sum(%s{host_id=%q})", def.Name, hostID), def, nil
	}
	return fmt.Sprintf("%s{host_id=%q}", def.Name, hostID), def, nil
}

func cleanSeriesLabels(in map[string]string) map[string]string {
	out := make(map[string]string, len(in))
	for k, v := range in {
		switch k {
		case "__name__", "host_id", "host_name", "instance":
			continue
		}
		out[k] = v
	}
	return out
}

func sanitizePoints(points []vmetrics.Point) [][2]float64 {
	out := make([][2]float64, 0, len(points))
	for _, pt := range points {
		if math.IsNaN(pt.TS) || math.IsInf(pt.TS, 0) || math.IsNaN(pt.Value) || math.IsInf(pt.Value, 0) {
			continue
		}
		out = append(out, [2]float64{pt.TS, pt.Value})
	}
	return out
}

func seriesKey(metricKey string, labels map[string]string) string {
	if len(labels) == 0 {
		return metricKey
	}
	keys := make([]string, 0, len(labels))
	for k := range labels {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	parts := make([]string, 0, len(keys))
	for _, k := range keys {
		parts = append(parts, k+"="+labels[k])
	}
	return metricKey + "{" + strings.Join(parts, ",") + "}"
}

// queryRangeAll runs the fixed set of range queries with bounded concurrency
// and preserves result order. Any failure is reported to the caller so the
// handler can surface vm_unavailable instead of silently returning partial
// data.
func queryRangeAll(ctx context.Context, vm *vmetrics.Client, queries []string, from, to time.Time, step time.Duration) ([][]vmetrics.Series, error) {
	if vm == nil {
		return nil, errVMUnavailable
	}
	results := make([][]vmetrics.Series, len(queries))
	errs := make([]error, len(queries))
	sem := make(chan struct{}, 6)
	var wg sync.WaitGroup
	for i, q := range queries {
		wg.Add(1)
		go func(i int, q string) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			results[i], errs[i] = vm.QueryRange(ctx, q, from, to, step)
		}(i, q)
	}
	wg.Wait()
	for i, err := range errs {
		if err != nil {
			return nil, fmt.Errorf("query[%d]: %w", i, err)
		}
	}
	return results, nil
}

func (h *handler) handleHostMetricsSeries(w http.ResponseWriter, r *http.Request) {
	p, ok := auth.FromContext(r.Context())
	if !ok {
		api.WriteError(w, r, http.StatusUnauthorized, "auth.required", "请先登录")
		return
	}
	id := chi.URLParam(r, "id")
	if !validHostID(id) {
		api.WriteError(w, r, http.StatusUnprocessableEntity, "validation_failed", "主机 ID 非法")
		return
	}
	q := r.URL.Query()
	rangeKey, rangeDur, ok := parseRange(q.Get("range"), seriesRanges)
	if !ok {
		api.WriteError(w, r, http.StatusUnprocessableEntity, "validation_failed", "range 参数非法，可选 1h / 6h / 24h / 7d / 30d / 90d / 180d / 365d")
		return
	}
	if rangeDur > time.Duration(exploreRetentionDays(h))*24*time.Hour {
		api.WriteError(w, r, http.StatusUnprocessableEntity, "range_exceeds_retention", "range 超过指标保留周期")
		return
	}
	keys, err := parseMetricKeys(q["metric"])
	if err != nil {
		api.WriteError(w, r, http.StatusUnprocessableEntity, "validation_failed", "metric 参数非法，仅支持指标目录中的 key")
		return
	}
	target, err := h.loadHostTarget(r.Context(), p, id, "metrics.read")
	if err != nil {
		h.handleHostLookupError(w, r, err)
		return
	}
	if !target.CapabilityEnabled {
		api.WriteError(w, r, http.StatusForbidden, "capability_disabled", "主机未启用该能力: metrics.read")
		return
	}
	queries := make([]string, len(keys))
	defs := make([]metrics.MetricDef, len(keys))
	for i, key := range keys {
		query, def, qerr := buildHostMetricQuery(key, id)
		if qerr != nil {
			api.WriteError(w, r, http.StatusUnprocessableEntity, "validation_failed", "metric 参数非法")
			return
		}
		queries[i], defs[i] = query, def
	}
	if h.s.VM == nil {
		api.WriteError(w, r, http.StatusServiceUnavailable, "vm_unavailable", "时序数据库暂不可用")
		return
	}
	from, to := rangeWindow(time.Now().UTC(), rangeDur)
	step := computeStep(rangeDur)
	results, err := queryRangeAll(r.Context(), h.s.VM, queries, from, to, step)
	if err != nil {
		h.warn("host metrics series query failed", "host_id", id, "error", err)
		api.WriteError(w, r, http.StatusServiceUnavailable, "vm_unavailable", "时序数据库暂不可用")
		return
	}
	series := make([]metricSeriesItem, 0)
	for i, res := range results {
		for _, s := range res {
			labels := cleanSeriesLabels(s.Metric)
			series = append(series, metricSeriesItem{
				Metric: defs[i].Key,
				Key:    seriesKey(defs[i].Key, labels),
				Unit:   defs[i].Unit,
				Title:  defs[i].Title,
				Labels: labels,
				Points: sanitizePoints(s.Points),
			})
		}
	}
	// For the common single-metric call these mirror the catalog definition;
	// for multi-metric calls metric is the comma-joined key list and unit is
	// only set when every requested metric shares the same unit.
	unit := ""
	if len(defs) > 0 {
		unit = defs[0].Unit
		for _, d := range defs[1:] {
			if d.Unit != unit {
				unit = ""
				break
			}
		}
	}
	api.WriteJSON(w, http.StatusOK, hostMetricSeriesResponse{
		HostID:      id,
		Metric:      strings.Join(keys, ","),
		Unit:        unit,
		Range:       rangeKey,
		From:        from,
		To:          to,
		StepSeconds: int(step / time.Second),
		Series:      series,
	})
}
