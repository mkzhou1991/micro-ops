package dashboard

import (
	"bytes"
	"context"
	"encoding/csv"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/mkzhou1991/micro-ops/internal/api"
	"github.com/mkzhou1991/micro-ops/internal/auth"
	"github.com/mkzhou1991/micro-ops/internal/metrics"
)

var exploreRanges = []struct {
	Key   string        `json:"key"`
	Dur   time.Duration `json:"-"`
	Label string        `json:"label"`
}{
	{"1h", time.Hour, "1 小时"},
	{"6h", 6 * time.Hour, "6 小时"},
	{"24h", 24 * time.Hour, "24 小时"},
	{"7d", 7 * 24 * time.Hour, "7 天"},
	{"30d", 30 * 24 * time.Hour, "30 天"},
	{"90d", 90 * 24 * time.Hour, "90 天"},
	{"180d", 180 * 24 * time.Hour, "180 天"},
	{"365d", 365 * 24 * time.Hour, "365 天"},
}

var exploreRangeMap = func() map[string]time.Duration {
	m := make(map[string]time.Duration, len(exploreRanges))
	for _, r := range exploreRanges {
		m[r.Key] = r.Dur
	}
	return m
}()

func exploreRetentionDays(h *handler) int {
	days := 400
	if h != nil && h.s != nil && h.s.Cfg.MetricsRetentionDays > 0 {
		days = h.s.Cfg.MetricsRetentionDays
	}
	if days > 3650 {
		days = 3650
	}
	return days
}

// exploreNiceStep picks a human-friendly Prometheus step that keeps every
// series at or below targetPoints. Longer windows naturally coarsen (30d → 2h,
// 90d → 6h, 365d → 1d) without server-side downsampling or data loss.
func exploreNiceStep(span time.Duration, targetPoints int) time.Duration {
	if targetPoints < 2 {
		targetPoints = 2
	}
	if span <= 0 {
		return 15 * time.Second
	}
	candidates := []time.Duration{
		15 * time.Second, 30 * time.Second, time.Minute, 2 * time.Minute, 5 * time.Minute,
		10 * time.Minute, 15 * time.Minute, 30 * time.Minute, time.Hour, 2 * time.Hour,
		3 * time.Hour, 6 * time.Hour, 12 * time.Hour, 24 * time.Hour, 48 * time.Hour,
		7 * 24 * time.Hour,
	}
	spanSec := span.Seconds()
	for _, c := range candidates {
		if int(spanSec/c.Seconds())+1 <= targetPoints {
			return c
		}
	}
	// Extremely long windows: round up to whole days.
	days := int(span/(24*time.Hour)) + 1
	if days < 1 {
		days = 1
	}
	for int(span/(time.Duration(days)*24*time.Hour))+1 > targetPoints {
		days++
	}
	return time.Duration(days) * 24 * time.Hour
}

func parseExploreTime(raw string) (time.Time, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return time.Time{}, errors.New("empty time")
	}
	if n, err := strconv.ParseInt(raw, 10, 64); err == nil {
		if n > 1e12 { // milliseconds
			return time.UnixMilli(n).UTC(), nil
		}
		return time.Unix(n, 0).UTC(), nil
	}
	t, err := time.Parse(time.RFC3339, raw)
	if err != nil {
		return time.Time{}, err
	}
	return t.UTC(), nil
}

type exploreWindow struct {
	RangeKey string
	From     time.Time
	To       time.Time
}

func resolveExploreWindow(q url.Values, now time.Time, retentionDays int) (exploreWindow, string, string) {
	if retentionDays <= 0 {
		retentionDays = 400
	}
	fromRaw, toRaw := strings.TrimSpace(q.Get("from")), strings.TrimSpace(q.Get("to"))
	if fromRaw != "" || toRaw != "" {
		if fromRaw == "" || toRaw == "" {
			return exploreWindow{}, "validation_failed", "自定义时间窗口必须同时提供 from 和 to"
		}
		from, err1 := parseExploreTime(fromRaw)
		to, err2 := parseExploreTime(toRaw)
		if err1 != nil || err2 != nil {
			return exploreWindow{}, "validation_failed", "from/to 需为 RFC3339（如 2026-10-01T00:00:00Z）或 Unix 秒时间戳"
		}
		if !from.Before(to) {
			return exploreWindow{}, "validation_failed", "from 必须早于 to"
		}
		if to.After(now.Add(5 * time.Minute)) {
			return exploreWindow{}, "validation_failed", "to 不能晚于当前时间"
		}
		maxSpan := time.Duration(retentionDays) * 24 * time.Hour
		if to.Sub(from) > maxSpan {
			return exploreWindow{}, "range_exceeds_retention",
				fmt.Sprintf("查询跨度超过指标保留周期 %d 天；请缩小时间范围或调整保留策略", retentionDays)
		}
		if from.Before(now.Add(-maxSpan - time.Hour)) {
			return exploreWindow{}, "range_exceeds_retention",
				fmt.Sprintf("起始时间早于指标保留周期（%d 天），历史数据可能已被清理", retentionDays)
		}
		return exploreWindow{RangeKey: "custom", From: from, To: to}, "", ""
	}
	rangeKey := strings.TrimSpace(q.Get("range"))
	if rangeKey == "" {
		rangeKey = "24h"
	}
	dur, ok := exploreRangeMap[rangeKey]
	if !ok {
		return exploreWindow{}, "validation_failed", "range 参数非法，可选 1h、6h、24h、7d、30d、90d、180d、365d，或使用 from/to"
	}
	if dur > time.Duration(retentionDays)*24*time.Hour {
		return exploreWindow{}, "range_exceeds_retention",
			fmt.Sprintf("查询范围 %s 超过指标保留周期 %d 天", rangeKey, retentionDays)
	}
	to := now.UTC().Truncate(time.Second)
	return exploreWindow{RangeKey: rangeKey, From: to.Add(-dur), To: to}, "", ""
}

func parseExploreHostFilter(r *http.Request, p *auth.Principal, loadVisible func() ([]string, error)) (ids []string, restricted bool, msg string) {
	q := r.URL.Query()
	requested := make([]string, 0)
	seen := map[string]bool{}
	for _, key := range []string{"host_id", "host_ids"} {
		for _, raw := range q[key] {
			for _, part := range strings.Split(raw, ",") {
				id := strings.TrimSpace(part)
				if id == "" {
					continue
				}
				if !validHostID(id) {
					return nil, false, "host_id 参数非法（仅允许字母、数字、下划线、连字符）"
				}
				if seen[id] {
					continue
				}
				seen[id] = true
				requested = append(requested, id)
			}
		}
	}
	if len(requested) > 1000 {
		return nil, false, "一次最多筛选 1000 台主机"
	}
	scope := newHostScope(p, "", "")
	if scope.global {
		if len(requested) == 0 {
			return nil, false, ""
		}
		sort.Strings(requested)
		return requested, true, ""
	}
	// Non-global principals may only see hosts in scope_groups. Intersect the
	// requested IDs with the server-side visible set.
	visibleIDs, err := loadVisible()
	if err != nil {
		return nil, false, "server_error"
	}
	visible := map[string]bool{}
	for _, id := range visibleIDs {
		visible[id] = true
	}
	out := make([]string, 0, len(visible))
	if len(requested) > 0 {
		for _, id := range requested {
			if visible[id] {
				out = append(out, id)
			}
		}
	} else {
		for id := range visible {
			out = append(out, id)
		}
	}
	sort.Strings(out)
	return out, true, ""
}

func hostIDMatcher(ids []string) string {
	if len(ids) == 0 {
		return ""
	}
	return strings.Join(ids, "|")
}

func counterRateUnit(unit string) string {
	switch unit {
	case "", "count":
		return "/s"
	case "bytes":
		return "B/s"
	case "s":
		return "s/s"
	default:
		return unit + "/s"
	}
}

// buildExploreQuery builds a fixed server-side PromQL template from a catalog
// definition. The only caller-controlled part is the validated host-id regex.
func buildExploreQuery(def metrics.MetricDef, hostMatcher string, step time.Duration, scrape time.Duration) (query, unit, rateWindow string) {
	selector := def.Name
	if hostMatcher != "" {
		selector += fmt.Sprintf(`{host_id=~%q}`, hostMatcher)
	}
	unit = def.Unit
	if def.Kind == metrics.KindCounter {
		if scrape <= 0 {
			scrape = 15 * time.Second
		}
		win := step
		if min := 4 * scrape; win < min {
			win = min
		}
		if win < time.Minute {
			win = time.Minute
		}
		if win > 24*time.Hour {
			win = 24 * time.Hour
		}
		return fmt.Sprintf(`rate(%s[%ds])`, selector, int64(win.Seconds())), counterRateUnit(def.Unit), win.String()
	}
	switch {
	case strings.HasPrefix(def.Name, "micromgr_network_"):
		return fmt.Sprintf(`sum by (host_id, host_name) (%s)`, selector), unit, ""
	case def.Name == "micromgr_tcp_connections":
		return fmt.Sprintf(`sum by (host_id, host_name, state) (%s)`, selector), unit, ""
	default:
		return selector, unit, ""
	}
}

type exploreSeriesStats struct {
	Last  *float64 `json:"last"`
	Min   *float64 `json:"min"`
	Max   *float64 `json:"max"`
	Avg   *float64 `json:"avg"`
	Count int      `json:"count"`
}

type exploreSeries struct {
	Key      string             `json:"key"`
	HostID   string             `json:"host_id"`
	HostName string             `json:"host_name"`
	Labels   map[string]string  `json:"labels"`
	Points   [][2]float64       `json:"points"`
	Stats    exploreSeriesStats `json:"stats"`
}

type exploreResponse struct {
	Metric        metrics.MetricDef `json:"metric"`
	Range         string            `json:"range"`
	From          time.Time         `json:"from"`
	To            time.Time         `json:"to"`
	StepSeconds   int64             `json:"step_seconds"`
	RateWindow    string            `json:"rate_window,omitempty"`
	Unit          string            `json:"unit"`
	MaxPoints     int               `json:"max_points"`
	MaxSeries     int               `json:"max_series"`
	Series        []exploreSeries   `json:"series"`
	SeriesTotal   int               `json:"series_total"`
	Truncated     bool              `json:"truncated"`
	Backend       string            `json:"backend"`
	RetentionDays int               `json:"retention_days"`
	QueryMS       float64           `json:"query_ms"`
	GeneratedAt   time.Time         `json:"generated_at"`
	// Query is the fixed server-side PromQL template after substituting the
	// validated host filter. It is returned for transparency, never accepted
	// from clients.
	Query string `json:"query"`
}

func formatSeriesLabels(labels map[string]string) string {
	if len(labels) == 0 {
		return ""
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
	return strings.Join(parts, ",")
}

func computeExploreStats(points [][2]float64) exploreSeriesStats {
	st := exploreSeriesStats{Count: len(points)}
	if len(points) == 0 {
		return st
	}
	minV, maxV, sum := points[0][1], points[0][1], 0.0
	for _, p := range points {
		if p[1] < minV {
			minV = p[1]
		}
		if p[1] > maxV {
			maxV = p[1]
		}
		sum += p[1]
	}
	last := points[len(points)-1][1]
	avg := sum / float64(len(points))
	st.Last, st.Min, st.Max, st.Avg = &last, &minV, &maxV, &avg
	return st
}

// handleMetricsCatalog exposes the closed metric catalog for the explorer UI.
func (h *handler) handleMetricsCatalog(w http.ResponseWriter, r *http.Request) {
	catCounts := map[string]int{}
	for _, d := range metrics.Catalog {
		catCounts[d.Category]++
	}
	type catItem struct {
		Key   string `json:"key"`
		Count int    `json:"count"`
	}
	cats := make([]catItem, 0, len(catCounts))
	for _, order := range []string{"cpu", "memory", "disk", "filesystem", "network", "system", "agent"} {
		if catCounts[order] > 0 {
			cats = append(cats, catItem{Key: order, Count: catCounts[order]})
		}
	}
	backend := ""
	if h.s.VM != nil {
		backend = h.s.VM.BackendName()
	}
	scrape := h.s.Cfg.ScrapeInterval
	if scrape <= 0 && h.s.Proxy != nil {
		scrape = h.s.Proxy.ScrapeInterval
	}
	api.WriteJSON(w, http.StatusOK, map[string]any{
		"items": metrics.Catalog, "categories": cats,
		"ranges": exploreRanges,
		"storage": map[string]any{
			"backend": backend, "retention_days": exploreRetentionDays(h),
			"scrape_interval_seconds": int(scrape / time.Second),
		},
		"generated_at": time.Now().UTC(),
	})
}

// handleMetricsHostOptions returns every host visible to the caller for the
// explorer's host picker. It is intentionally lightweight (no metrics join) so
// deployments with 300+ hosts do not need to page through /hosts.
func (h *handler) handleMetricsHostOptions(w http.ResponseWriter, r *http.Request) {
	p, _ := auth.FromContext(r.Context())
	scope := newHostScope(p, "", "")
	args := argList{}
	where := scope.hostWhere("h", &args)
	sql := `SELECT h.id, h.name, h.status, h.env, COALESCE(h.group_id, ''), COALESCE(g.name, '')
		FROM config.hosts h LEFT JOIN config.host_groups g ON g.id = h.group_id`
	if len(where) > 0 {
		sql += ` WHERE ` + strings.Join(where, " AND ")
	}
	sql += ` ORDER BY h.name ASC, h.id ASC`
	rows, err := h.s.Store.Pool.Query(r.Context(), sql, args.args...)
	if err != nil {
		h.warn("metrics host options query failed", "error", err)
		api.WriteError(w, r, http.StatusInternalServerError, "internal_error", "主机列表查询失败")
		return
	}
	defer rows.Close()
	items := make([]map[string]any, 0, 64)
	for rows.Next() {
		var id, name, status, env, groupID, groupName string
		if err := rows.Scan(&id, &name, &status, &env, &groupID, &groupName); err != nil {
			api.WriteError(w, r, http.StatusInternalServerError, "internal_error", "主机列表查询失败")
			return
		}
		items = append(items, map[string]any{
			"id": id, "name": name, "status": status, "env": env,
			"group_id": groupID, "group_name": groupName,
		})
	}
	if err := rows.Err(); err != nil {
		api.WriteError(w, r, http.StatusInternalServerError, "internal_error", "主机列表查询失败")
		return
	}
	api.WriteJSON(w, http.StatusOK, map[string]any{"items": items})
}

// handleMetricsExplore runs a bounded, fixed-template PromQL range query.
func (h *handler) handleMetricsExplore(w http.ResponseWriter, r *http.Request) {
	p, _ := auth.FromContext(r.Context())
	q := r.URL.Query()
	key := strings.TrimSpace(q.Get("metric"))
	var def metrics.MetricDef
	if d, ok := metrics.ByKey(key); ok {
		def = d
	} else if d, ok := metrics.ByName(key); ok {
		def = d
	} else {
		api.WriteError(w, r, http.StatusUnprocessableEntity, "validation_failed", "metric 参数必须是指标目录中的 key 或指标名")
		return
	}
	now := time.Now().UTC()
	retention := exploreRetentionDays(h)
	win, code, msg := resolveExploreWindow(q, now, retention)
	if code != "" {
		api.WriteError(w, r, http.StatusUnprocessableEntity, code, msg)
		return
	}
	maxPoints := 600
	if raw := strings.TrimSpace(q.Get("max_points")); raw != "" {
		n, err := strconv.Atoi(raw)
		if err != nil || n < 100 || n > maxSeriesPoints {
			api.WriteError(w, r, http.StatusUnprocessableEntity, "validation_failed", "max_points 需为 100-1500 的整数")
			return
		}
		maxPoints = n
	}
	maxSeries := 50
	if raw := strings.TrimSpace(q.Get("max_series")); raw != "" {
		n, err := strconv.Atoi(raw)
		if err != nil || n < 1 || n > 100 {
			api.WriteError(w, r, http.StatusUnprocessableEntity, "validation_failed", "max_series 需为 1-100 的整数")
			return
		}
		maxSeries = n
	}
	hostIDs, restricted, hmsg := parseExploreHostFilter(r, p, func() ([]string, error) {
		scope := newHostScope(p, "", "")
		args := argList{}
		where := scope.hostWhere("h", &args)
		sql := `SELECT h.id FROM config.hosts h`
		if len(where) > 0 {
			sql += ` WHERE ` + strings.Join(where, " AND ")
		}
		rows, err := h.s.Store.Pool.Query(r.Context(), sql, args.args...)
		if err != nil {
			return nil, err
		}
		defer rows.Close()
		out := make([]string, 0, 64)
		for rows.Next() {
			var id string
			if err := rows.Scan(&id); err != nil {
				return nil, err
			}
			out = append(out, id)
		}
		return out, rows.Err()
	})
	if hmsg == "server_error" {
		api.WriteError(w, r, http.StatusInternalServerError, "internal_error", "主机范围解析失败")
		return
	}
	if hmsg != "" {
		api.WriteError(w, r, http.StatusUnprocessableEntity, "validation_failed", hmsg)
		return
	}
	if h.s.VM == nil {
		api.WriteError(w, r, http.StatusServiceUnavailable, "metrics_store_unavailable", "指标存储暂不可用")
		return
	}
	backend := h.s.VM.BackendName()
	empty := func(query, unit, rateWindow string, step time.Duration) exploreResponse {
		return exploreResponse{
			Metric: def, Range: win.RangeKey, From: win.From, To: win.To,
			StepSeconds: int64(step / time.Second), RateWindow: rateWindow, Unit: unit,
			MaxPoints: maxPoints, MaxSeries: maxSeries, Series: []exploreSeries{},
			SeriesTotal: 0, Truncated: false, Backend: backend, RetentionDays: retention,
			GeneratedAt: time.Now().UTC(), Query: query,
		}
	}
	if restricted && len(hostIDs) == 0 {
		resp := empty("", def.Unit, "", exploreNiceStep(win.To.Sub(win.From), maxPoints))
		writeExploreOrCSV(w, r, resp)
		return
	}
	step := exploreNiceStep(win.To.Sub(win.From), maxPoints)
	if raw := strings.TrimSpace(q.Get("step")); raw != "" {
		if n, err := strconv.ParseInt(raw, 10, 64); err == nil && n >= 15 && n <= 30*24*3600 {
			if req := time.Duration(n) * time.Second; req > step {
				step = req
			}
		} else {
			api.WriteError(w, r, http.StatusUnprocessableEntity, "validation_failed", "step 需为 15 秒至 30 天之间的整数秒")
			return
		}
	}
	matcher := ""
	if restricted {
		matcher = hostIDMatcher(hostIDs)
	}
	scrape := h.s.Cfg.ScrapeInterval
	if scrape <= 0 && h.s.Proxy != nil {
		scrape = h.s.Proxy.ScrapeInterval
	}
	query, unit, rateWindow := buildExploreQuery(def, matcher, step, scrape)
	started := time.Now()
	ctx, cancel := context.WithTimeout(r.Context(), 25*time.Second)
	defer cancel()
	rawSeries, err := h.s.VM.QueryRange(ctx, query, win.From, win.To, step)
	queryMS := float64(time.Since(started).Microseconds()) / 1000
	if err != nil {
		h.warn("metrics explore query failed", "metric", def.Key, "backend", backend, "error", err)
		api.WriteError(w, r, http.StatusServiceUnavailable, "metrics_store_unavailable", "指标存储查询失败或超时")
		return
	}
	out := make([]exploreSeries, 0, len(rawSeries))
	for _, s := range rawSeries {
		labels := make(map[string]string, len(s.Metric))
		hostID, hostName := s.Metric["host_id"], s.Metric["host_name"]
		for k, v := range s.Metric {
			switch k {
			case "__name__", "host_id", "host_name", "instance":
				continue
			default:
				labels[k] = v
			}
		}
		if hostName == "" {
			hostName = hostID
		}
		points := sanitizePoints(s.Points)
		out = append(out, exploreSeries{
			Key:    def.Key + "|" + hostID + "|" + formatSeriesLabels(labels),
			HostID: hostID, HostName: hostName, Labels: labels, Points: points,
			Stats: computeExploreStats(points),
		})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].HostName != out[j].HostName {
			return out[i].HostName < out[j].HostName
		}
		return out[i].Key < out[j].Key
	})
	total := len(out)
	truncated := false
	if len(out) > maxSeries {
		out = out[:maxSeries]
		truncated = true
	}
	resp := exploreResponse{
		Metric: def, Range: win.RangeKey, From: win.From, To: win.To,
		StepSeconds: int64(step / time.Second), RateWindow: rateWindow, Unit: unit,
		MaxPoints: maxPoints, MaxSeries: maxSeries, Series: out, SeriesTotal: total,
		Truncated: truncated, Backend: backend, RetentionDays: retention,
		QueryMS: queryMS, GeneratedAt: time.Now().UTC(), Query: query,
	}
	writeExploreOrCSV(w, r, resp)
}

func writeExploreOrCSV(w http.ResponseWriter, r *http.Request, resp exploreResponse) {
	if strings.EqualFold(r.URL.Query().Get("format"), "csv") {
		var buf bytes.Buffer
		cw := csv.NewWriter(&buf)
		_ = cw.Write([]string{"timestamp", "unix_seconds", "metric", "host_id", "host_name", "labels", "value"})
		for _, s := range resp.Series {
			lbl := formatSeriesLabels(s.Labels)
			for _, pt := range s.Points {
				_ = cw.Write([]string{
					time.Unix(int64(pt[0]), 0).UTC().Format(time.RFC3339), strconv.FormatFloat(pt[0], 'f', 0, 64),
					resp.Metric.Key, s.HostID, s.HostName, lbl, strconv.FormatFloat(pt[1], 'f', 6, 64),
				})
			}
		}
		cw.Flush()
		if err := cw.Error(); err != nil {
			api.WriteError(w, r, http.StatusInternalServerError, "internal_error", "导出 CSV 失败")
			return
		}
		filename := fmt.Sprintf("micromgr_%s_%s_%s.csv", resp.Metric.Key, resp.From.Format("20060102T150405Z"), resp.To.Format("20060102T150405Z"))
		w.Header().Set("Content-Type", "text/csv; charset=utf-8")
		w.Header().Set("Content-Disposition", `attachment; filename="`+filename+`"`)
		if resp.Truncated {
			w.Header().Set("X-MicroOps-Truncated", "true")
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(buf.Bytes())
		return
	}
	api.WriteJSON(w, http.StatusOK, resp)
}
