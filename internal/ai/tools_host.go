package ai

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/mkzhou1991/micro-ops/internal/api"
	"github.com/mkzhou1991/micro-ops/internal/auth"
	"github.com/mkzhou1991/micro-ops/internal/metrics"
	"github.com/mkzhou1991/micro-ops/internal/vmetrics"
)

type hostRecord struct {
	ID, Name, DisplayName, GroupID, GroupName, Role, Env, OS, Status string
	IPListRaw                                                        []byte
	CPUCores                                                         int
	MemBytes                                                         int64
	CPUPercent, MemoryPercent, DiskPercent                           *float64
	Load1, Load5, Load15, NetRxBps, NetTxBps, UptimeSeconds          *float64
	SampledAt, LastSeenAt, MaintenanceUntil                          *time.Time
}

const hostSelectColumns = `h.id, h.name, h.display_name, COALESCE(h.group_id,''), COALESCE(g.name,''),
	h.role, h.env, h.os, h.status, h.ip_list::text, h.cpu_cores, h.mem_bytes,
	m.cpu_percent, m.memory_percent, m.disk_percent, m.load1, m.load5, m.load15,
	m.net_rx_bps, m.net_tx_bps, m.uptime_seconds, m.sampled_at, h.last_seen_at, h.maintenance_until`

const hostFromJoin = ` FROM config.hosts h
	LEFT JOIN config.host_groups g ON g.id = h.group_id
	LEFT JOIN config.host_metrics_latest m ON m.host_id = h.id`

func scanHostRecord(row pgx.Row) (hostRecord, error) {
	var h hostRecord
	err := row.Scan(&h.ID, &h.Name, &h.DisplayName, &h.GroupID, &h.GroupName,
		&h.Role, &h.Env, &h.OS, &h.Status, &h.IPListRaw, &h.CPUCores, &h.MemBytes,
		&h.CPUPercent, &h.MemoryPercent, &h.DiskPercent, &h.Load1, &h.Load5, &h.Load15,
		&h.NetRxBps, &h.NetTxBps, &h.UptimeSeconds, &h.SampledAt, &h.LastSeenAt, &h.MaintenanceUntil)
	return h, err
}

func loadScopedHostByID(ctx context.Context, srv *api.Server, p *auth.Principal, id string) (hostRecord, error) {
	args := []any{id}
	scope := appendScopeClause(p, "h", &args)
	row := srv.Store.Pool.QueryRow(ctx, `SELECT `+hostSelectColumns+hostFromJoin+` WHERE h.id=$1`+scope, args...)
	return scanHostRecord(row)
}

func loadScopedHostByName(ctx context.Context, srv *api.Server, p *auth.Principal, name string) (hostRecord, error) {
	args := []any{name}
	scope := appendScopeClause(p, "h", &args)
	row := srv.Store.Pool.QueryRow(ctx, `SELECT `+hostSelectColumns+hostFromJoin+
		` WHERE (lower(h.name)=lower($1) OR lower(h.display_name)=lower($1))`+scope+
		` ORDER BY CASE WHEN lower(h.name)=lower($1) THEN 0 ELSE 1 END, h.name, h.id LIMIT 1`, args...)
	return scanHostRecord(row)
}

func (h hostRecord) toHostInfo() HostInfo {
	ips := []string{}
	if len(h.IPListRaw) > 0 {
		_ = json.Unmarshal(h.IPListRaw, &ips)
	}
	if ips == nil {
		ips = []string{}
	}
	ip := ""
	if len(ips) > 0 {
		ip = ips[0]
	}
	group := h.GroupName
	if group == "" {
		group = h.GroupID
	}
	return HostInfo{
		ID: h.ID, Name: h.Name, DisplayName: h.DisplayName, Status: h.Status,
		GroupID: h.GroupID, GroupName: h.GroupName, Group: group, Role: h.Role, Env: h.Env, OS: h.OS,
		IPList: ips, IP: ip, CPUCores: h.CPUCores, MemBytes: h.MemBytes,
		CPUPercent: h.CPUPercent, MemoryPercent: h.MemoryPercent, DiskPercent: h.DiskPercent,
		Load1: h.Load1, Load5: h.Load5, Load15: h.Load15, NetRxBps: h.NetRxBps, NetTxBps: h.NetTxBps,
		UptimeSeconds: h.UptimeSeconds, SampledAt: h.SampledAt, LastSeenAt: h.LastSeenAt,
		MaintenanceUntil: h.MaintenanceUntil,
	}
}

func hostInfoCitation(h HostInfo) Citation {
	c := newCitation("host", h.ID, "主机 "+h.Name, h.Name, h.ID)
	return c
}

var forbiddenHostErr = &ToolError{Code: "forbidden", Message: "FORBIDDEN: 主机不存在或不在当前账号范围内"}

// resolveScopedHosts validates every requested host ID against the principal's
// scope. A missing or out-of-scope ID returns a single generic FORBIDDEN error
// so callers cannot distinguish nonexistent hosts from unauthorized ones.
func resolveScopedHosts(ctx context.Context, srv *api.Server, p *auth.Principal, ids []string) ([]hostRecord, *ToolError) {
	if len(ids) == 0 {
		return nil, &ToolError{Code: "validation_failed", Message: "至少需要一台主机"}
	}
	seen := map[string]bool{}
	unique := make([]string, 0, len(ids))
	for _, id := range ids {
		id = strings.TrimSpace(id)
		if id == "" || seen[id] {
			continue
		}
		seen[id] = true
		unique = append(unique, id)
	}
	if len(unique) == 0 {
		return nil, &ToolError{Code: "validation_failed", Message: "至少需要一台主机"}
	}
	args := []any{unique}
	scope := appendScopeClause(p, "h", &args)
	rows, err := srv.Store.Pool.Query(ctx, `SELECT `+hostSelectColumns+hostFromJoin+` WHERE h.id = ANY($1)`+scope, args...)
	if err != nil {
		return nil, &ToolError{Code: "query_failed", Message: "主机范围校验失败"}
	}
	defer rows.Close()
	byID := map[string]hostRecord{}
	for rows.Next() {
		h, err := scanHostRecord(rows)
		if err != nil {
			return nil, &ToolError{Code: "query_failed", Message: "主机范围校验失败"}
		}
		byID[h.ID] = h
	}
	if err := rows.Err(); err != nil {
		return nil, &ToolError{Code: "query_failed", Message: "主机范围校验失败"}
	}
	out := make([]hostRecord, 0, len(unique))
	for _, id := range unique {
		h, ok := byID[id]
		if !ok || !ScopeAllowsGroup(p, h.GroupID) {
			return nil, &ToolError{Code: forbiddenHostErr.Code, Message: forbiddenHostErr.Message}
		}
		out = append(out, h)
	}
	return out, nil
}

// loadLocalHosts loads the host name/IP hints visible to the principal for
// local-rules host identification.
func (a *AIServer) loadLocalHosts(ctx context.Context, p *auth.Principal) ([]LocalHost, error) {
	args := []any{}
	scope := appendScopeClause(p, "h", &args)
	rows, err := a.srv.Store.Pool.Query(ctx, `SELECT h.id, h.name, h.display_name, h.ip_list::text
		FROM config.hosts h WHERE 1=1`+scope+` ORDER BY h.name, h.id`, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]LocalHost, 0)
	for rows.Next() {
		var h LocalHost
		var raw string
		if err := rows.Scan(&h.ID, &h.Name, &h.DisplayName, &raw); err != nil {
			return nil, err
		}
		var ips []string
		_ = json.Unmarshal([]byte(raw), &ips)
		h.IPs = ips
		out = append(out, h)
	}
	return out, rows.Err()
}

func (r *Registry) handleGetHost(ctx context.Context, p *auth.Principal, args map[string]any) (ToolResult, error) {
	hostID := strings.TrimSpace(argString(args, "host_id"))
	hostName := strings.TrimSpace(argString(args, "host_name"))
	if hostID == "" && hostName == "" {
		return ToolResult{}, &ToolError{Code: "validation_failed", Message: "host_id 或 host_name 至少提供一个"}
	}
	var rec hostRecord
	var err error
	if hostID != "" {
		rec, err = loadScopedHostByID(ctx, r.srv, p, hostID)
	} else {
		rec, err = loadScopedHostByName(ctx, r.srv, p, hostName)
	}
	if errors.Is(err, pgx.ErrNoRows) {
		return ToolResult{}, &ToolError{Code: forbiddenHostErr.Code, Message: forbiddenHostErr.Message}
	}
	if err != nil {
		if ctx.Err() != nil {
			return ToolResult{}, ctx.Err()
		}
		return ToolResult{}, &ToolError{Code: "query_failed", Message: "主机查询失败"}
	}
	if !ScopeAllowsGroup(p, rec.GroupID) {
		return ToolResult{}, &ToolError{Code: forbiddenHostErr.Code, Message: forbiddenHostErr.Message}
	}
	info := rec.toHostInfo()
	return ToolResult{
		Data: info, Citations: []Citation{hostInfoCitation(info)},
		Summary:     fmt.Sprintf("主机 %s（%s）状态 %s", info.Name, info.ID, info.Status),
		ResultCount: 1, HostID: info.ID,
	}, nil
}

func parseTimeValue(v any) (time.Time, bool, error) {
	if v == nil {
		return time.Time{}, false, nil
	}
	switch t := v.(type) {
	case string:
		s := strings.TrimSpace(t)
		if s == "" {
			return time.Time{}, false, nil
		}
		if n, err := strconv.ParseInt(s, 10, 64); err == nil {
			return time.Unix(n, 0).UTC(), true, nil
		}
		layouts := []string{time.RFC3339Nano, time.RFC3339, "2006-01-02T15:04:05", "2006-01-02 15:04:05"}
		for _, layout := range layouts {
			if tm, err := time.Parse(layout, s); err == nil {
				return tm.UTC(), true, nil
			}
		}
		return time.Time{}, false, &ToolError{Code: "validation_failed", Message: "时间格式不正确，需为 RFC3339 或 Unix 秒"}
	default:
		if n, ok := schemaNumber(v); ok {
			return time.Unix(int64(n), 0).UTC(), true, nil
		}
		return time.Time{}, false, &ToolError{Code: "validation_failed", Message: "时间格式不正确"}
	}
}

func timeRangeArgs(args map[string]any) (from, to time.Time, fromSet, toSet bool, terr *ToolError) {
	var err error
	from, fromSet, err = parseTimeValue(args["from"])
	if err != nil {
		te := toolErrFrom(err)
		return time.Time{}, time.Time{}, false, false, te
	}
	to, toSet, err = parseTimeValue(args["to"])
	if err != nil {
		te := toolErrFrom(err)
		return time.Time{}, time.Time{}, false, false, te
	}
	if fromSet && toSet && from.After(to) {
		return time.Time{}, time.Time{}, false, false, &ToolError{Code: "validation_failed", Message: "from 不能晚于 to"}
	}
	return from, to, fromSet, toSet, nil
}

func parseStepArg(args map[string]any) (time.Duration, bool, *ToolError) {
	raw, ok := args["step"]
	if !ok || raw == nil {
		return 0, false, nil
	}
	var seconds float64
	switch t := raw.(type) {
	case string:
		s := strings.TrimSpace(t)
		if s == "" {
			return 0, false, &ToolError{Code: "validation_failed", Message: "step 不能为空"}
		}
		if d, err := time.ParseDuration(s); err == nil {
			seconds = d.Seconds()
		} else if n, err := strconv.ParseFloat(s, 64); err == nil {
			seconds = n
		} else {
			return 0, false, &ToolError{Code: "validation_failed", Message: "step 格式不正确，如 60s 或 300"}
		}
	default:
		n, ok := schemaNumber(raw)
		if !ok {
			return 0, false, &ToolError{Code: "validation_failed", Message: "step 格式不正确"}
		}
		seconds = n
	}
	if seconds < 1 || seconds > 86400 {
		return 0, false, &ToolError{Code: "validation_failed", Message: "step 必须在 1s 到 24h 之间"}
	}
	return time.Duration(int64(seconds)) * time.Second, true, nil
}

func defaultMetricStep(rng time.Duration) time.Duration {
	d := rng / 60
	if d < 15*time.Second {
		d = 15 * time.Second
	}
	if d > 5*time.Minute {
		d = 5 * time.Minute
	}
	sec := int64(d / time.Second)
	if sec < 1 {
		sec = 1
	}
	return time.Duration(sec) * time.Second
}

var safeHostIDRE = regexp.MustCompile(hostIDPattern)

// buildPromQL constructs the fixed server-side PromQL template for a catalog
// metric key and a validated host ID. Disk/filesystem metrics keep multiple
// series (e.g. per mountpoint); net metrics use a sum template.
func buildPromQL(metricKey, hostID string) (string, error) {
	if !safeHostIDRE.MatchString(hostID) {
		return "", &ToolError{Code: "validation_failed", Message: "host_id 包含不允许的字符"}
	}
	var def *metrics.MetricDef
	for i := range metrics.Catalog {
		if metrics.Catalog[i].Key == metricKey {
			def = &metrics.Catalog[i]
			break
		}
	}
	if def == nil {
		return "", &ToolError{Code: "validation_failed", Message: "未知的指标 key"}
	}
	selector := fmt.Sprintf(`{host_id="%s"}`, hostID)
	if strings.HasPrefix(metricKey, "net_") {
		return fmt.Sprintf("sum(%s%s)", def.Name, selector), nil
	}
	// Filesystem/disk series are preserved per device/mountpoint/inode.
	return def.Name + selector, nil
}

func roundFloat(v float64, places int) float64 {
	p := math.Pow(10, float64(places))
	r := math.Round(v*p) / p
	if r == 0 {
		return 0
	}
	return r
}

func samplePoints(points []vmetrics.Point, max int) [][2]float64 {
	out := make([][2]float64, 0, minInt(len(points), max))
	for _, pt := range points {
		if math.IsNaN(pt.Value) || math.IsInf(pt.Value, 0) {
			continue
		}
		out = append(out, [2]float64{pt.TS, pt.Value})
	}
	if len(out) <= max {
		return out
	}
	sampled := make([][2]float64, 0, max)
	for i := 0; i < max; i++ {
		idx := int(math.Round(float64(i) * float64(len(out)-1) / float64(max-1)))
		sampled = append(sampled, out[idx])
	}
	return sampled
}

func minInt(a, b int) int {
	if a < b {
		return a
	}
	return b
}

func (r *Registry) handleQueryMetrics(ctx context.Context, p *auth.Principal, args map[string]any) (ToolResult, error) {
	hostIDs := argStringSlice(args, "host_ids")
	metricKey := strings.TrimSpace(argString(args, "metric"))
	var metricDef *metrics.MetricDef
	for i := range metrics.Catalog {
		if metrics.Catalog[i].Key == metricKey {
			metricDef = &metrics.Catalog[i]
			break
		}
	}
	if metricDef == nil {
		return ToolResult{}, &ToolError{Code: "validation_failed", Message: "metric 必须是指标目录中的 key"}
	}
	hosts, terr := resolveScopedHosts(ctx, r.srv, p, hostIDs)
	if terr != nil {
		return ToolResult{}, terr
	}
	from, to, fromSet, toSet, terr := timeRangeArgs(args)
	if terr != nil {
		return ToolResult{}, terr
	}
	now := time.Now().UTC()
	if !toSet {
		to = now
	}
	if !fromSet {
		from = to.Add(-time.Hour)
	}
	if !from.Before(to) {
		return ToolResult{}, &ToolError{Code: "validation_failed", Message: "from 必须早于 to"}
	}
	step, stepSet, terr := parseStepArg(args)
	if terr != nil {
		return ToolResult{}, terr
	}
	if !stepSet {
		step = defaultMetricStep(to.Sub(from))
	}
	if r.srv.VM == nil {
		return ToolResult{}, &ToolError{Code: "vm_unavailable", Message: "VictoriaMetrics 不可用"}
	}
	results := make([]HostMetricResult, 0, len(hosts))
	citations := []Citation{}
	seriesCount := 0
	for _, h := range hosts {
		q, err := buildPromQL(metricKey, h.ID)
		if err != nil {
			if te, ok := err.(*ToolError); ok {
				return ToolResult{}, te
			}
			return ToolResult{}, &ToolError{Code: "validation_failed", Message: "host_id 非法"}
		}
		series, err := r.srv.VM.QueryRange(ctx, q, from, to, step)
		if err != nil {
			if ctx.Err() != nil {
				return ToolResult{}, ctx.Err()
			}
			return ToolResult{}, &ToolError{Code: "vm_unavailable", Message: "VictoriaMetrics 不可用或查询失败"}
		}
		result := HostMetricResult{
			HostID: h.ID, HostName: h.Name, Metric: metricKey, MetricName: metricDef.Name,
			Title: metricDef.Title, Unit: metricDef.Unit, Series: []MetricSeries{},
		}
		for _, s := range series {
			if len(s.Points) == 0 {
				continue
			}
			var minV, maxV, sum float64
			first := true
			last := 0.0
			var lastTS float64
			validPoints := 0
			for _, pt := range s.Points {
				if math.IsNaN(pt.Value) || math.IsInf(pt.Value, 0) {
					continue
				}
				if first {
					minV, maxV = pt.Value, pt.Value
					first = false
				} else {
					if pt.Value < minV {
						minV = pt.Value
					}
					if pt.Value > maxV {
						maxV = pt.Value
					}
				}
				sum += pt.Value
				last = pt.Value
				lastTS = pt.TS
				validPoints++
			}
			if validPoints == 0 {
				continue
			}
			_ = lastTS
			labels := map[string]string{}
			for k, v := range s.Metric {
				switch k {
				case "host_id", "host_name", "instance", "__name__":
					continue
				}
				labels[k] = v
			}
			ms := MetricSeries{
				Labels: labels,
				Min:    roundFloat(minV, 6), Max: roundFloat(maxV, 6),
				Avg: roundFloat(sum/float64(validPoints), 6), Last: roundFloat(last, 6),
				Count: validPoints, Points: samplePoints(s.Points, 20),
			}
			result.Series = append(result.Series, ms)
			seriesCount++
		}
		if len(result.Series) > 0 {
			result.DataAvailable = true
			citations = append(citations, Citation{
				Type: "metric", ID: h.ID + ":" + metricKey,
				Title: fmt.Sprintf("%s · %s", h.Name, metricDef.Title), Label: metricDef.Title,
				RefType: "metric", RefID: h.ID + ":" + metricKey, HostID: h.ID, Metric: metricKey,
			})
		} else {
			result.Note = "VictoriaMetrics 未返回数据点"
		}
		results = append(results, result)
	}
	data := MetricsData{Results: results, From: from, To: to, StepSeconds: int(step / time.Second)}
	summary := fmt.Sprintf("指标 %s：%d 台主机，%d 个有数据序列", metricKey, len(results), seriesCount)
	res := ToolResult{
		Data: data, Citations: citations, Summary: summary,
		ResultCount: seriesCount,
	}
	if len(hosts) > 0 {
		res.HostID = hosts[0].ID
	}
	return res, nil
}

func (r *Registry) handleQueryAlerts(ctx context.Context, p *auth.Principal, args map[string]any) (ToolResult, error) {
	limit := argInt(args, "limit", 20)
	if limit < 1 || limit > 50 {
		return ToolResult{}, &ToolError{Code: "validation_failed", Message: "limit 必须在 1-50 之间"}
	}
	argsSQL := []any{}
	add := func(v any) string {
		argsSQL = append(argsSQL, v)
		return "$" + strconv.Itoa(len(argsSQL))
	}
	where := []string{"TRUE"}
	hostIDs := argStringSlice(args, "host_ids")
	if len(hostIDs) > 0 {
		hosts, terr := resolveScopedHosts(ctx, r.srv, p, hostIDs)
		if terr != nil {
			return ToolResult{}, terr
		}
		ids := make([]string, 0, len(hosts))
		for _, h := range hosts {
			ids = append(ids, h.ID)
		}
		where = append(where, "i.host_id = ANY("+add(ids)+")")
	} else if p != nil && !p.HasGlobalScope() {
		where = append(where, "i.host_id IN (SELECT h.id FROM config.hosts h WHERE h.group_id = ANY("+add(scopeGroupsList(p))+"))")
	}
	status := strings.TrimSpace(argString(args, "status"))
	if status != "" {
		where = append(where, "i.status = "+add(status))
	}
	severity := strings.TrimSpace(argString(args, "severity"))
	if severity != "" {
		where = append(where, "i.severity = "+add(severity))
	}
	from, to, fromSet, toSet, terr := timeRangeArgs(args)
	if terr != nil {
		return ToolResult{}, terr
	}
	if fromSet {
		where = append(where, "i.started_at >= "+add(from))
	}
	if toSet {
		where = append(where, "i.started_at <= "+add(to))
	}
	limitArg := add(limit)
	q := `SELECT i.id, i.rule_id, r.name, COALESCE(i.host_id,''), COALESCE(h.name,''),
		i.status, i.severity, i.summary, i.value, i.threshold, i.started_at, i.resolved_at
		FROM config.alert_instances i
		JOIN config.alert_rules r ON r.id = i.rule_id
		LEFT JOIN config.hosts h ON h.id = i.host_id
		WHERE ` + strings.Join(where, " AND ") + ` ORDER BY i.started_at DESC, i.id DESC LIMIT ` + limitArg
	rows, err := r.srv.Store.Pool.Query(ctx, q, argsSQL...)
	if err != nil {
		if ctx.Err() != nil {
			return ToolResult{}, ctx.Err()
		}
		return ToolResult{}, &ToolError{Code: "query_failed", Message: "告警查询失败"}
	}
	defer rows.Close()
	items := make([]AlertItem, 0)
	citations := []Citation{}
	for rows.Next() {
		var it AlertItem
		if err := rows.Scan(&it.ID, &it.RuleID, &it.RuleName, &it.HostID, &it.Host,
			&it.Status, &it.Severity, &it.Summary, &it.Value, &it.Threshold, &it.StartedAt, &it.ResolvedAt); err != nil {
			return ToolResult{}, &ToolError{Code: "query_failed", Message: "告警查询失败"}
		}
		items = append(items, it)
		title := it.RuleName
		if it.Host != "" {
			title += " @ " + it.Host
		}
		citations = append(citations, Citation{
			Type: "alert", ID: it.ID, Title: title, Label: it.RuleName,
			RefType: "alert", RefID: it.ID, HostID: it.HostID,
		})
	}
	if err := rows.Err(); err != nil {
		return ToolResult{}, &ToolError{Code: "query_failed", Message: "告警查询失败"}
	}
	return ToolResult{
		Data: AlertsData{Alerts: items, Count: len(items), Limit: limit}, Citations: citations,
		Summary: fmt.Sprintf("返回 %d 条告警", len(items)), ResultCount: len(items),
	}, nil
}

func (r *Registry) handleQueryProbes(ctx context.Context, p *auth.Principal, args map[string]any) (ToolResult, error) {
	limit := argInt(args, "limit", 50)
	if limit < 1 || limit > 50 {
		return ToolResult{}, &ToolError{Code: "validation_failed", Message: "limit 必须在 1-50 之间"}
	}
	argsSQL := []any{}
	add := func(v any) string {
		argsSQL = append(argsSQL, v)
		return "$" + strconv.Itoa(len(argsSQL))
	}
	where := []string{"TRUE"}
	if ids := argStringSlice(args, "probe_ids"); len(ids) > 0 {
		where = append(where, "p.id = ANY("+add(ids)+")")
	}
	if typ := strings.TrimSpace(argString(args, "type")); typ != "" {
		where = append(where, "p.type = "+add(typ))
	}
	from, to, fromSet, toSet, terr := timeRangeArgs(args)
	if terr != nil {
		return ToolResult{}, terr
	}
	latWhere := "TRUE"
	if fromSet {
		latWhere += " AND checked_at >= " + add(from)
	}
	if toSet {
		latWhere += " AND checked_at <= " + add(to)
	}
	limitArg := add(limit)
	q := `SELECT p.id, p.name, p.type, p.target, p.enabled, p.interval_seconds, p.timeout_seconds,
		r.success, r.latency_ms, r.status_code, r.message, r.checked_at, r.cert_not_after, r.cert_fingerprint
		FROM config.probes p
		LEFT JOIN LATERAL (
			SELECT success, latency_ms, status_code, message, checked_at, cert_not_after, cert_fingerprint
			FROM config.probe_results WHERE probe_id = p.id AND ` + latWhere + `
			ORDER BY checked_at DESC, id DESC LIMIT 1
		) r ON TRUE
		WHERE ` + strings.Join(where, " AND ") + ` ORDER BY p.name, p.id LIMIT ` + limitArg
	rows, err := r.srv.Store.Pool.Query(ctx, q, argsSQL...)
	if err != nil {
		if ctx.Err() != nil {
			return ToolResult{}, ctx.Err()
		}
		return ToolResult{}, &ToolError{Code: "query_failed", Message: "探针查询失败"}
	}
	defer rows.Close()
	items := make([]ProbeItem, 0)
	citations := []Citation{}
	for rows.Next() {
		var it ProbeItem
		var success *bool
		var latency *float64
		var statusCode *int
		var message *string
		var checkedAt *time.Time
		var certNotAfter *time.Time
		var certFp *string
		if err := rows.Scan(&it.ID, &it.Name, &it.Type, &it.Target, &it.Enabled, &it.IntervalSeconds, &it.TimeoutSeconds,
			&success, &latency, &statusCode, &message, &checkedAt, &certNotAfter, &certFp); err != nil {
			return ToolResult{}, &ToolError{Code: "query_failed", Message: "探针查询失败"}
		}
		if success != nil && checkedAt != nil {
			lr := &ProbeResultItem{Success: *success, CheckedAt: *checkedAt}
			if latency != nil {
				lr.LatencyMS = *latency
			}
			lr.StatusCode = statusCode
			if message != nil {
				lr.Message = *message
			}
			lr.CertNotAfter = certNotAfter
			if certFp != nil {
				lr.CertFingerprint = *certFp
			}
			it.LastResult = lr
		}
		items = append(items, it)
		citations = append(citations, Citation{
			Type: "probe", ID: it.ID, Title: it.Name, Label: it.Type,
			RefType: "probe", RefID: it.ID,
		})
	}
	if err := rows.Err(); err != nil {
		return ToolResult{}, &ToolError{Code: "query_failed", Message: "探针查询失败"}
	}
	return ToolResult{
		Data: ProbesData{Probes: items, Count: len(items)}, Citations: citations,
		Summary: fmt.Sprintf("返回 %d 个探针", len(items)), ResultCount: len(items),
	}, nil
}

func (r *Registry) handleRecentChanges(ctx context.Context, p *auth.Principal, args map[string]any) (ToolResult, error) {
	limit := argInt(args, "limit", 20)
	if limit < 1 || limit > 50 {
		return ToolResult{}, &ToolError{Code: "validation_failed", Message: "limit 必须在 1-50 之间"}
	}
	argsSQL := []any{}
	add := func(v any) string {
		argsSQL = append(argsSQL, v)
		return "$" + strconv.Itoa(len(argsSQL))
	}
	where := []string{"(e.action LIKE 'HOST_%' OR e.action LIKE 'ALERT_RULE_%' OR e.action LIKE 'BACKUP_%' OR e.action IN ('ACTION_EXECUTE','ACTION_DENIED','JOB_RESULT','PASSWORD_CHANGED'))"}
	if len(argStringSlice(args, "host_ids")) > 0 {
		hosts, terr := resolveScopedHosts(ctx, r.srv, p, argStringSlice(args, "host_ids"))
		if terr != nil {
			return ToolResult{}, terr
		}
		ids := make([]string, 0, len(hosts))
		for _, h := range hosts {
			ids = append(ids, h.ID)
		}
		where = append(where, "e.host_id = ANY("+add(ids)+")")
	} else if p != nil && !p.HasGlobalScope() {
		where = append(where, "e.host_id IN (SELECT h.id FROM config.hosts h WHERE h.group_id = ANY("+add(scopeGroupsList(p))+"))")
	}
	from, to, fromSet, toSet, terr := timeRangeArgs(args)
	if terr != nil {
		return ToolResult{}, terr
	}
	if fromSet {
		where = append(where, "e.ts >= "+add(from))
	}
	if toSet {
		where = append(where, "e.ts <= "+add(to))
	}
	limitArg := add(limit)
	q := `SELECT e.seq, e.ts, e.action, e.target_type, e.target_id, e.host_id, e.actor_name, e.result
		FROM audit.audit_events e WHERE ` + strings.Join(where, " AND ") + ` ORDER BY e.ts DESC, e.seq DESC LIMIT ` + limitArg
	rows, err := r.srv.Store.Pool.Query(ctx, q, argsSQL...)
	if err != nil {
		if ctx.Err() != nil {
			return ToolResult{}, ctx.Err()
		}
		return ToolResult{}, &ToolError{Code: "query_failed", Message: "变更事件查询失败"}
	}
	defer rows.Close()
	items := make([]ChangeItem, 0)
	citations := []Citation{}
	for rows.Next() {
		var it ChangeItem
		if err := rows.Scan(&it.Seq, &it.TS, &it.Action, &it.TargetType, &it.TargetID, &it.HostID, &it.ActorName, &it.Result); err != nil {
			return ToolResult{}, &ToolError{Code: "query_failed", Message: "变更事件查询失败"}
		}
		items = append(items, it)
		title := it.Action
		if it.TargetID != "" {
			title += " " + it.TargetID
		}
		citations = append(citations, Citation{
			Type: "audit", ID: strconv.FormatInt(it.Seq, 10), Title: title, Label: it.Action,
			RefType: "audit", RefID: strconv.FormatInt(it.Seq, 10), HostID: it.HostID,
		})
	}
	if err := rows.Err(); err != nil {
		return ToolResult{}, &ToolError{Code: "query_failed", Message: "变更事件查询失败"}
	}
	return ToolResult{
		Data: ChangesData{Changes: items, Count: len(items)}, Citations: citations,
		Summary: fmt.Sprintf("返回 %d 条近期变更", len(items)), ResultCount: len(items),
	}, nil
}
