package dashboard

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"math"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/mkzhou1991/micro-ops/internal/api"
	"github.com/mkzhou1991/micro-ops/internal/auth"
)

const maxInterfaceItems = 2000

type trafficSeries struct {
	Name   string       `json:"name"`
	Title  string       `json:"title"`
	Unit   string       `json:"unit"`
	Points [][2]float64 `json:"points"`
}

type trafficDef struct {
	Name   string
	Title  string
	Unit   string
	Metric string
}

var trafficDefs = []trafficDef{
	{Name: "rx_bps", Title: "入口吞吐", Unit: "B/s", Metric: "micromgr_network_receive_bytes_per_second"},
	{Name: "tx_bps", Title: "出口吞吐", Unit: "B/s", Metric: "micromgr_network_transmit_bytes_per_second"},
	{Name: "rx_pps", Title: "入口包速率", Unit: "pps", Metric: "micromgr_network_receive_packets_per_second"},
	{Name: "tx_pps", Title: "出口包速率", Unit: "pps", Metric: "micromgr_network_transmit_packets_per_second"},
	{Name: "rx_errors", Title: "入口错误", Unit: "/s", Metric: "micromgr_network_receive_errors_per_second"},
	{Name: "tx_errors", Title: "出口错误", Unit: "/s", Metric: "micromgr_network_transmit_errors_per_second"},
	{Name: "rx_drops", Title: "入口丢包", Unit: "/s", Metric: "micromgr_network_receive_drops_per_second"},
	{Name: "tx_drops", Title: "出口丢包", Unit: "/s", Metric: "micromgr_network_transmit_drops_per_second"},
	{Name: "tcp_connections", Title: "TCP 连接", Unit: "", Metric: "micromgr_tcp_connections"},
}

// networkHostFilter resolves the visible host IDs for cluster-wide VM queries.
func (h *handler) networkHostFilter(ctx context.Context, p *auth.Principal) (hostFilter, error) {
	if p == nil || p.HasGlobalScope() {
		return hostFilter{scoped: false}, nil
	}
	groups := scopeGroupList(p)
	rows, err := h.s.Store.Pool.Query(ctx, `SELECT id FROM config.hosts WHERE group_id = ANY($1) ORDER BY id`, groups)
	if err != nil {
		return hostFilter{}, err
	}
	defer rows.Close()
	ids := make([]string, 0)
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return hostFilter{}, err
		}
		ids = append(ids, id)
	}
	if err := rows.Err(); err != nil {
		return hostFilter{}, err
	}
	return hostFilter{scoped: true, ids: ids}, nil
}

func (h *handler) handleNetworkTraffic(w http.ResponseWriter, r *http.Request) {
	p, ok := auth.FromContext(r.Context())
	if !ok {
		api.WriteError(w, r, http.StatusUnauthorized, "auth.required", "请先登录")
		return
	}
	rangeKey, rangeDur, ok := parseRange(r.URL.Query().Get("range"), seriesRanges)
	if !ok {
		api.WriteError(w, r, http.StatusUnprocessableEntity, "validation_failed", "range 参数非法，可选 1h / 6h / 24h / 7d")
		return
	}
	now := time.Now().UTC()
	from, to := rangeWindow(now, rangeDur)
	step := computeStep(rangeDur)
	resp := map[string]any{
		"range":        rangeKey,
		"from":         from,
		"to":           to,
		"step_seconds": int(step / time.Second),
		"sampled_at":   now,
		"uplink_mbps":  h.uplinkMbps(r.Context()),
		"series":       make([]trafficSeries, 0),
	}
	hf, err := h.networkHostFilter(r.Context(), p)
	if err != nil {
		h.warn("network host scope lookup failed", "error", err)
		h.internalError(w, r, "网络主机范围查询失败")
		return
	}
	// A scoped principal with no visible hosts must never trigger an
	// unfiltered cluster query; return an empty series list instead.
	if hf.scoped && len(hf.ids) == 0 {
		api.WriteJSON(w, http.StatusOK, resp)
		return
	}
	// A fresh global installation with no hosts at all also has no traffic
	// series to show; skip VictoriaMetrics and return an empty series array.
	if !hf.scoped {
		var anyHost bool
		if err := h.s.Store.Pool.QueryRow(r.Context(), `SELECT EXISTS(SELECT 1 FROM config.hosts)`).Scan(&anyHost); err != nil {
			h.warn("network host existence check failed", "error", err)
			h.internalError(w, r, "网络主机范围查询失败")
			return
		}
		if !anyHost {
			api.WriteJSON(w, http.StatusOK, resp)
			return
		}
	}
	queries := make([]string, len(trafficDefs))
	for i, def := range trafficDefs {
		query, qerr := hf.metricQuery(def.Metric)
		if qerr != nil {
			if errors.Is(qerr, errNoVisibleHosts) {
				api.WriteJSON(w, http.StatusOK, resp)
				return
			}
			h.warn("network PromQL construction failed", "error", qerr)
			h.internalError(w, r, "网络查询构造失败")
			return
		}
		queries[i] = query
	}
	if h.s.VM == nil {
		api.WriteError(w, r, http.StatusServiceUnavailable, "vm_unavailable", "时序数据库暂不可用")
		return
	}
	results, err := queryRangeAll(r.Context(), h.s.VM, queries, from, to, step)
	if err != nil {
		h.warn("network traffic query failed", "error", err)
		api.WriteError(w, r, http.StatusServiceUnavailable, "vm_unavailable", "时序数据库暂不可用")
		return
	}
	series := make([]trafficSeries, 0, len(trafficDefs))
	for i, def := range trafficDefs {
		points := make([][2]float64, 0)
		if len(results[i]) > 0 {
			points = sanitizePoints(results[i][0].Points)
		}
		series = append(series, trafficSeries{Name: def.Name, Title: def.Title, Unit: def.Unit, Points: points})
	}
	resp["series"] = series
	api.WriteJSON(w, http.StatusOK, resp)
}

// uplinkMbps reads config.settings key network.uplink_mbps. Missing or invalid
// values fall back to the documented default of 120 Mbps.
func (h *handler) uplinkMbps(ctx context.Context) float64 {
	const fallback = 120.0
	var raw []byte
	if err := h.s.Store.Pool.QueryRow(ctx, `SELECT value_json FROM config.settings WHERE key = 'network.uplink_mbps'`).Scan(&raw); err != nil {
		return fallback
	}
	if v, ok := parseUplinkMbps(raw); ok {
		return v
	}
	return fallback
}

func parseUplinkMbps(raw []byte) (float64, bool) {
	raw = bytes.TrimSpace(raw)
	if len(raw) == 0 {
		return 0, false
	}
	var num float64
	if err := json.Unmarshal(raw, &num); err == nil {
		if validPositive(num) {
			return num, true
		}
		return 0, false
	}
	var s string
	if err := json.Unmarshal(raw, &s); err == nil {
		if f, err := strconv.ParseFloat(strings.TrimSpace(s), 64); err == nil && validPositive(f) {
			return f, true
		}
		return 0, false
	}
	var obj map[string]any
	if err := json.Unmarshal(raw, &obj); err == nil {
		for _, key := range []string{"value", "mbps", "uplink_mbps"} {
			switch v := obj[key].(type) {
			case float64:
				if validPositive(v) {
					return v, true
				}
			case string:
				if f, err := strconv.ParseFloat(strings.TrimSpace(v), 64); err == nil && validPositive(f) {
					return f, true
				}
			}
		}
	}
	return 0, false
}

func validPositive(v float64) bool {
	return v > 0 && !math.IsNaN(v) && !math.IsInf(v, 0)
}

type interfaceItem struct {
	HostID    string     `json:"host_id"`
	HostName  string     `json:"host_name"`
	NIC       string     `json:"nic"`
	RxBps     float64    `json:"rx_bps"`
	TxBps     float64    `json:"tx_bps"`
	RxPps     float64    `json:"rx_pps"`
	TxPps     float64    `json:"tx_pps"`
	RxErrors  float64    `json:"rx_errors"`
	TxErrors  float64    `json:"tx_errors"`
	RxDrops   float64    `json:"rx_drops"`
	TxDrops   float64    `json:"tx_drops"`
	SampledAt *time.Time `json:"sampled_at"`
}

type interfaceHostRow struct {
	HostID    string
	HostName  string
	SampledAt *time.Time
	Raw       []byte
}

type rawMetricSample struct {
	Name   string            `json:"name"`
	Labels map[string]string `json:"labels"`
	Value  float64           `json:"value"`
}

type nicValues struct {
	nic      string
	rxBps    float64
	txBps    float64
	rxPps    float64
	txPps    float64
	rxErrors float64
	txErrors float64
	rxDrops  float64
	txDrops  float64
}

var nicMetricFields = map[string]func(v *nicValues, value float64){
	"micromgr_network_receive_bytes_per_second":    func(v *nicValues, x float64) { v.rxBps = x },
	"micromgr_network_transmit_bytes_per_second":   func(v *nicValues, x float64) { v.txBps = x },
	"micromgr_network_receive_packets_per_second":  func(v *nicValues, x float64) { v.rxPps = x },
	"micromgr_network_transmit_packets_per_second": func(v *nicValues, x float64) { v.txPps = x },
	"micromgr_network_receive_errors_per_second":   func(v *nicValues, x float64) { v.rxErrors = x },
	"micromgr_network_transmit_errors_per_second":  func(v *nicValues, x float64) { v.txErrors = x },
	"micromgr_network_receive_drops_per_second":    func(v *nicValues, x float64) { v.rxDrops = x },
	"micromgr_network_transmit_drops_per_second":   func(v *nicValues, x float64) { v.txDrops = x },
}

// parseNICMetrics extracts per-NIC network rates from the raw JSON array
// stored in config.host_metrics_latest.raw. Unknown metrics and samples without
// a NIC label are ignored; malformed JSON yields an empty result.
func parseNICMetrics(raw []byte) []nicValues {
	var samples []rawMetricSample
	if err := json.Unmarshal(raw, &samples); err != nil {
		return []nicValues{}
	}
	byNIC := make(map[string]*nicValues)
	for _, s := range samples {
		apply, known := nicMetricFields[s.Name]
		if !known {
			continue
		}
		if math.IsNaN(s.Value) || math.IsInf(s.Value, 0) {
			continue
		}
		nic := strings.TrimSpace(s.Labels["nic"])
		if nic == "" {
			nic = strings.TrimSpace(s.Labels["device"])
		}
		if nic == "" {
			continue
		}
		v := byNIC[nic]
		if v == nil {
			v = &nicValues{nic: nic}
			byNIC[nic] = v
		}
		apply(v, s.Value)
	}
	nics := make([]string, 0, len(byNIC))
	for nic := range byNIC {
		nics = append(nics, nic)
	}
	sort.Strings(nics)
	out := make([]nicValues, 0, len(nics))
	for _, nic := range nics {
		out = append(out, *byNIC[nic])
	}
	return out
}

// buildInterfaceItems converts per-host raw metric rows into NIC rows sorted
// by host_name then nic, capped at limit rows to bound response size.
func buildInterfaceItems(rows []interfaceHostRow, limit int) []interfaceItem {
	items := make([]interfaceItem, 0)
	for _, row := range rows {
		for _, nv := range parseNICMetrics(row.Raw) {
			items = append(items, interfaceItem{
				HostID: row.HostID, HostName: row.HostName, NIC: nv.nic,
				RxBps: nv.rxBps, TxBps: nv.txBps, RxPps: nv.rxPps, TxPps: nv.txPps,
				RxErrors: nv.rxErrors, TxErrors: nv.txErrors, RxDrops: nv.rxDrops, TxDrops: nv.txDrops,
				SampledAt: row.SampledAt,
			})
		}
	}
	sort.SliceStable(items, func(i, j int) bool {
		if items[i].HostName != items[j].HostName {
			return items[i].HostName < items[j].HostName
		}
		if items[i].NIC != items[j].NIC {
			return items[i].NIC < items[j].NIC
		}
		return items[i].HostID < items[j].HostID
	})
	if limit > 0 && len(items) > limit {
		items = items[:limit]
	}
	return items
}

func (h *handler) handleNetworkInterfaces(w http.ResponseWriter, r *http.Request) {
	p, ok := auth.FromContext(r.Context())
	if !ok {
		api.WriteError(w, r, http.StatusUnauthorized, "auth.required", "请先登录")
		return
	}
	sc := newHostScope(p, "", "")
	a := &argList{}
	conds := sc.hostWhere("h", a)
	where := ""
	if len(conds) > 0 {
		where = " WHERE " + strings.Join(conds, " AND ")
	}
	query := `SELECT h.id, h.name, m.sampled_at, m.raw
		FROM config.host_metrics_latest m
		JOIN config.hosts h ON h.id = m.host_id` + where + `
		ORDER BY h.name ASC, h.id ASC
		LIMIT 2000`
	rows, err := h.s.Store.Pool.Query(r.Context(), query, a.args...)
	if err != nil {
		h.warn("network interfaces query failed", "error", err)
		h.internalError(w, r, "网络接口数据查询失败")
		return
	}
	defer rows.Close()
	hostRows := make([]interfaceHostRow, 0)
	for rows.Next() {
		var row interfaceHostRow
		if err := rows.Scan(&row.HostID, &row.HostName, &row.SampledAt, &row.Raw); err != nil {
			h.warn("network interfaces scan failed", "error", err)
			h.internalError(w, r, "网络接口数据查询失败")
			return
		}
		hostRows = append(hostRows, row)
	}
	if err := rows.Err(); err != nil {
		h.warn("network interfaces rows failed", "error", err)
		h.internalError(w, r, "网络接口数据查询失败")
		return
	}
	items := buildInterfaceItems(hostRows, maxInterfaceItems)
	var sampledAt time.Time = time.Now().UTC()
	var latest time.Time
	found := false
	for _, it := range items {
		if it.SampledAt != nil && (!found || it.SampledAt.After(latest)) {
			latest = *it.SampledAt
			found = true
		}
	}
	if found {
		sampledAt = latest
	}
	api.WriteJSON(w, http.StatusOK, map[string]any{
		"items":      items,
		"sampled_at": sampledAt,
	})
}
