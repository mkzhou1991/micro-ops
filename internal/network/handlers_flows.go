package network

import (
	"context"
	"encoding/base64"
	"net/http"
	"strconv"
	"strings"

	"github.com/go-chi/chi/v5"
	"github.com/mkzhou1991/micro-ops/internal/api"
	"github.com/mkzhou1991/micro-ops/internal/auth"
)

type flowListQuery struct {
	HostID    string
	Direction string
	Proto     string
	Process   string
	State     string
	SrcHostID string
	DstHostID string
	Limit     int
	Offset    int
}

func parseFlowListQuery(r *http.Request) (flowListQuery, error) {
	q := flowListQuery{Direction: "all", Limit: FlowListDefaultLimit}
	v := r.URL.Query()
	q.HostID = strings.TrimSpace(v.Get("host_id"))
	if len(q.HostID) > 128 {
		return q, validationErrorf("host_id 过长")
	}
	dir := strings.ToLower(strings.TrimSpace(v.Get("direction")))
	if dir == "" {
		dir = "all"
	}
	switch dir {
	case "all", "in", "out", "loop":
		q.Direction = dir
	default:
		return q, validationErrorf("direction 仅支持 in、out、loop、all")
	}
	q.Proto = strings.TrimSpace(v.Get("proto"))
	if len(q.Proto) > 32 {
		return q, validationErrorf("proto 过滤条件过长")
	}
	q.Process = strings.TrimSpace(v.Get("process"))
	if len(q.Process) > 128 {
		return q, validationErrorf("process 过滤条件过长")
	}
	q.State = strings.TrimSpace(v.Get("state"))
	if len(q.State) > 32 {
		return q, validationErrorf("state 过滤条件过长")
	}
	q.SrcHostID = strings.TrimSpace(v.Get("src_host_id"))
	q.DstHostID = strings.TrimSpace(v.Get("dst_host_id"))
	if len(q.SrcHostID) > 128 || len(q.DstHostID) > 128 {
		return q, validationErrorf("主机过滤条件过长")
	}
	if raw := strings.TrimSpace(v.Get("limit")); raw != "" {
		n, err := strconv.Atoi(raw)
		if err != nil || n < 1 {
			return q, validationErrorf("limit 必须为 1..%d 的整数", FlowListMaxLimit)
		}
		if n > FlowListMaxLimit {
			n = FlowListMaxLimit
		}
		q.Limit = n
	}
	if cur := strings.TrimSpace(v.Get("cursor")); cur != "" {
		if len(cur) > 128 {
			return q, validationErrorf("cursor 非法")
		}
		decoded, err := base64.RawURLEncoding.DecodeString(cur)
		if err != nil {
			return q, validationErrorf("cursor 非法")
		}
		off, err := strconv.Atoi(string(decoded))
		if err != nil || off < 0 || off > 50_000_000 {
			return q, validationErrorf("cursor 非法")
		}
		q.Offset = off
	}
	return q, nil
}

func encodeFlowCursor(offset int) string {
	return base64.RawURLEncoding.EncodeToString([]byte(strconv.Itoa(offset)))
}

func flowIPOwners(hostByID map[string]hostRef) map[string]string {
	owners := map[string]string{}
	for _, h := range hostByID {
		for _, raw := range h.IPs {
			c, _, ok := isUsableHostIP(raw)
			if !ok {
				continue
			}
			if _, exists := owners[c]; !exists {
				owners[c] = h.ID
			}
		}
	}
	return owners
}

// filterFlows applies the query filters to a copy of the flow list. host_id
// scoping has already been enforced by the caller through the visible host
// set; q.HostID (when set) narrows to that one visible host.
func filterFlows(flows []Flow, q flowListQuery, hostByID map[string]hostRef) []Flow {
	var owners map[string]string
	if q.SrcHostID != "" || q.DstHostID != "" {
		owners = flowIPOwners(hostByID)
	}
	protoSub := strings.ToLower(strings.TrimSpace(q.Proto))
	procSub := strings.ToLower(strings.TrimSpace(q.Process))
	stateSub := strings.ToLower(strings.TrimSpace(q.State))
	out := make([]Flow, 0, len(flows))
	for _, f := range flows {
		if q.HostID != "" && f.HostID != q.HostID {
			continue
		}
		if q.Direction != "" && q.Direction != "all" && f.Direction != q.Direction {
			continue
		}
		if protoSub != "" && !strings.Contains(strings.ToLower(f.Proto), protoSub) {
			continue
		}
		if procSub != "" && !strings.Contains(strings.ToLower(f.ProcessName), procSub) {
			continue
		}
		if stateSub != "" && !strings.Contains(strings.ToLower(f.State), stateSub) {
			continue
		}
		if owners != nil {
			if q.SrcHostID != "" && owners[f.SrcIP] != q.SrcHostID {
				continue
			}
			if q.DstHostID != "" && owners[f.DstIP] != q.DstHostID {
				continue
			}
		}
		out = append(out, f)
	}
	return out
}

func fillFlowHostNames(flows []Flow, hostByID map[string]hostRef) {
	for i := range flows {
		if h, ok := hostByID[flows[i].HostID]; ok {
			flows[i].HostName = h.Name
		}
	}
}

func paginateFlows(sorted []Flow, q flowListQuery) (page []Flow, total int, nextCursor string, truncated bool) {
	total = len(sorted)
	start := q.Offset
	if start > total {
		start = total
	}
	end := start + q.Limit
	if end > total {
		end = total
	}
	page = append([]Flow{}, sorted[start:end]...)
	truncated = end < total
	if truncated {
		nextCursor = encodeFlowCursor(end)
	}
	return page, total, nextCursor, truncated
}

func (svc *Service) handleListFlows(w http.ResponseWriter, r *http.Request) {
	p, _ := auth.FromContext(r.Context())
	_, hostByID, err := svc.visibleHosts(r.Context(), p)
	if err != nil {
		writeNetError(w, r, svc.log, err, "会话查询失败")
		return
	}
	q, err := parseFlowListQuery(r)
	if err != nil {
		writeNetError(w, r, svc.log, err, "查询参数非法")
		return
	}
	hostIDs := make([]string, 0, len(hostByID))
	if q.HostID != "" {
		if _, ok := hostByID[q.HostID]; !ok {
			writeNetError(w, r, svc.log, notFoundErrorf("主机不存在或不在当前账号范围内"), "主机不存在")
			return
		}
		hostIDs = append(hostIDs, q.HostID)
	} else {
		for id := range hostByID {
			hostIDs = append(hostIDs, id)
		}
	}
	now := svc.now()
	flows, newest := svc.cache.FlowsForHosts(hostIDs, now)
	filtered := filterFlows(flows, q, hostByID)
	sortFlowsForList(filtered)
	page, total, nextCursor, truncated := paginateFlows(filtered, q)
	fillFlowHostNames(page, hostByID)
	if newest.IsZero() {
		newest = now
	}
	resp := map[string]any{
		"sampled_at":      newest.UTC(),
		"refresh_ms":      svc.pollInterval.Milliseconds(),
		"flow_count":      total,
		"flows":           page,
		"truncated":       truncated,
		"dropped_entries": svc.cache.Stats().DroppedEntries,
	}
	if nextCursor != "" {
		resp["next_cursor"] = nextCursor
	}
	api.WriteJSON(w, http.StatusOK, resp)
}

func (svc *Service) handleHostFlows(w http.ResponseWriter, r *http.Request) {
	p, _ := auth.FromContext(r.Context())
	hostID := chi.URLParam(r, "id")
	_, hostByID, err := svc.visibleHosts(r.Context(), p)
	if err != nil {
		writeNetError(w, r, svc.log, err, "会话查询失败")
		return
	}
	host, ok := hostByID[hostID]
	if !ok {
		writeNetError(w, r, svc.log, notFoundErrorf("主机不存在或不在当前账号范围内"), "主机不存在")
		return
	}
	q, err := parseFlowListQuery(r)
	if err != nil {
		writeNetError(w, r, svc.log, err, "查询参数非法")
		return
	}
	q.HostID = hostID
	now := svc.now()
	view := svc.cache.HostSnapshot(hostID, now)
	flows := view.Flows
	if !view.Fresh {
		flows = nil
	}
	filtered := filterFlows(flows, q, hostByID)
	sortFlowsForList(filtered)
	page, total, nextCursor, truncated := paginateFlows(filtered, q)
	fillFlowHostNames(page, hostByID)
	sampledAt := view.SampledAt
	if sampledAt.IsZero() {
		sampledAt = now
	}
	stale := !view.Fresh || !host.Online
	resp := map[string]any{
		"sampled_at":      sampledAt.UTC(),
		"refresh_ms":      svc.pollInterval.Milliseconds(),
		"flow_count":      total,
		"flows":           page,
		"truncated":       truncated,
		"stale":           stale,
		"host_id":         hostID,
		"dropped_entries": svc.cache.Stats().DroppedEntries,
	}
	if nextCursor != "" {
		resp["next_cursor"] = nextCursor
	}
	api.WriteJSON(w, http.StatusOK, resp)
}

func (svc *Service) handleGetFlow(w http.ResponseWriter, r *http.Request) {
	p, _ := auth.FromContext(r.Context())
	_, hostByID, err := svc.visibleHosts(r.Context(), p)
	if err != nil {
		writeNetError(w, r, svc.log, err, "会话查询失败")
		return
	}
	flowID := strings.TrimSpace(chi.URLParam(r, "flow_id"))
	if flowID == "" || len(flowID) > 160 {
		writeNetError(w, r, svc.log, notFoundErrorf("会话不存在"), "会话不存在")
		return
	}
	visible := make(map[string]bool, len(hostByID))
	for id := range hostByID {
		visible[id] = true
	}
	f, ok := svc.cache.Find(flowID, visible, svc.now())
	if !ok {
		writeNetError(w, r, svc.log, notFoundErrorf("会话不存在"), "会话不存在")
		return
	}
	if h, ok := hostByID[f.HostID]; ok {
		f.HostName = h.Name
	}
	api.WriteJSON(w, http.StatusOK, f)
}

func (svc *Service) loadPortExposures(ctx context.Context, hostIDs []string) map[PortKey]PortExposure {
	out := map[PortKey]PortExposure{}
	if len(hostIDs) == 0 {
		return out
	}
	rows, err := svc.srv.Store.Pool.Query(ctx, `SELECT host_id, lower(proto), port, bool_or(exposed), bool_and(baseline)
		FROM config.host_ports WHERE host_id = ANY($1) AND present=true
		GROUP BY host_id, lower(proto), port`, hostIDs)
	if err != nil {
		svc.log.Warn("load port exposure flags failed", "error", err)
		return out
	}
	defer rows.Close()
	for rows.Next() {
		var k PortKey
		var ex PortExposure
		if err := rows.Scan(&k.HostID, &k.Proto, &k.Port, &ex.Exposed, &ex.Baseline); err != nil {
			continue
		}
		k.Proto = normalizeProto(k.Proto)
		out[k] = ex
	}
	return out
}

func (svc *Service) loadPortThreats(ctx context.Context, hostIDs []string) map[PortKey][]string {
	out := map[PortKey][]string{}
	if len(hostIDs) == 0 {
		return out
	}
	rows, err := svc.srv.Store.Pool.Query(ctx, `SELECT hp.host_id, lower(hp.proto), hp.port, ta.id
		FROM config.threat_alerts ta JOIN config.host_ports hp ON hp.id = ta.related_port
		WHERE ta.status IN ('open','acked') AND hp.host_id = ANY($1)`, hostIDs)
	if err != nil {
		svc.log.Warn("load port threat links failed", "error", err)
		return out
	}
	defer rows.Close()
	for rows.Next() {
		var k PortKey
		var id string
		if err := rows.Scan(&k.HostID, &k.Proto, &k.Port, &id); err != nil {
			continue
		}
		k.Proto = normalizeProto(k.Proto)
		out[k] = append(out[k], id)
	}
	return out
}

func (svc *Service) handleTopology(w http.ResponseWriter, r *http.Request) {
	p, _ := auth.FromContext(r.Context())
	hosts, _, err := svc.visibleHosts(r.Context(), p)
	if err != nil {
		writeNetError(w, r, svc.log, err, "拓扑查询失败")
		return
	}
	now := svc.now()
	topoHosts := make([]TopoHostInfo, 0, len(hosts))
	hostIDs := make([]string, 0, len(hosts))
	for _, h := range hosts {
		topoHosts = append(topoHosts, TopoHostInfo{
			ID: h.ID, Name: h.Name, Status: h.Status, Role: h.Role, IPs: h.IPs, Online: h.Online,
		})
		hostIDs = append(hostIDs, h.ID)
	}
	flows, newest := svc.cache.FlowsForHosts(hostIDs, now)
	exposures := svc.loadPortExposures(r.Context(), hostIDs)
	threats := svc.loadPortThreats(r.Context(), hostIDs)
	topo := BuildTopology(topoHosts, flows, exposures, threats, now, int(svc.pollInterval.Milliseconds()))
	if !newest.IsZero() {
		topo.SampledAt = newest.UTC()
	}
	api.WriteJSON(w, http.StatusOK, topo)
}
