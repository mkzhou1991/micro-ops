package ai

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/mkzhou1991/micro-ops/internal/metrics"
)

const localRulesPrefix = "本地只读规则诊断（非大模型），仅基于工具数据"

// LocalAnswer is the deterministic local-rules response.
type LocalAnswer struct {
	Content   string
	Citations []Citation
}

type metricCall struct {
	key       string
	title     string
	unit      string
	res       ToolResult
	err       *ToolError
	refs      []Citation
	available bool
	lastVals  []string
}

func defaultIfEmpty(v, fallback string) string {
	if strings.TrimSpace(v) == "" {
		return fallback
	}
	return v
}

// ToolInvoker is the minimal tool execution interface used by local rules, so
// tests can inject a fake runner while production uses the audited Executor.
type ToolInvoker interface {
	Invoke(ctx context.Context, name string, args map[string]any) (ToolResult, error)
}

// LocalHost is the scoped host identity used for local-rules host matching.
type LocalHost struct {
	ID          string
	Name        string
	DisplayName string
	IPs         []string
}

func isIPBoundaryByte(b byte) bool {
	return b == '.' || (b >= '0' && b <= '9') || (b >= 'a' && b <= 'f') || (b >= 'A' && b <= 'F')
}

func isNameBoundaryByte(b byte) bool {
	return b == '_' || b == '-' || (b >= '0' && b <= '9') || (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z')
}

func containsBoundedToken(questionLower, candidate string, isIP bool) bool {
	if candidate == "" {
		return false
	}
	if !isIP && utf8.RuneCountInString(candidate) >= 4 {
		return strings.Contains(questionLower, candidate)
	}
	for from := 0; from <= len(questionLower)-len(candidate); {
		idx := strings.Index(questionLower[from:], candidate)
		if idx < 0 {
			return false
		}
		start := from + idx
		end := start + len(candidate)
		beforeOK := start == 0
		afterOK := end == len(questionLower)
		if !beforeOK {
			b := questionLower[start-1]
			if isIP {
				beforeOK = !isIPBoundaryByte(b)
			} else {
				beforeOK = !isNameBoundaryByte(b)
			}
		}
		if !afterOK {
			b := questionLower[end]
			if isIP {
				afterOK = !isIPBoundaryByte(b)
			} else {
				afterOK = !isNameBoundaryByte(b)
			}
		}
		if beforeOK && afterOK {
			return true
		}
		from = start + 1
	}
	return false
}

// MatchHost finds the best scoped host mentioned in the question by name,
// display_name or IP list. Longer matches win; full IP matches get priority.
func MatchHost(question string, hosts []LocalHost) *LocalHost {
	q := strings.ToLower(question)
	bestScore := 0
	bestIdx := -1
	for i := range hosts {
		h := &hosts[i]
		type cand struct {
			s    string
			isIP bool
		}
		cands := []cand{{h.Name, false}, {h.DisplayName, false}}
		for _, ip := range h.IPs {
			cands = append(cands, cand{ip, true})
		}
		for _, c := range cands {
			s := strings.ToLower(strings.TrimSpace(c.s))
			if s == "" {
				continue
			}
			if !containsBoundedToken(q, s, c.isIP) {
				continue
			}
			score := utf8.RuneCountInString(s)
			if c.isIP {
				score += 50
			}
			if score > bestScore {
				bestScore = score
				bestIdx = i
			}
		}
	}
	if bestIdx < 0 {
		return nil
	}
	out := hosts[bestIdx]
	return &out
}

func containsAny(s string, subs ...string) bool {
	for _, sub := range subs {
		if strings.Contains(s, sub) {
			return true
		}
	}
	return false
}

func localMetricKeys(question string) []string {
	q := strings.ToLower(question)
	wantDisk := containsAny(q, "磁盘", "disk", "存储", "空间", "inode", "挂载")
	wantMem := containsAny(q, "内存", "memory", "ram")
	wantCPU := containsAny(q, "cpu", "负载", "load", "慢", "卡")
	keys := []string{}
	seen := map[string]bool{}
	add := func(k string) {
		if !seen[k] {
			seen[k] = true
			keys = append(keys, k)
		}
	}
	if wantCPU {
		add("cpu_percent")
		add("load1")
	}
	if wantMem {
		add("memory_percent")
	}
	if wantDisk {
		add("disk_percent")
	}
	if len(keys) == 0 {
		add("cpu_percent")
		add("memory_percent")
		add("disk_percent")
	}
	return keys
}

func friendlyToolError(te *ToolError) string {
	if te == nil {
		return "未知错误"
	}
	switch te.Code {
	case "forbidden":
		return "当前账号没有相应权限或对象不在主机范围内（FORBIDDEN）"
	case "host_offline":
		return "主机当前离线"
	case "helper_unavailable":
		return "主机 helper 不可用"
	case "vm_unavailable":
		return "指标后端 VictoriaMetrics 不可用"
	case "timeout":
		return "工具执行超时"
	case "audit_failed":
		return "工具调用审计写入失败，结果已按安全策略阻止"
	case "validation_failed":
		return "参数校验失败"
	default:
		return "工具返回错误（" + te.Code + "）"
	}
}

func invokeLocal(ctx context.Context, inv ToolInvoker, name string, args map[string]any) (ToolResult, *ToolError, bool) {
	if ctx.Err() != nil {
		return ToolResult{}, nil, true
	}
	if inv == nil {
		return ToolResult{}, &ToolError{Code: "tool_unavailable", Message: "工具不可用"}, false
	}
	res, err := inv.Invoke(ctx, name, args)
	if err != nil {
		if ctx.Err() != nil || errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) && ctx.Err() != nil {
			return ToolResult{}, nil, true
		}
		return ToolResult{}, toolErrFrom(err), false
	}
	if res.Citations == nil {
		res.Citations = []Citation{}
	}
	return res, nil, false
}

func refText(refs []Citation, i int) string {
	if i >= 0 && i < len(refs) && refs[i].Index > 0 {
		return fmt.Sprintf("[%d]", refs[i].Index)
	}
	return ""
}

func refsText(refs []Citation) string {
	return formatCitationRefs(refs)
}

func formatMetricValue(v float64, unit string) string {
	switch unit {
	case "%":
		return fmt.Sprintf("%.1f%%", v)
	case "bytes":
		return humanBytes(v)
	case "B/s":
		return humanBytes(v) + "/s"
	case "s":
		switch {
		case v >= 86400:
			return fmt.Sprintf("%.1f 天", v/86400)
		case v >= 3600:
			return fmt.Sprintf("%.1f 小时", v/3600)
		case v >= 60:
			return fmt.Sprintf("%.1f 分钟", v/60)
		default:
			return fmt.Sprintf("%.0f 秒", v)
		}
	default:
		return strconv.FormatFloat(v, 'f', 2, 64)
	}
}

func humanBytes(v float64) string {
	units := []string{"B", "KiB", "MiB", "GiB", "TiB", "PiB"}
	idx := 0
	for (v >= 1024 || v <= -1024) && idx < len(units)-1 {
		v /= 1024
		idx++
	}
	if idx == 0 {
		return fmt.Sprintf("%.0f %s", v, units[idx])
	}
	return fmt.Sprintf("%.2f %s", v, units[idx])
}

func formatLocalTime(t time.Time) string {
	if t.IsZero() {
		return "未知"
	}
	return t.UTC().Format("2006-01-02 15:04:05 UTC")
}

func formatLocalTimePointer(t *time.Time) string {
	if t == nil {
		return "未结束"
	}
	return formatLocalTime(*t)
}

func formatOptFloat(p *float64, unit string) string {
	if p == nil {
		return "无数据"
	}
	return formatMetricValue(*p, unit)
}

func metricSeriesLabel(labels map[string]string) string {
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
	return " [" + strings.Join(parts, ", ") + "]"
}

func buildCitationsSection(cs []Citation) string {
	if len(cs) == 0 {
		return "## 引用\n无（当前没有可引用的工具数据）\n"
	}
	var b strings.Builder
	b.WriteString("## 引用\n")
	for _, c := range cs {
		title := c.Title
		if title == "" {
			title = c.ID
		}
		fmt.Fprintf(&b, "[%d] %s: %s", c.Index, c.Type, title)
		if c.ID != "" && c.ID != title {
			fmt.Fprintf(&b, "（%s）", c.ID)
		}
		b.WriteString("\n")
	}
	return b.String()
}

func capabilitiesMarkdown() string {
	return "## 可用的只读能力\n" +
		"我可以基于只读工具数据协助排查：\n" +
		"- 主机状态与最新指标（CPU、内存、磁盘、负载、网络）\n" +
		"- 告警查询与汇总\n" +
		"- 探针状态与最近结果\n" +
		"- 近期变更与审计线索\n" +
		"- 服务/容器列表与日志（需要对应读取权限）\n" +
		"- 任务状态、备份状态与知识库检索\n\n" +
		"本模式不会执行任何写操作或动作，也不会编造数据；请提供具体主机名或 IP。\n"
}

func localLooksHostRelated(q string) bool {
	return containsAny(strings.ToLower(q), "主机", "host", "服务器", "机器", "节点", "cpu", "内存", "磁盘", "disk",
		"memory", "服务", "容器", "日志", "状态", "负载", "慢", "卡", "网络", "探针", "probe")
}

func localLooksAlertRelated(q string) bool {
	return containsAny(strings.ToLower(q), "告警", "alert", "报警")
}

func alertItemLine(it AlertItem, ref string) string {
	hostPart := ""
	if it.Host != "" {
		hostPart = " @ " + it.Host
	}
	val := "无数据"
	if it.Value != nil {
		val = strconv.FormatFloat(*it.Value, 'g', 6, 64)
	}
	thr := "无数据"
	if it.Threshold != nil {
		thr = strconv.FormatFloat(*it.Threshold, 'g', 6, 64)
	}
	return fmt.Sprintf("- [%s/%s] %s%s：%s（值 %s，阈值 %s，开始 %s）%s",
		it.Severity, it.Status, it.RuleName, hostPart, it.Summary, val, thr, formatLocalTime(it.StartedAt), ref)
}

func formatAlertsSection(res ToolResult, terr *ToolError, refs []Citation) (section string, summary string, ok bool, count int) {
	if terr != nil {
		return "数据不足，无法确认告警：" + friendlyToolError(terr) + "。\n", "数据不足，无法确认告警（" + terr.Code + "）。", false, 0
	}
	data, okData := res.Data.(AlertsData)
	if !okData {
		return "数据不足，无法确认告警：工具未返回可解析的数据。\n", "数据不足，无法确认告警。", false, 0
	}
	if len(data.Alerts) == 0 {
		return "未查询到匹配的告警记录（仅代表当前工具数据范围内无记录）。\n", "当前工具数据范围内未查询到告警。", true, 0
	}
	var b strings.Builder
	for i, it := range data.Alerts {
		ref := refText(refs, i)
		if ref == "" && len(refs) > 0 {
			ref = refsText(refs)
		}
		b.WriteString(alertItemLine(it, ref))
		b.WriteString("\n")
	}
	return b.String(), fmt.Sprintf("当前工具数据范围内有 %d 条告警。", len(data.Alerts)), true, len(data.Alerts)
}

func RunLocalRules(ctx context.Context, question string, hosts []LocalHost, inv ToolInvoker) LocalAnswer {
	prefix := localRulesPrefix + "。\n\n"
	collector := newCitationCollector()
	matched := MatchHost(question, hosts)

	if matched == nil {
		if localLooksAlertRelated(question) {
			res, terr, canceled := invokeLocal(ctx, inv, "query_alerts", map[string]any{"limit": 20})
			if canceled {
				return LocalAnswer{Content: prefix, Citations: collector.List()}
			}
			var refs []Citation
			if terr == nil {
				refs = collector.Add(res.Citations...)
			}
			section, _, _, _ := formatAlertsSection(res, terr, refs)
			var b strings.Builder
			b.WriteString(prefix)
			b.WriteString("## 告警概览\n")
			emptyAlerts := false
			if terr == nil {
				if data, ok := res.Data.(AlertsData); ok && len(data.Alerts) == 0 {
					emptyAlerts = true
					b.WriteString("数据不足，无法确认具体告警：当前工具数据范围内未查询到告警记录。\n")
				}
			}
			if !emptyAlerts {
				b.WriteString(section)
			}
			if terr == nil {
				if data, ok := res.Data.(AlertsData); ok && len(data.Alerts) > 0 {
					fmt.Fprintf(&b, "共 %d 条，已按时间倒序列出（最多 20 条）。\n", len(data.Alerts))
				}
			}
			b.WriteString("\n")
			b.WriteString(buildCitationsSection(collector.List()))
			return LocalAnswer{Content: b.String(), Citations: collector.List()}
		}
		var b strings.Builder
		b.WriteString(prefix)
		if localLooksHostRelated(question) {
			b.WriteString("## 结论\n数据不足，无法确认所询问的主机：在当前账号可见范围内没有匹配的主机名或 IP。\n\n")
		} else {
			b.WriteString("## 结论\n当前问题不包含可匹配的主机、IP 或告警关键词，无法从工具数据中确认具体事实。\n\n")
		}
		b.WriteString(capabilitiesMarkdown())
		b.WriteString("\n")
		b.WriteString(buildCitationsSection(collector.List()))
		return LocalAnswer{Content: b.String(), Citations: collector.List()}
	}

	hostID := matched.ID
	// 1) get_host
	hostRes, hostErr, canceled := invokeLocal(ctx, inv, "get_host", map[string]any{"host_id": hostID})
	if canceled {
		return LocalAnswer{Content: prefix, Citations: collector.List()}
	}
	var hostInfo HostInfo
	hostOK := false
	var hostRefs []Citation
	if hostErr == nil {
		if hi, ok := hostRes.Data.(HostInfo); ok {
			hostInfo = hi
			hostOK = true
			hostRefs = collector.Add(hostRes.Citations...)
		} else {
			hostErr = &ToolError{Code: "tool_error", Message: "主机数据格式异常"}
		}
	}

	// 2) query_alerts(host_ids)
	alertsRes, alertsErr, canceled := invokeLocal(ctx, inv, "query_alerts", map[string]any{"host_ids": []string{hostID}, "limit": 10})
	if canceled {
		return LocalAnswer{Content: prefix, Citations: collector.List()}
	}
	var alertRefs []Citation
	if alertsErr == nil {
		alertRefs = collector.Add(alertsRes.Citations...)
	}

	// 3) query_metrics(host_ids, metric...) based on keywords
	metricKeys := localMetricKeys(question)
	metricCalls := make([]metricCall, 0, len(metricKeys))
	for _, key := range metricKeys {
		mc := metricCall{key: key, title: key}
		for i := range metrics.Catalog {
			d := metrics.Catalog[i]
			if d.Key == key {
				mc.title, mc.unit = d.Title, d.Unit
				break
			}
		}
		res, terr, canceled := invokeLocal(ctx, inv, "query_metrics", map[string]any{
			"host_ids": []string{hostID}, "metric": key,
		})
		if canceled {
			return LocalAnswer{Content: prefix, Citations: collector.List()}
		}
		mc.res, mc.err = res, terr
		if terr == nil {
			mc.refs = collector.Add(res.Citations...)
			if md, ok := res.Data.(MetricsData); ok {
				for _, r := range md.Results {
					if r.DataAvailable && len(r.Series) > 0 {
						mc.available = true
						for _, s := range r.Series {
							label := metricSeriesLabel(s.Labels)
							mc.lastVals = append(mc.lastVals, fmt.Sprintf("%s%s %s", mc.title, label, formatMetricValue(s.Last, mc.unit)))
						}
					}
				}
			}
		}
		metricCalls = append(metricCalls, mc)
	}

	// 4) get_recent_changes(host_ids, limit 10)
	changesRes, changesErr, canceled := invokeLocal(ctx, inv, "get_recent_changes", map[string]any{
		"host_ids": []string{hostID}, "limit": 10,
	})
	if canceled {
		return LocalAnswer{Content: prefix, Citations: collector.List()}
	}
	var changeRefs []Citation
	var changes ChangesData
	changesOK := false
	if changesErr == nil {
		if cd, ok := changesRes.Data.(ChangesData); ok {
			changes = cd
			changesOK = true
			changeRefs = collector.Add(changesRes.Citations...)
		} else {
			changesErr = &ToolError{Code: "tool_error", Message: "变更数据格式异常"}
		}
	}

	var body strings.Builder
	// ---- 结论摘要
	body.WriteString("## 结论摘要\n")
	conclusion := []string{}
	if hostOK {
		display := hostInfo.Name
		if hostInfo.DisplayName != "" && hostInfo.DisplayName != hostInfo.Name {
			display += "（" + hostInfo.DisplayName + "）"
		}
		group := hostInfo.Group
		if group == "" {
			group = "未分组"
		}
		conclusion = append(conclusion, fmt.Sprintf("主机 %s（%s）当前状态：%s；环境：%s；分组：%s；角色：%s。%s",
			display, hostInfo.ID, hostInfo.Status, defaultIfEmpty(hostInfo.Env, "未知"), group,
			defaultIfEmpty(hostInfo.Role, "未设置"), refsText(hostRefs)))
	} else {
		conclusion = append(conclusion, fmt.Sprintf("数据不足，无法确认主机 %s 的状态（%s）。", matched.Name, friendlyToolError(hostErr)))
	}
	alertsSummary := ""
	alertsOK := alertsErr == nil
	alertCount := 0
	if alertsErr != nil {
		alertsSummary = "数据不足，无法确认告警（" + friendlyToolError(alertsErr) + "）。"
	} else if ad, ok := alertsRes.Data.(AlertsData); ok {
		alertCount = len(ad.Alerts)
		if alertCount > 0 {
			alertsSummary = fmt.Sprintf("告警：工具数据范围内有 %d 条告警。", alertCount)
		} else {
			alertsSummary = "告警：工具数据范围内未查询到告警记录。"
		}
	} else {
		alertsOK = false
		alertsSummary = "数据不足，无法确认告警：工具未返回可解析的数据。"
	}
	conclusion = append(conclusion, alertsSummary)

	anyMetricAvailable := false
	allMetricsAvailable := len(metricCalls) > 0
	missingMetrics := []string{}
	latestMetricSummaries := []string{}
	for _, mc := range metricCalls {
		if mc.err != nil {
			allMetricsAvailable = false
			missingMetrics = append(missingMetrics, mc.title)
			continue
		}
		if mc.available {
			anyMetricAvailable = true
			latestMetricSummaries = append(latestMetricSummaries, mc.lastVals...)
		} else {
			allMetricsAvailable = false
			missingMetrics = append(missingMetrics, mc.title)
		}
	}
	if anyMetricAvailable {
		conclusion = append(conclusion, "指标最新观测："+strings.Join(latestMetricSummaries, "；")+"。")
	}
	if len(missingMetrics) > 0 {
		conclusion = append(conclusion, "数据不足，无法确认以下指标："+strings.Join(missingMetrics, "、")+"。")
	}
	if !anyMetricAvailable && len(metricCalls) > 0 && len(missingMetrics) == len(metricCalls) {
		// already stated missing
	}

	if changesErr != nil {
		conclusion = append(conclusion, "数据不足，无法确认近期变更（"+friendlyToolError(changesErr)+"）。")
	} else if changesOK {
		if len(changes.Changes) > 0 {
			conclusion = append(conclusion, fmt.Sprintf("近期变更：查询到 %d 条相关记录。", len(changes.Changes)))
		} else {
			conclusion = append(conclusion, "近期变更：未查询到相关记录。")
		}
	}
	if hostOK && allMetricsAvailable && anyMetricAvailable && alertsOK && changesOK {
		conclusion = append(conclusion, "基于已返回的只读工具数据未发现明显异常线索；仍需结合只读检查确认。")
	}
	// Contextual data-driven notes (only from returned values).
	if hostOK {
		notes := []string{}
		if hostInfo.CPUPercent != nil && *hostInfo.CPUPercent >= 85 {
			notes = append(notes, fmt.Sprintf("CPU 最新 %.1f%% 偏高（≥85%%）", *hostInfo.CPUPercent))
		}
		if hostInfo.MemoryPercent != nil && *hostInfo.MemoryPercent >= 85 {
			notes = append(notes, fmt.Sprintf("内存最新 %.1f%% 偏高（≥85%%）", *hostInfo.MemoryPercent))
		}
		if hostInfo.DiskPercent != nil && *hostInfo.DiskPercent >= 85 {
			notes = append(notes, fmt.Sprintf("磁盘最新 %.1f%% 偏高（≥85%%）", *hostInfo.DiskPercent))
		}
		if hostInfo.Load1 != nil && hostInfo.CPUCores > 0 && *hostInfo.Load1 > float64(hostInfo.CPUCores) {
			notes = append(notes, fmt.Sprintf("1 分钟负载 %.2f 高于 CPU 核数 %d", *hostInfo.Load1, hostInfo.CPUCores))
		}
		if len(notes) > 0 {
			conclusion = append(conclusion, "指标提示："+strings.Join(notes, "；")+"。")
		}
		if hostInfo.Status != "online" {
			conclusion = append(conclusion, fmt.Sprintf("主机状态不是 online（当前 %s），请只读核对 Agent 心跳与最近采集时间。", hostInfo.Status))
		}
	}
	for _, line := range conclusion {
		body.WriteString("- ")
		body.WriteString(line)
		body.WriteString("\n")
	}

	// ---- 主机与最新指标
	body.WriteString("\n## 主机概览\n")
	if hostOK {
		ips := strings.Join(hostInfo.IPList, ", ")
		if ips == "" {
			ips = "无"
		}
		fmt.Fprintf(&body, "- 主机：%s（%s），状态 %s，环境 %s，分组 %s，角色 %s，OS %s，IP %s %s\n",
			hostInfo.Name, hostInfo.ID, hostInfo.Status, defaultIfEmpty(hostInfo.Env, "未知"),
			defaultIfEmpty(hostInfo.Group, "未分组"), defaultIfEmpty(hostInfo.Role, "未设置"),
			defaultIfEmpty(hostInfo.OS, "未知"), ips, refsText(hostRefs))
		fmt.Fprintf(&body, "- 最新指标：CPU %s，内存 %s，磁盘 %s，1 分钟负载 %s，网络接收 %s，网络发送 %s\n",
			formatOptFloat(hostInfo.CPUPercent, "%"), formatOptFloat(hostInfo.MemoryPercent, "%"),
			formatOptFloat(hostInfo.DiskPercent, "%"), formatOptFloat(hostInfo.Load1, ""),
			formatOptFloat(hostInfo.NetRxBps, "B/s"), formatOptFloat(hostInfo.NetTxBps, "B/s"))
		if hostInfo.SampledAt != nil {
			fmt.Fprintf(&body, "- 指标采样时间：%s\n", formatLocalTime(*hostInfo.SampledAt))
		}
		if hostInfo.LastSeenAt != nil {
			fmt.Fprintf(&body, "- 最近心跳/在线时间：%s\n", formatLocalTime(*hostInfo.LastSeenAt))
		}
	} else {
		fmt.Fprintf(&body, "- 数据不足，无法确认主机 %s 的基础信息：%s。\n", matched.Name, friendlyToolError(hostErr))
	}

	// ---- 告警
	body.WriteString("\n## 告警\n")
	alertSection, _, _, _ := formatAlertsSection(alertsRes, alertsErr, alertRefs)
	body.WriteString(alertSection)

	// ---- 指标观测
	body.WriteString("\n## 指标观测\n")
	for _, mc := range metricCalls {
		if mc.err != nil {
			fmt.Fprintf(&body, "- 数据不足，无法确认 %s（%s）：%s。\n", mc.title, mc.key, friendlyToolError(mc.err))
			continue
		}
		md, ok := mc.res.Data.(MetricsData)
		if !ok {
			fmt.Fprintf(&body, "- 数据不足，无法确认 %s（%s）：工具未返回可解析的数据。\n", mc.title, mc.key)
			continue
		}
		lines := 0
		for _, r := range md.Results {
			if !r.DataAvailable || len(r.Series) == 0 {
				fmt.Fprintf(&body, "- 数据不足，无法确认 %s（%s）：未返回数据点。\n", mc.title, mc.key)
				lines++
				continue
			}
			for _, s := range r.Series {
				lastTime := ""
				if len(s.Points) > 0 {
					lastPt := s.Points[len(s.Points)-1]
					lastTime = "，末点时间 " + formatLocalTime(time.Unix(int64(lastPt[0]), 0).UTC())
				}
				fmt.Fprintf(&body, "- %s%s：最新 %s，最小 %s，最大 %s，平均 %s，共 %d 个采样点%s %s\n",
					mc.title, metricSeriesLabel(s.Labels), formatMetricValue(s.Last, mc.unit),
					formatMetricValue(s.Min, mc.unit), formatMetricValue(s.Max, mc.unit),
					formatMetricValue(s.Avg, mc.unit), s.Count, lastTime, refsText(mc.refs))
				lines++
			}
		}
		if lines == 0 {
			fmt.Fprintf(&body, "- 数据不足，无法确认 %s（%s）：未返回数据点。\n", mc.title, mc.key)
		}
	}

	// ---- 近期变更
	body.WriteString("\n## 近期变更\n")
	if changesErr != nil {
		fmt.Fprintf(&body, "- 数据不足，无法确认近期变更：%s。\n", friendlyToolError(changesErr))
	} else if len(changes.Changes) == 0 {
		body.WriteString("- 未查询到近期相关变更记录（仅代表当前工具数据范围内无记录）。\n")
	} else {
		for i, ch := range changes.Changes {
			ref := refText(changeRefs, i)
			if ref == "" && len(changeRefs) > 0 {
				ref = refsText(changeRefs)
			}
			target := ch.TargetType
			if ch.TargetID != "" {
				target += ":" + ch.TargetID
			}
			fmt.Fprintf(&body, "- %s %s 目标 %s 执行人 %s 结果 %s %s\n",
				formatLocalTime(ch.TS), ch.Action, defaultIfEmpty(target, "无"), defaultIfEmpty(ch.ActorName, "未知"),
				defaultIfEmpty(ch.Result, "未知"), ref)
		}
	}

	// ---- 建议只读检查
	body.WriteString("\n## 建议的只读检查\n")
	body.WriteString("- 在主机详情页核对 CPU/内存/磁盘趋势与最近采样时间（只读）。\n")
	body.WriteString("- 核对未恢复告警的触发规则、持续时间和相关指标（只读）。\n")
	body.WriteString("- 如具备权限，查看相关服务状态、容器与日志以佐证（只读）。\n")
	body.WriteString("- 在审计时间线核对近期变更记录（只读）。\n")
	if !hostOK {
		body.WriteString("- 先确认主机是否在当前账号可见范围、是否在线以及读取权限（只读）。\n")
	}
	if anyMetricError(metricCalls) {
		body.WriteString("- 指标后端返回错误时，先核对 VictoriaMetrics 可用性与采集状态（只读）。\n")
	}
	for _, mc := range metricCalls {
		if mc.err != nil || !mc.available {
			continue
		}
		if md, ok := mc.res.Data.(MetricsData); ok {
			for _, r := range md.Results {
				for _, s := range r.Series {
					if mc.key == "disk_percent" && s.Last >= 85 {
						body.WriteString("- 磁盘使用率偏高，建议只读核对具体挂载点用量。\n")
					}
				}
			}
		}
	}

	citations := collector.List()
	body.WriteString("\n")
	body.WriteString(buildCitationsSection(citations))
	return LocalAnswer{Content: prefix + body.String(), Citations: citations}
}

func anyMetricError(calls []metricCall) bool {
	for i := range calls {
		if calls[i].err != nil {
			return true
		}
	}
	return false
}
