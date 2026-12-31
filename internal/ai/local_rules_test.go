package ai

import (
	"context"
	"strings"
	"testing"
	"time"
)

func floatPtr(v float64) *float64 { return &v }

type fakeToolCall struct {
	name string
	args map[string]any
}

type localFixture struct {
	calls         []fakeToolCall
	host          HostInfo
	alerts        []AlertItem
	metricSeries  map[string][]MetricSeries
	metricErr     map[string]*ToolError
	changes       []ChangeItem
	alertErr      *ToolError
	metricsDataOK bool
}

func (f *localFixture) invoker() ToolInvoker {
	return fakeInvokerFunc(func(ctx context.Context, name string, args map[string]any) (ToolResult, error) {
		f.calls = append(f.calls, fakeToolCall{name: name, args: args})
		switch name {
		case "get_host":
			c := newCitation("host", f.host.ID, "主机 "+f.host.Name, f.host.Name, f.host.ID)
			return ToolResult{Data: f.host, Citations: []Citation{c}, Summary: "ok", ResultCount: 1, HostID: f.host.ID}, nil
		case "query_alerts":
			if f.alertErr != nil {
				return ToolResult{}, f.alertErr
			}
			cs := make([]Citation, 0, len(f.alerts))
			for _, a := range f.alerts {
				cs = append(cs, newCitation("alert", a.ID, a.RuleName, a.RuleName, a.HostID))
			}
			return ToolResult{Data: AlertsData{Alerts: f.alerts, Count: len(f.alerts), Limit: 10}, Citations: cs, Summary: "alerts", ResultCount: len(f.alerts)}, nil
		case "query_metrics":
			metric, _ := args["metric"].(string)
			if te := f.metricErr[metric]; te != nil {
				return ToolResult{}, te
			}
			title := metric
			unit := "%"
			switch metric {
			case "cpu_percent":
				title, unit = "CPU 使用率", "%"
			case "memory_percent":
				title, unit = "内存使用率", "%"
			case "disk_percent":
				title, unit = "磁盘使用率", "%"
			case "load1":
				title, unit = "1 分钟负载", ""
			}
			series := f.metricSeries[metric]
			res := HostMetricResult{
				HostID: f.host.ID, HostName: f.host.Name, Metric: metric, Title: title, Unit: unit,
				Series: series, DataAvailable: len(series) > 0,
			}
			var cs []Citation
			if len(series) > 0 {
				cs = append(cs, Citation{Type: "metric", ID: f.host.ID + ":" + metric, Title: title, Label: title, HostID: f.host.ID, Metric: metric})
			}
			return ToolResult{
				Data: MetricsData{Results: []HostMetricResult{res}}, Citations: cs,
				Summary: "metrics", ResultCount: len(series), HostID: f.host.ID,
			}, nil
		case "get_recent_changes":
			cs := make([]Citation, 0, len(f.changes))
			for _, ch := range f.changes {
				cs = append(cs, Citation{Type: "audit", ID: "1", Title: ch.Action, Label: ch.Action, HostID: ch.HostID})
			}
			return ToolResult{Data: ChangesData{Changes: f.changes, Count: len(f.changes)}, Citations: cs, Summary: "changes", ResultCount: len(f.changes)}, nil
		}
		return ToolResult{}, &ToolError{Code: "unknown_tool", Message: "unexpected"}
	})
}

func testHost() HostInfo {
	now := time.Now().UTC()
	return HostInfo{
		ID: "h_web01", Name: "web-01", DisplayName: "Web 01", Status: "online",
		GroupID: "grp_prod", GroupName: "生产应用", Group: "生产应用", Role: "app", Env: "prod", OS: "linux",
		IPList: []string{"10.0.0.5"}, IP: "10.0.0.5", CPUCores: 4, MemBytes: 8 << 30,
		CPUPercent: floatPtr(92.5), MemoryPercent: floatPtr(50), DiskPercent: floatPtr(70),
		Load1: floatPtr(1.2), NetRxBps: floatPtr(1024), NetTxBps: floatPtr(2048),
		SampledAt: &now, LastSeenAt: &now,
	}
}

func localHosts() []LocalHost {
	return []LocalHost{{ID: "h_web01", Name: "web-01", DisplayName: "Web 01", IPs: []string{"10.0.0.5"}}}
}

func recordedMetricKeys(calls []fakeToolCall) []string {
	var out []string
	for _, c := range calls {
		if c.name == "query_metrics" {
			if m, ok := c.args["metric"].(string); ok {
				out = append(out, m)
			}
		}
	}
	return out
}

func TestLocalRulesHostCPUStructuredAnswer(t *testing.T) {
	f := &localFixture{
		host: testHost(),
		alerts: []AlertItem{{
			ID: "al_1", RuleID: "rule_cpu", RuleName: "CPU 使用率过高", HostID: "h_web01", Host: "web-01",
			Status: "firing", Severity: "critical", Summary: "CPU 持续高于阈值",
			Value: floatPtr(92.5), Threshold: floatPtr(85), StartedAt: time.Now().UTC().Add(-10 * time.Minute),
		}},
		metricSeries: map[string][]MetricSeries{
			"cpu_percent": {{Min: 10, Max: 95, Avg: 40, Last: 92.5, Count: 3, Points: [][2]float64{{float64(time.Now().Unix()), 92.5}}}},
			"load1":       {{Min: 0.5, Max: 4, Avg: 2, Last: 3.1, Count: 3, Points: [][2]float64{{float64(time.Now().Unix()), 3.1}}}},
		},
		changes: []ChangeItem{{
			TS: time.Now().UTC().Add(-30 * time.Minute), Action: "HOST_MAINTENANCE", TargetType: "host",
			TargetID: "h_web01", HostID: "h_web01", ActorName: "admin", Result: "success", Seq: 11,
		}},
	}
	inv := f.invoker()
	ans := RunLocalRules(context.Background(), "web-01 的 CPU 为什么慢？", localHosts(), inv)
	if !strings.HasPrefix(ans.Content, localRulesPrefix) {
		t.Fatalf("answer must start with local-rules prefix: %s", ans.Content[:minInt(len(ans.Content), 80)])
	}
	for _, want := range []string{
		"本地只读规则诊断（非大模型），仅基于工具数据", "## 结论摘要", "## 告警", "## 指标观测",
		"## 近期变更", "## 建议的只读检查", "## 引用", "CPU 使用率", "92.5%", "critical/firing",
		"HOST_MAINTENANCE", "指标提示",
	} {
		if !strings.Contains(ans.Content, want) {
			t.Fatalf("answer missing %q:\n%s", want, ans.Content)
		}
	}
	if len(f.calls) < 5 {
		t.Fatalf("expected get_host+query_alerts+2 metrics+changes, got %d calls: %+v", len(f.calls), f.calls)
	}
	order := []string{}
	for _, c := range f.calls {
		order = append(order, c.name)
	}
	wantOrder := []string{"get_host", "query_alerts", "query_metrics", "query_metrics", "get_recent_changes"}
	if strings.Join(order, ",") != strings.Join(wantOrder, ",") {
		t.Fatalf("unexpected call order: %v", order)
	}
	if got := recordedMetricKeys(f.calls); strings.Join(got, ",") != "cpu_percent,load1" {
		t.Fatalf("CPU keyword should query cpu_percent,load1; got %v", got)
	}
	// query_alerts must receive host_ids and query_recent_changes limit 10.
	for _, c := range f.calls {
		if c.name == "query_alerts" {
			ids, _ := c.args["host_ids"].([]string)
			if len(ids) != 1 || ids[0] != "h_web01" {
				t.Fatalf("query_alerts host_ids wrong: %v", c.args)
			}
		}
		if c.name == "get_recent_changes" {
			if c.args["limit"] != 10 {
				t.Fatalf("recent changes limit should be 10: %v", c.args)
			}
		}
	}
	if len(ans.Citations) != 5 {
		t.Fatalf("expected 5 citations (host+alert+cpu+load+change), got %d: %+v", len(ans.Citations), ans.Citations)
	}
	for i, c := range ans.Citations {
		if c.Index != i+1 {
			t.Fatalf("citation index not sequential: %+v", ans.Citations)
		}
	}
	for _, ref := range []string{"[1]", "[2]", "[3]", "[4]", "[5]"} {
		if !strings.Contains(ans.Content, ref) {
			t.Fatalf("answer missing citation ref %s", ref)
		}
	}
	if strings.Contains(ans.Content, "内存使用率（") {
		t.Fatalf("CPU keyword path should not query memory unless needed: %s", ans.Content)
	}
}

func TestLocalRulesKeywordMetricSelectionAndDefaults(t *testing.T) {
	t.Run("memory", func(t *testing.T) {
		f := &localFixture{host: testHost(), metricSeries: map[string][]MetricSeries{}}
		RunLocalRules(context.Background(), "web-01 内存够吗", localHosts(), f.invoker())
		if got := recordedMetricKeys(f.calls); strings.Join(got, ",") != "memory_percent" {
			t.Fatalf("memory keyword metrics = %v", got)
		}
	})
	t.Run("disk", func(t *testing.T) {
		f := &localFixture{host: testHost(), metricSeries: map[string][]MetricSeries{}}
		RunLocalRules(context.Background(), "web-01 磁盘空间", localHosts(), f.invoker())
		if got := recordedMetricKeys(f.calls); strings.Join(got, ",") != "disk_percent" {
			t.Fatalf("disk keyword metrics = %v", got)
		}
	})
	t.Run("default", func(t *testing.T) {
		f := &localFixture{host: testHost(), metricSeries: map[string][]MetricSeries{}}
		RunLocalRules(context.Background(), "帮我看下 web-01 现在怎么样", localHosts(), f.invoker())
		if got := recordedMetricKeys(f.calls); strings.Join(got, ",") != "cpu_percent,memory_percent,disk_percent" {
			t.Fatalf("default metrics = %v", got)
		}
	})
	t.Run("ip match", func(t *testing.T) {
		f := &localFixture{host: testHost(), metricSeries: map[string][]MetricSeries{}}
		ans := RunLocalRules(context.Background(), "10.0.0.5 的负载高吗", localHosts(), f.invoker())
		if !strings.Contains(ans.Content, "web-01") {
			t.Fatalf("IP should match host web-01")
		}
		if got := recordedMetricKeys(f.calls); strings.Join(got, ",") != "cpu_percent,load1" {
			t.Fatalf("load keyword metrics = %v", got)
		}
	})
}

func TestLocalRulesDataInsufficientPaths(t *testing.T) {
	t.Run("tool error", func(t *testing.T) {
		f := &localFixture{
			host: testHost(),
			metricErr: map[string]*ToolError{
				"disk_percent": {Code: "vm_unavailable", Message: "VictoriaMetrics 不可用"},
			},
		}
		ans := RunLocalRules(context.Background(), "web-01 磁盘使用率多少", localHosts(), f.invoker())
		for _, want := range []string{"数据不足", "无法确认", "VictoriaMetrics 不可用"} {
			if !strings.Contains(ans.Content, want) {
				t.Fatalf("answer missing %q:\n%s", want, ans.Content)
			}
		}
		if len(ans.Citations) != 1 || ans.Citations[0].Type != "host" {
			t.Fatalf("only host citation expected when metric failed, got %+v", ans.Citations)
		}
		if strings.Contains(ans.Content, "最新 0.0%") || strings.Contains(ans.Content, "最新 12") {
			t.Fatalf("metric error must not fabricate values: %s", ans.Content)
		}
	})
	t.Run("empty metric series", func(t *testing.T) {
		f := &localFixture{host: testHost(), metricSeries: map[string][]MetricSeries{}}
		ans := RunLocalRules(context.Background(), "web-01 CPU 多少", localHosts(), f.invoker())
		if !strings.Contains(ans.Content, "数据不足") || !strings.Contains(ans.Content, "未返回数据点") {
			t.Fatalf("empty metric must answer data insufficient:\n%s", ans.Content)
		}
		if strings.Contains(ans.Content, "CPU 使用率（cpu_percent）：最新") {
			t.Fatalf("empty metric must not fabricate a metric series value")
		}
	})
	t.Run("host tool error", func(t *testing.T) {
		inv := fakeInvokerFunc(func(ctx context.Context, name string, args map[string]any) (ToolResult, error) {
			if name == "query_metrics" {
				return ToolResult{Data: MetricsData{Results: []HostMetricResult{{HostID: "h_web01", Metric: "cpu_percent", Title: "CPU 使用率", Unit: "%", DataAvailable: false}}}}, nil
			}
			return ToolResult{}, &ToolError{Code: "forbidden", Message: "FORBIDDEN: no access"}
		})
		ans := RunLocalRules(context.Background(), "web-01 CPU 如何", localHosts(), inv)
		if !strings.Contains(ans.Content, "数据不足") || !strings.Contains(ans.Content, "FORBIDDEN") {
			t.Fatalf("forbidden errors must surface as data insufficient without raw scope details:\n%s", ans.Content)
		}
	})
}

func TestLocalRulesHostNotMatchedAndGreeting(t *testing.T) {
	calls := 0
	inv := fakeInvokerFunc(func(ctx context.Context, name string, args map[string]any) (ToolResult, error) {
		calls++
		return ToolResult{}, &ToolError{Code: "unknown_tool", Message: "should not be called"}
	})
	t.Run("unknown host", func(t *testing.T) {
		calls = 0
		ans := RunLocalRules(context.Background(), "web-99 的 CPU 高吗", localHosts(), inv)
		if calls != 0 {
			t.Fatalf("no host match should not execute tools, got %d calls", calls)
		}
		if !strings.Contains(ans.Content, "数据不足") || !strings.Contains(ans.Content, "没有匹配的主机名或 IP") {
			t.Fatalf("unknown host answer wrong:\n%s", ans.Content)
		}
		if !strings.Contains(ans.Content, "只读能力") {
			t.Fatalf("unknown host answer should explain capabilities")
		}
		if ans.Citations == nil || len(ans.Citations) != 0 {
			t.Fatalf("citations must be non-nil empty array: %#v", ans.Citations)
		}
	})
	t.Run("greeting", func(t *testing.T) {
		calls = 0
		ans := RunLocalRules(context.Background(), "你好，你能做什么？", localHosts(), inv)
		if calls != 0 {
			t.Fatalf("greeting should not execute tools")
		}
		for _, want := range []string{localRulesPrefix, "只读能力", "不会执行任何写操作", "无法从工具数据中确认"} {
			if !strings.Contains(ans.Content, want) {
				t.Fatalf("greeting answer missing %q:\n%s", want, ans.Content)
			}
		}
	})
}

func TestLocalRulesAlertOnly(t *testing.T) {
	alerts := []AlertItem{
		{ID: "al_1", RuleName: "主机离线", HostID: "h_1", Host: "web-01", Status: "firing", Severity: "critical", Summary: "心跳丢失", StartedAt: time.Now().UTC()},
		{ID: "al_2", RuleName: "磁盘使用率", HostID: "h_2", Host: "db-01", Status: "pending", Severity: "warning", Summary: "磁盘 90%", StartedAt: time.Now().UTC()},
	}
	calls := []fakeToolCall{}
	inv := fakeInvokerFunc(func(ctx context.Context, name string, args map[string]any) (ToolResult, error) {
		calls = append(calls, fakeToolCall{name: name, args: args})
		if name != "query_alerts" {
			return ToolResult{}, &ToolError{Code: "unknown_tool", Message: "unexpected"}
		}
		cs := []Citation{
			newCitation("alert", "al_1", "主机离线", "主机离线", "h_1"),
			newCitation("alert", "al_2", "磁盘使用率", "磁盘使用率", "h_2"),
		}
		return ToolResult{Data: AlertsData{Alerts: alerts, Count: 2, Limit: 20}, Citations: cs, Summary: "2 条告警", ResultCount: 2}, nil
	})
	ans := RunLocalRules(context.Background(), "现在有哪些告警？", nil, inv)
	if len(calls) != 1 || calls[0].name != "query_alerts" {
		t.Fatalf("alert-only path should call only query_alerts, got %+v", calls)
	}
	if calls[0].args["limit"] != 20 {
		t.Fatalf("alert-only query should use limit 20: %v", calls[0].args)
	}
	for _, want := range []string{localRulesPrefix, "告警概览", "主机离线", "磁盘使用率", "[1]", "[2]", "共 2 条"} {
		if !strings.Contains(ans.Content, want) {
			t.Fatalf("alert answer missing %q:\n%s", want, ans.Content)
		}
	}
	if len(ans.Citations) != 2 || ans.Citations[0].Index != 1 || ans.Citations[1].Index != 2 {
		t.Fatalf("alert citations wrong: %+v", ans.Citations)
	}
}

func TestLocalRulesAlertEmptyAndAborted(t *testing.T) {
	t.Run("empty alerts", func(t *testing.T) {
		inv := fakeInvokerFunc(func(ctx context.Context, name string, args map[string]any) (ToolResult, error) {
			return ToolResult{Data: AlertsData{Alerts: []AlertItem{}}}, nil
		})
		ans := RunLocalRules(context.Background(), "有什么告警", nil, inv)
		if !strings.Contains(ans.Content, "告警概览") || !strings.Contains(ans.Content, "未查询到告警记录") {
			t.Fatalf("empty alerts answer wrong:\n%s", ans.Content)
		}
		if !strings.Contains(ans.Content, "数据不足") {
			t.Fatalf("empty alert data should explicitly state data insufficient:\n%s", ans.Content)
		}
	})
	t.Run("canceled context", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		calls := 0
		inv := fakeInvokerFunc(func(ctx context.Context, name string, args map[string]any) (ToolResult, error) {
			calls++
			return ToolResult{}, nil
		})
		ans := RunLocalRules(ctx, "web-01 CPU", localHosts(), inv)
		if calls != 0 {
			t.Fatalf("canceled local rules must not execute tools")
		}
		if !strings.HasPrefix(ans.Content, localRulesPrefix) {
			t.Fatalf("canceled partial answer should keep local prefix, got %q", ans.Content)
		}
	})
}
