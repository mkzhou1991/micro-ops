package ai

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/mkzhou1991/micro-ops/internal/auth"
	"github.com/mkzhou1991/micro-ops/internal/metrics"
)

func TestRegistryClosedReadOnlySet(t *testing.T) {
	reg := NewRegistry(nil)
	names := reg.Names()
	if len(names) != 12 {
		t.Fatalf("expected exactly 12 tools, got %d: %v", len(names), names)
	}
	if len(ClosedToolNames) != 12 {
		t.Fatalf("closed tool list must have 12 entries")
	}
	want := map[string]bool{}
	for _, n := range ClosedToolNames {
		want[n] = true
	}
	seen := map[string]bool{}
	for _, n := range names {
		if !want[n] {
			t.Fatalf("tool %q is outside the closed allowlist", n)
		}
		if seen[n] {
			t.Fatalf("duplicate tool %q", n)
		}
		seen[n] = true
	}
	for _, n := range ClosedToolNames {
		if !seen[n] {
			t.Fatalf("missing required tool %q", n)
		}
	}
	allowedPerms := map[string]bool{
		auth.PermHostsRead: true, auth.PermMetricsRead: true, auth.PermAlertsRead: true,
		auth.PermProbesRead: true, auth.PermAuditRead: true, auth.PermServiceRead: true,
		auth.PermLogsRead: true, auth.PermContainerRead: true, auth.PermActionsRead: true,
		auth.PermBackupRead: true, auth.PermAIUse: true,
	}
	forbiddenNameParts := []string{"write", "execute", "exec", "restart", "shell", "terminal", "kill", "acl", "threat", "delete", "create", "update", "apply", "action", "runbook"}
	for _, info := range reg.List() {
		if !info.ReadOnly {
			t.Fatalf("%s must be read-only", info.Name)
		}
		okPrefix := false
		for _, pre := range []string{"get_", "query_", "list_", "search_"} {
			if strings.HasPrefix(info.Name, pre) {
				okPrefix = true
			}
		}
		if !okPrefix {
			t.Fatalf("%s does not use a read-only verb prefix", info.Name)
		}
		lower := strings.ToLower(info.Name)
		for _, bad := range forbiddenNameParts {
			if strings.Contains(lower, bad) {
				t.Fatalf("tool name %q contains write/action semantics %q", info.Name, bad)
			}
		}
		if !allowedPerms[info.Permission] {
			t.Fatalf("%s has unexpected permission %q", info.Name, info.Permission)
		}
		if info.Schema == nil || info.Schema["additionalProperties"] != false {
			t.Fatalf("%s schema must disable additionalProperties", info.Name)
		}
	}
}

func TestRBACAndScopeMatrix(t *testing.T) {
	reg := NewRegistry(nil)
	viewer := testPrincipal("viewer")
	operator := testPrincipal("operator")
	admin := testPrincipal("admin")

	viewerNames := map[string]bool{}
	for _, info := range reg.ToolsFor(viewer) {
		viewerNames[info.Name] = true
	}
	if len(viewerNames) != 8 {
		t.Fatalf("viewer should have 8 tools, got %d: %v", len(viewerNames), viewerNames)
	}
	for _, allowed := range []string{"get_host", "query_metrics", "query_alerts", "query_probes", "get_recent_changes", "list_jobs", "get_backup_status", "search_knowledge"} {
		if !viewerNames[allowed] {
			t.Fatalf("viewer should be allowed %s", allowed)
		}
	}
	for _, denied := range []string{"list_services", "get_service_logs", "list_containers", "get_container_logs"} {
		if viewerNames[denied] {
			t.Fatalf("viewer must not have %s (missing logs/services/containers read)", denied)
		}
	}
	if len(reg.ToolsFor(operator)) != 12 {
		t.Fatalf("operator should have all 12 tools")
	}
	if len(reg.ToolsFor(admin)) != 12 {
		t.Fatalf("admin should have all 12 tools")
	}
	if _, err := reg.Execute(context.Background(), viewer, "list_services", map[string]any{"host_id": "h_any"}); err == nil {
		t.Fatalf("viewer list_services should be forbidden")
	} else {
		var te *ToolError
		if !errors.As(err, &te) || te.Code != "forbidden" {
			t.Fatalf("expected forbidden ToolError, got %v", err)
		}
	}
	if _, err := reg.Execute(context.Background(), viewer, "definitely_not_a_tool", map[string]any{}); err == nil {
		t.Fatalf("unknown tool should be rejected")
	} else {
		var te *ToolError
		if !errors.As(err, &te) || te.Code != "unknown_tool" {
			t.Fatalf("expected unknown_tool, got %v", err)
		}
	}
	// Validation happens before any DB access.
	if _, err := reg.Execute(context.Background(), operator, "get_service_logs", map[string]any{"host_id": "h_1", "unit": "bad unit; rm"}); err == nil {
		t.Fatalf("invalid unit should be rejected by schema before handler")
	} else {
		var te *ToolError
		if !errors.As(err, &te) || te.Code != "validation_failed" {
			t.Fatalf("expected validation_failed, got %v", err)
		}
	}

	// Scope helper behavior.
	scoped := scopedPrincipal("operator", "grp_a")
	if !ScopeAllowsGroup(scoped, "grp_a") {
		t.Fatalf("scoped principal should allow its group")
	}
	if ScopeAllowsGroup(scoped, "grp_b") || ScopeAllowsGroup(scoped, "") {
		t.Fatalf("scoped principal must not allow other/empty groups")
	}
	if !ScopeAllowsGroup(admin, "") || !ScopeAllowsGroup(admin, "anything") {
		t.Fatalf("global principal should allow all groups")
	}
	emptyScope := &auth.Principal{UserID: "u", Role: "operator", Permissions: auth.PermissionSet("operator")}
	if ScopeAllowsGroup(emptyScope, "") || ScopeAllowsGroup(emptyScope, "grp_a") {
		t.Fatalf("unscoped non-admin must not be treated as global")
	}
	args := []any{}
	clause := appendScopeClause(scoped, "h", &args)
	if clause != " AND h.group_id = ANY($1)" || len(args) != 1 {
		t.Fatalf("unexpected scope clause: %q args=%v", clause, args)
	}
	args = []any{}
	if c := appendScopeClause(admin, "h", &args); c != "" || len(args) != 0 {
		t.Fatalf("global scope should add no clause")
	}
}

func TestSchemaValidation(t *testing.T) {
	reg := NewRegistry(nil)
	getHost := findToolSchema(reg, "get_host")
	metricsSchema := findToolSchema(reg, "query_metrics")
	logsSchema := findToolSchema(reg, "get_service_logs")
	containerSchema := findToolSchema(reg, "get_container_logs")
	knowledgeSchema := findToolSchema(reg, "search_knowledge")

	if err := validateArgs(getHost, map[string]any{"host_id": "h_1", "unknown": true}); err == nil {
		t.Fatalf("unknown parameter must be rejected")
	}
	if err := validateArgs(getHost, map[string]any{"host_id": 42}); err == nil {
		t.Fatalf("wrong parameter type must be rejected")
	}
	if err := validateArgs(getHost, map[string]any{"host_id": "h_1\"} or {1"}); err == nil {
		t.Fatalf("host_id pattern must be enforced")
	}
	tooMany := make([]string, 11)
	for i := range tooMany {
		tooMany[i] = "h_" + strings.Repeat("a", i+1)
	}
	if err := validateArgs(metricsSchema, map[string]any{"host_ids": tooMany, "metric": "cpu_percent"}); err == nil {
		t.Fatalf("host_ids >10 must be rejected")
	}
	if err := validateArgs(metricsSchema, map[string]any{"host_ids": []string{"h_1"}, "metric": "not_in_catalog"}); err == nil {
		t.Fatalf("unknown metric key must be rejected")
	}
	if err := validateArgs(metricsSchema, map[string]any{"host_ids": []string{"h_1"}, "metric": "cpu_percent", "step": 0}); err == nil {
		t.Fatalf("step=0 must be rejected")
	}
	if err := validateArgs(logsSchema, map[string]any{"host_id": "h_1", "unit": "nginx.service", "lines": 201}); err == nil {
		t.Fatalf("lines >200 must be rejected")
	}
	if err := validateArgs(logsSchema, map[string]any{"host_id": "h_1", "unit": "nginx.service", "lines": 1.5}); err == nil {
		t.Fatalf("non-integer lines must be rejected")
	}
	if err := validateArgs(containerSchema, map[string]any{"host_id": "h_1", "container": "ABCDEF012345"}); err == nil {
		t.Fatalf("uppercase container id must be rejected")
	}
	if err := validateArgs(containerSchema, map[string]any{"host_id": "h_1", "container": "abc123"}); err == nil {
		t.Fatalf("short container id must be rejected")
	}
	if err := validateArgs(knowledgeSchema, map[string]any{"query": ""}); err == nil {
		t.Fatalf("empty query must be rejected")
	}
	if err := validateArgs(knowledgeSchema, map[string]any{"query": strings.Repeat("x", 201)}); err == nil {
		t.Fatalf("query >200 must be rejected")
	}
	if err := validateArgs(knowledgeSchema, map[string]any{"query": "备份", "top_k": 9}); err == nil {
		t.Fatalf("top_k >8 must be rejected")
	}
	if err := validateArgs(metricsSchema, map[string]any{"host_ids": []string{"h_1"}, "metric": "cpu_percent", "from": "2026-01-01T00:00:00Z", "to": 1767225600, "step": 30}); err != nil {
		t.Fatalf("valid args rejected: %v", err)
	}
	if err := validateArgs(logsSchema, map[string]any{"host_id": "h_1", "unit": "nginx.service", "lines": 100}); err != nil {
		t.Fatalf("valid log args rejected: %v", err)
	}
}

func TestToolsJSONFromRegistry(t *testing.T) {
	reg := NewRegistry(nil)
	viewerTools := reg.ToolsJSON(testPrincipal("viewer"))
	if len(viewerTools) != 8 {
		t.Fatalf("viewer ToolsJSON should contain 8 tools, got %d", len(viewerTools))
	}
	seen := map[string]bool{}
	for _, tool := range viewerTools {
		if tool.Type != "function" || tool.Function.Name == "" || tool.Function.Parameters == nil {
			t.Fatalf("invalid OpenAI tool definition: %+v", tool)
		}
		if tool.Function.Name == "list_services" || tool.Function.Name == "get_service_logs" {
			t.Fatalf("viewer ToolsJSON must not expose privileged tools")
		}
		seen[tool.Function.Name] = true
	}
	if !seen["get_host"] || !seen["search_knowledge"] {
		t.Fatalf("viewer ToolsJSON missing expected tools: %v", seen)
	}
}

func TestBuildPromQL(t *testing.T) {
	q, err := buildPromQL("cpu_percent", "h_0123abcd")
	if err != nil {
		t.Fatal(err)
	}
	if q != `micromgr_cpu_usage_percent{host_id="h_0123abcd"}` {
		t.Fatalf("unexpected cpu query: %s", q)
	}
	q, err = buildPromQL("disk_percent", "h_1")
	if err != nil {
		t.Fatal(err)
	}
	if q != `micromgr_filesystem_used_percent{host_id="h_1"}` {
		t.Fatalf("disk query must preserve multiple series without sum: %s", q)
	}
	q, err = buildPromQL("inode_percent", "h_1")
	if err != nil {
		t.Fatal(err)
	}
	if q != `micromgr_filesystem_inode_used_percent{host_id="h_1"}` {
		t.Fatalf("inode query must preserve series: %s", q)
	}
	q, err = buildPromQL("net_rx_bps", "h_1")
	if err != nil {
		t.Fatal(err)
	}
	if q != `sum(micromgr_network_receive_bytes_per_second{host_id="h_1"})` {
		t.Fatalf("net query must use sum template: %s", q)
	}
	if _, err := buildPromQL("cpu_percent", `h_1"}`); err == nil {
		t.Fatalf("unsafe host_id must be rejected before PromQL construction")
	}
	if _, err := buildPromQL("not_a_metric", "h_1"); err == nil {
		t.Fatalf("unknown metric must be rejected")
	}
	// Every catalog key must be queryable.
	for _, d := range metrics.Catalog {
		if _, err := buildPromQL(d.Key, "h_1"); err != nil {
			t.Fatalf("catalog metric %s failed: %v", d.Key, err)
		}
	}
}

func TestTimeParsingStepAndSampling(t *testing.T) {
	if tm, ok, err := parseTimeValue("2026-01-02T03:04:05Z"); err != nil || !ok || tm.UTC().Format(time.RFC3339) != "2026-01-02T03:04:05Z" {
		t.Fatalf("RFC3339 parse failed: %v %v %v", tm, ok, err)
	}
	if tm, ok, err := parseTimeValue(float64(1767225600)); err != nil || !ok || tm.Unix() != 1767225600 {
		t.Fatalf("unix seconds parse failed: %v %v %v", tm, ok, err)
	}
	if _, _, err := parseTimeValue("not-a-time"); err == nil {
		t.Fatalf("invalid time should fail")
	}
	if _, _, _, _, terr := timeRangeArgs(map[string]any{"from": "2026-01-02T00:00:00Z", "to": "2026-01-01T00:00:00Z"}); terr == nil {
		t.Fatalf("from after to must fail")
	}
	for _, tc := range []struct {
		raw  any
		want time.Duration
	}{
		{"60s", time.Minute},
		{"5m", 5 * time.Minute},
		{float64(30), 30 * time.Second},
		{"120", 2 * time.Minute},
	} {
		d, ok, terr := parseStepArg(map[string]any{"step": tc.raw})
		if terr != nil || !ok || d != tc.want {
			t.Fatalf("parseStepArg(%v)=%v,%v,%v want %v", tc.raw, d, ok, terr, tc.want)
		}
	}
	if _, _, terr := parseStepArg(map[string]any{"step": "0s"}); terr == nil {
		t.Fatalf("zero step must fail")
	}
	if d := defaultMetricStep(time.Hour); d < 15*time.Second || d > 5*time.Minute {
		t.Fatalf("default step out of range: %v", d)
	}
}

func TestLocalRedactionAndHelpers(t *testing.T) {
	raw := `password=hunter2 token: abc123 Bearer eyJhbGciOi.xyz sk-1234567890 ` +
		`{"api_key":"secret-value","normal":"ok"} https://user:pass@example.com/x ` +
		`-----BEGIN RSA PRIVATE KEY-----MIIE-----END RSA PRIVATE KEY-----`
	red := RedactSecrets(raw)
	for _, leak := range []string{"hunter2", "abc123", "eyJhbGciOi.xyz", "sk-1234567890", "secret-value", "user:pass", "MIIE"} {
		if strings.Contains(red, leak) {
			t.Fatalf("secret %q leaked in %q", leak, red)
		}
	}
	if !strings.Contains(red, `"normal":"ok"`) {
		t.Fatalf("non-sensitive content should be preserved: %q", red)
	}
	if got := RedactValue("key is ABCDEF and other", "ABCDEF"); strings.Contains(got, "ABCDEF") {
		t.Fatalf("known secret value not redacted: %q", got)
	}
	s := strings.Repeat("中", 100)
	cut, truncated := truncateUTF8Bytes(s, 10)
	if !truncated || len(cut) > 10 || !utf8.ValidString(cut) {
		t.Fatalf("UTF-8 truncation invalid: len=%d valid=%v", len(cut), utf8.ValidString(cut))
	}
	if got := escapeLikePattern(`50%_a\b`); got != `50\%\_a\\b` {
		t.Fatalf("LIKE escaping wrong: %q", got)
	}
	snippet := knowledgeSnippet(strings.Repeat("甲", 400)+"目标词"+strings.Repeat("乙", 600), "目标词", 800)
	if len([]rune(snippet)) > 800 || !strings.Contains(snippet, "目标词") {
		t.Fatalf("knowledge snippet invalid: runes=%d", len([]rune(snippet)))
	}
	chunks := splitKnowledgeChunks(strings.Repeat("字", 1100), 500, 80)
	if len(chunks) < 2 || len([]rune(chunks[0])) != 500 {
		t.Fatalf("chunking wrong: %d chunks, first runes=%d", len(chunks), len([]rune(chunks[0])))
	}
	if len(chunks) != 3 {
		t.Fatalf("expected 3 chunks for 1100 runes with 500/80, got %d", len(chunks))
	}
	// overlap is 80 runes (420..500 of the previous chunk)
	firstTail := string([]rune(chunks[0])[420:])
	secondHead := string([]rune(chunks[1])[:80])
	if firstTail != secondHead {
		t.Fatalf("chunk overlap mismatch")
	}
}

func TestMatchHost(t *testing.T) {
	hosts := []LocalHost{
		{ID: "h1", Name: "web-01", DisplayName: "Web One", IPs: []string{"10.0.0.5"}},
		{ID: "h2", Name: "db", DisplayName: "数据库主节点", IPs: []string{"10.0.0.10", "fd00::1"}},
	}
	if h := MatchHost("web-01 的 CPU 高吗", hosts); h == nil || h.ID != "h1" {
		t.Fatalf("expected web-01 match, got %+v", h)
	}
	if h := MatchHost("web one 怎么样", hosts); h == nil || h.ID != "h1" {
		t.Fatalf("expected display name match, got %+v", h)
	}
	if h := MatchHost("看看 10.0.0.5:9100 吧", hosts); h == nil || h.ID != "h1" {
		t.Fatalf("expected IP match, got %+v", h)
	}
	if h := MatchHost("10.0.0.5 与 db 谁慢", hosts); h == nil || h.ID != "h1" {
		t.Fatalf("IP match should outrank short name: %+v", h)
	}
	if h := MatchHost("10.0.0.10 有问题", hosts); h == nil || h.ID != "h2" {
		t.Fatalf("expected exact IP match, got %+v", h)
	}
	if h := MatchHost("10.0.0.100 有问题", hosts); h != nil {
		t.Fatalf("partial IP 10.0.0.100 must not match 10.0.0.10: %+v", h)
	}
	if h := MatchHost("please check db now", hosts); h == nil || h.ID != "h2" {
		t.Fatalf("short name with token boundary should match, got %+v", h)
	}
	if h := MatchHost("adblock 规则", hosts); h != nil {
		t.Fatalf("short name inside another word must not match: %+v", h)
	}
	if h := MatchHost("你好", hosts); h != nil {
		t.Fatalf("greeting should not match host")
	}
	if h := MatchHost("看看 数据库主节点 的磁盘", hosts); h == nil || h.ID != "h2" {
		t.Fatalf("expected Chinese display name match, got %+v", h)
	}
}

func TestToolFunctionsWithValidationErrors(t *testing.T) {
	reg := NewRegistry(nil)
	// Handler-level validation that does not require DB.
	if _, _, terr := parseStepArg(map[string]any{"step": "5x"}); terr == nil {
		t.Fatalf("invalid step string should fail")
	}
	if _, err := reg.Execute(context.Background(), testPrincipal("operator"), "get_host", map[string]any{}); err == nil {
		t.Fatalf("get_host without host_id/host_name should fail validation")
	} else {
		var te *ToolError
		if !errors.As(err, &te) || te.Code != "validation_failed" {
			t.Fatalf("expected validation_failed, got %v", err)
		}
	}
	if _, err := reg.Execute(context.Background(), testPrincipal("operator"), "get_service_logs", map[string]any{"host_id": "h_1", "unit": "nginx.service", "lines": 0}); err == nil {
		t.Fatalf("lines=0 must be rejected")
	}
	// local rules query_alerts alert-only empty result on fake data is tested elsewhere.
}
