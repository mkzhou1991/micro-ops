package iam

import (
	"bytes"
	"encoding/csv"
	"encoding/json"
	"net/http"
	"net/url"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/mkzhou1991/micro-ops/internal/auth"
)

func TestSanitizeCSVCell(t *testing.T) {
	cases := map[string]string{
		"=cmd|' /C calc'!A0": "'=cmd|' /C calc'!A0",
		"+SUM(A1:A2)":        "'+SUM(A1:A2)",
		"-2+3":               "'-2+3",
		"@SUM(1,2)":          "'@SUM(1,2)",
		"normal":             "normal",
		"":                   "",
		"1+1":                "1+1",
		"中文=1":               "中文=1",
		" =not-leading":      " =not-leading",
	}
	for input, want := range cases {
		if got := sanitizeCSVCell(input); got != want {
			t.Errorf("sanitizeCSVCell(%q) = %q, want %q", input, got, want)
		}
	}
}

func TestRenderAuditCSV(t *testing.T) {
	ts := time.Date(2026, 2, 3, 4, 5, 6, 123456000, time.UTC)
	events := []auditEventDTO{
		{
			Seq: 1, TS: ts, ActorName: "=cmd()", ActorType: "user", SourceIP: "+1.2.3.4",
			Action: "-danger", TargetType: "@target", TargetID: "id,with,comma",
			HostID: "h1", Result: "success", ResultCode: "ok", JobID: "j1", Hash: "hash1",
		},
		{
			Seq: 2, TS: ts, ActorName: "normal", ActorType: "user", SourceIP: "127.0.0.1",
			Action: "HOST_UPDATED", TargetType: "host", TargetID: "h1",
			HostID: "h1", Result: "failure", ResultCode: "x", Hash: "hash2",
		},
	}
	var buf bytes.Buffer
	if err := renderAuditCSV(&buf, events); err != nil {
		t.Fatalf("renderAuditCSV returned error: %v", err)
	}
	reader := csv.NewReader(&buf)
	records, err := reader.ReadAll()
	if err != nil {
		t.Fatalf("rendered CSV cannot be parsed: %v", err)
	}
	if len(records) != 3 {
		t.Fatalf("CSV rows = %d, want 3 (header + 2 events)", len(records))
	}
	wantHeader := []string{
		"seq", "ts", "actor_name", "actor_type", "source_ip", "action",
		"target_type", "target_id", "host_id", "result", "result_code", "job_id", "hash",
	}
	if !reflect.DeepEqual(records[0], wantHeader) {
		t.Fatalf("CSV header = %#v, want %#v", records[0], wantHeader)
	}
	first := records[1]
	if len(first) != len(wantHeader) {
		t.Fatalf("first record has %d columns, want %d", len(first), len(wantHeader))
	}
	wantFirst := []string{
		"1", ts.Format(time.RFC3339Nano), "'=cmd()", "user", "'+1.2.3.4", "'-danger",
		"'@target", "id,with,comma", "h1", "success", "ok", "j1", "hash1",
	}
	if !reflect.DeepEqual(first, wantFirst) {
		t.Fatalf("first CSV record = %#v, want %#v", first, wantFirst)
	}
	if records[2][2] != "normal" || records[2][9] != "failure" {
		t.Fatalf("ordinary fields must not be altered: %#v", records[2])
	}
}

func TestRenderAuditJSONL(t *testing.T) {
	ts := time.Date(2026, 2, 3, 4, 5, 6, 0, time.UTC)
	events := []auditEventDTO{
		{Seq: 1, TS: ts, ActorName: "=cmd", Action: "HOST_UPDATED", ParamsJSON: json.RawMessage(`{"safe":"yes"}`), Hash: "h1"},
		{Seq: 2, TS: ts, ActorName: "alice", Action: "SETTINGS_UPDATED", ParamsJSON: json.RawMessage(`{}`), Hash: "h2"},
	}
	var buf bytes.Buffer
	if err := renderAuditJSONL(&buf, events); err != nil {
		t.Fatalf("renderAuditJSONL returned error: %v", err)
	}
	lines := strings.Split(strings.TrimSpace(buf.String()), "\n")
	if len(lines) != 2 {
		t.Fatalf("JSONL lines = %d, want 2 (output=%q)", len(lines), buf.String())
	}
	for i, line := range lines {
		var obj map[string]any
		if err := json.Unmarshal([]byte(line), &obj); err != nil {
			t.Fatalf("line %d is not valid JSON: %v", i, err)
		}
		if obj["seq"] != float64(i+1) {
			t.Errorf("line %d seq = %#v, want %d", i, obj["seq"], i+1)
		}
		if _, ok := obj["params_json"].(map[string]any); !ok {
			t.Errorf("line %d params_json should be a JSON object, got %T", i, obj["params_json"])
		}
	}
	var first map[string]any
	_ = json.Unmarshal([]byte(lines[0]), &first)
	if first["actor_name"] != "=cmd" {
		t.Errorf("JSONL must not CSV-escape actor_name, got %#v", first["actor_name"])
	}
	if first["params_json"].(map[string]any)["safe"] != "yes" {
		t.Errorf("params_json did not round-trip: %#v", first["params_json"])
	}
}

func TestTimelineEventMapping(t *testing.T) {
	ts := time.Date(2026, 2, 3, 12, 0, 0, 0, time.FixedZone("CST", 8*3600))
	tests := []struct {
		name       string
		src        timelineSource
		wantType   string
		wantSever  string
		wantTitle  string
		wantRefTyp string
		wantRefID  string
	}{
		{
			name: "host approved",
			src: timelineSource{
				TS: ts, Action: "HOST_APPROVED", TargetType: "host", TargetID: "h1",
				HostID: "h1", HostName: "web-01", ActorName: "alice", Result: "success",
			},
			wantType: "host", wantSever: "info", wantTitle: "主机已批准",
			wantRefTyp: "host", wantRefID: "h1",
		},
		{
			name: "action denied targeting host still action type",
			src: timelineSource{
				TS: ts, Action: "ACTION_DENIED", TargetType: "host", TargetID: "h1",
				HostID: "h1", ActorName: "bob", Result: "denied", ResultCode: "policy_denied",
			},
			wantType: "action", wantSever: "warning", wantTitle: "动作被拒绝",
			wantRefTyp: "host", wantRefID: "h1",
		},
		{
			name: "job result action",
			src: timelineSource{
				TS: ts, Action: "JOB_RESULT", TargetType: "job", TargetID: "j1",
				JobID: "j1", ActorName: "system", Result: "failure",
			},
			wantType: "action", wantSever: "warning", wantTitle: "任务结果",
			wantRefTyp: "job", wantRefID: "j1",
		},
		{
			name: "terminal action",
			src: timelineSource{
				TS: ts, Action: "TERMINAL_OPEN", ActorName: "alice", Result: "success",
			},
			wantType: "action", wantSever: "info", wantTitle: "TERMINAL_OPEN",
		},
		{
			name: "backup created",
			src: timelineSource{
				TS: ts, Action: "BACKUP_CREATED", TargetType: "backup_run", TargetID: "b1",
				ActorName: "scheduler", Result: "success",
			},
			wantType: "backup", wantSever: "info", wantTitle: "备份已创建",
			wantRefTyp: "backup_run", wantRefID: "b1",
		},
		{
			name: "audit exported",
			src: timelineSource{
				TS: ts, Action: "AUDIT_EXPORTED", TargetType: "audit", ActorName: "admin", Result: "success",
			},
			wantType: "audit", wantSever: "info", wantTitle: "审计已导出",
			wantRefTyp: "audit",
		},
		{
			name: "settings updated maps to config",
			src: timelineSource{
				TS: ts, Action: "SETTINGS_UPDATED", TargetType: "settings", TargetID: "system",
				ActorName: "admin", Result: "success",
			},
			wantType: "config", wantSever: "info", wantTitle: "系统设置已更新",
			wantRefTyp: "settings", wantRefID: "system",
		},
		{
			name: "unknown action falls back to target type",
			src: timelineSource{
				TS: ts, Action: "CUSTOM_EVENT", TargetType: "host", TargetID: "h9",
				ActorID: "u_9", Result: "success",
			},
			wantType: "host", wantSever: "info", wantTitle: "CUSTOM_EVENT",
			wantRefTyp: "host", wantRefID: "h9",
		},
		{
			name: "unknown action without target defaults to config",
			src: timelineSource{
				TS: ts, Action: "CUSTOM_EVENT", ActorID: "u_9", Result: "success",
			},
			wantType: "config", wantSever: "info", wantTitle: "CUSTOM_EVENT",
		},
		{
			name: "job id becomes ref when target is absent",
			src: timelineSource{
				TS: ts, Action: "JOB_CREATED", JobID: "j_7", ActorID: "u_7", Result: "",
			},
			wantType: "action", wantSever: "info", wantTitle: "JOB_CREATED",
			wantRefTyp: "job", wantRefID: "j_7",
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			item := buildTimelineItem(tc.src)
			if item.Type != tc.wantType {
				t.Errorf("Type = %q, want %q", item.Type, tc.wantType)
			}
			if item.Severity != tc.wantSever {
				t.Errorf("Severity = %q, want %q", item.Severity, tc.wantSever)
			}
			if item.Title != tc.wantTitle {
				t.Errorf("Title = %q, want %q", item.Title, tc.wantTitle)
			}
			if item.RefType != tc.wantRefTyp || item.RefID != tc.wantRefID {
				t.Errorf("Ref = %q/%q, want %q/%q", item.RefType, item.RefID, tc.wantRefTyp, tc.wantRefID)
			}
			if item.Summary == "" || !strings.Contains(item.Summary, tc.src.Action) {
				t.Errorf("Summary = %q, should describe action", item.Summary)
			}
			if strings.Contains(item.Summary, "password") || strings.Contains(item.Summary, "secret") {
				t.Errorf("Summary leaked sensitive-looking raw data: %q", item.Summary)
			}
			if item.TS.Location() != time.UTC {
				t.Errorf("TS location = %v, want UTC", item.TS.Location())
			}
			if !item.TS.Equal(tc.src.TS) {
				t.Errorf("TS changed instant: got %v want %v", item.TS, tc.src.TS)
			}
			wantActor := tc.src.ActorName
			if wantActor == "" {
				wantActor = tc.src.ActorID
			}
			if item.Actor != wantActor {
				t.Errorf("Actor = %q, want %q", item.Actor, wantActor)
			}
		})
	}
	if item := buildTimelineItem(timelineSource{TS: ts, Action: "ACTION_DENIED", Result: "denied", ResultCode: "policy_denied"}); !strings.Contains(item.Summary, "policy_denied") {
		t.Errorf("denied summary should include result code: %q", item.Summary)
	}
}

func TestValidTimelineType(t *testing.T) {
	for _, typ := range []string{"host", "action", "backup", "config", "audit", "alert", "threat", "job"} {
		if !validTimelineType(typ) {
			t.Errorf("validTimelineType(%q) = false, want true", typ)
		}
	}
	for _, typ := range []string{"", "security", "HOST", "other", "probe"} {
		if validTimelineType(typ) {
			t.Errorf("validTimelineType(%q) = true, want false", typ)
		}
	}
}

func TestParsePagination(t *testing.T) {
	page, pageSize, err := parsePagination(url.Values{})
	if err != nil || page != 1 || pageSize != 20 {
		t.Fatalf("defaults = (%d,%d,%v), want (1,20,nil)", page, pageSize, err)
	}
	page, pageSize, err = parsePagination(url.Values{"page": {"3"}, "page_size": {"100"}})
	if err != nil || page != 3 || pageSize != 100 {
		t.Fatalf("valid pagination = (%d,%d,%v), want (3,100,nil)", page, pageSize, err)
	}
	invalid := []url.Values{
		{"page": {"0"}},
		{"page": {"-1"}},
		{"page": {"abc"}},
		{"page": {"1000001"}},
		{"page_size": {"0"}},
		{"page_size": {"101"}},
		{"page_size": {"1.5"}},
	}
	for _, values := range invalid {
		_, _, err := parsePagination(values)
		requireHTTPError(t, err, http.StatusUnprocessableEntity, "validation_failed")
	}
}

func TestParseAuditFilters(t *testing.T) {
	f, err := parseAuditFilters(url.Values{})
	if err != nil || f.Action != "" || f.Actor != "" || f.Result != "" || f.HostID != "" || f.From != nil || f.To != nil {
		t.Fatalf("empty filters = %#v err=%v", f, err)
	}
	f, err = parseAuditFilters(url.Values{
		"action":  {" HOST_APPROVED "},
		"actor":   {" alice "},
		"result":  {"SUCCESS"},
		"host_id": {" h1 "},
		"from":    {"2026-02-03T04:05:06.123Z"},
		"to":      {"2026-02-03T12:05:07+08:00"},
	})
	if err != nil {
		t.Fatalf("valid filters returned error: %v", err)
	}
	if f.Action != "HOST_APPROVED" || f.Actor != "alice" || f.Result != "success" || f.HostID != "h1" {
		t.Fatalf("filters not normalized: %#v", f)
	}
	if f.From == nil || f.To == nil || !f.From.Equal(time.Date(2026, 2, 3, 4, 5, 6, 123000000, time.UTC)) ||
		!f.To.Equal(time.Date(2026, 2, 3, 4, 5, 7, 0, time.UTC)) {
		t.Fatalf("from/to not parsed as expected: from=%v to=%v", f.From, f.To)
	}
	invalid := []url.Values{
		{"from": {"2026-02-03"}},
		{"to": {"not-a-time"}},
		{"from": {"2026-02-04T00:00:00Z"}, "to": {"2026-02-03T00:00:00Z"}},
		{"result": {"bogus"}},
		{"action": {strings.Repeat("a", 129)}},
		{"actor": {strings.Repeat("a", 129)}},
		{"host_id": {strings.Repeat("a", 129)}},
	}
	for _, values := range invalid {
		_, err := parseAuditFilters(values)
		requireHTTPError(t, err, http.StatusUnprocessableEntity, "validation_failed")
	}
}

func TestBuildAuditWhereScope(t *testing.T) {
	f := auditFilters{
		Action: "ACTION_EXECUTE", Actor: "alice", Result: "success", HostID: "h1",
	}
	from := time.Date(2026, 2, 1, 0, 0, 0, 0, time.UTC)
	to := time.Date(2026, 2, 2, 0, 0, 0, 0, time.UTC)
	f.From, f.To = &from, &to

	where, args := buildAuditWhere(f, &auth.Principal{Role: "admin"})
	if strings.Contains(where, "scope_h") {
		t.Fatalf("admin/global query must not be host-scoped: %s", where)
	}
	if len(args) != 6 {
		t.Fatalf("args length = %d, want 6 (%#v)", len(args), args)
	}
	for _, fragment := range []string{"e.action = $1", "e.actor_id = $2 OR e.actor_name = $2", "e.result = $3", "e.host_id = $4", "e.ts >= $5", "e.ts <= $6"} {
		if !strings.Contains(where, fragment) {
			t.Errorf("where clause missing %q: %s", fragment, where)
		}
	}

	scoped := &auth.Principal{
		Role: "operator", ScopeGroups: map[string]bool{"grp_b": true, "grp_a": true},
	}
	where, args = buildAuditWhere(auditFilters{}, scoped)
	if !strings.Contains(where, "e.host_id = '' OR EXISTS") || !strings.Contains(where, "ANY($1::text[])") {
		t.Fatalf("scoped query missing host scope filter: %s", where)
	}
	if len(args) != 1 || !reflect.DeepEqual(args[0], []string{"grp_a", "grp_b"}) {
		t.Fatalf("scope args = %#v, want sorted group list", args)
	}

	globalNonAdmin := &auth.Principal{Role: "viewer", ScopeGroups: map[string]bool{}}
	where, _ = buildAuditWhere(auditFilters{}, globalNonAdmin)
	if !strings.Contains(where, "scope_h") {
		t.Fatalf("empty scope_groups for non-admin must remain host-scoped: %s", where)
	}
}
