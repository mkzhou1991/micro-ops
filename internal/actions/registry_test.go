package actions

import (
	"encoding/json"
	"errors"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/mkzhou1991/micro-ops/internal/auth"
)

func requireValidationError(t *testing.T, err error, wantCode string) {
	t.Helper()
	if err == nil {
		t.Fatalf("expected error code %q, got nil", wantCode)
	}
	var ve *ValidationError
	if !errors.As(err, &ve) {
		t.Fatalf("expected *ValidationError, got %T: %v", err, err)
	}
	if ve.Code != wantCode {
		t.Fatalf("expected code %q, got %q (message: %s)", wantCode, ve.Code, ve.Message)
	}
	if strings.TrimSpace(ve.Message) == "" {
		t.Fatalf("validation error message must not be empty")
	}
}

func TestRegistryClosedWhitelist(t *testing.T) {
	want := map[string]struct {
		risk     string
		cap      string
		timeout  time.Duration
		perms    []string
		readOnly bool
	}{
		"diagnostics.collect": {RiskL1, "", 20 * time.Second, []string{auth.PermActionsL1}, true},
		"service.restart":     {RiskL2, "service.manage", 30 * time.Second, []string{auth.PermActionsL2, auth.PermServiceManage}, false},
		"container.restart":   {RiskL2, "container.manage", 30 * time.Second, []string{auth.PermActionsL2, auth.PermContainerManage}, false},
		"safe_cleanup":        {RiskL2, "disk.cleanup", 120 * time.Second, []string{auth.PermActionsL2}, false},
		"process.signal":      {RiskL2, "service.manage", 30 * time.Second, []string{auth.PermActionsL2, auth.PermServiceManage}, false},
		"port.acl.apply":      {RiskL2, "port.acl", 30 * time.Second, []string{auth.PermActionsL2, auth.PermPortACLManage}, false},
	}
	gotTypes := ActionTypes()
	if len(gotTypes) != len(want) {
		t.Fatalf("registry size = %d (%v), want %d", len(gotTypes), gotTypes, len(want))
	}
	for typ, exp := range want {
		def, ok := LookupAction(typ)
		if !ok || def == nil {
			t.Fatalf("action %q missing from registry", typ)
		}
		if def.Type != typ || def.RiskLevel != exp.risk || def.Capability != exp.cap || def.Timeout != exp.timeout {
			t.Fatalf("action %q metadata mismatch: %+v", typ, def)
		}
		if !reflect.DeepEqual(def.Permissions, exp.perms) {
			t.Fatalf("action %q permissions = %v, want %v", typ, def.Permissions, exp.perms)
		}
		if def.ReadOnly != exp.readOnly {
			t.Fatalf("action %q ReadOnly = %v, want %v", typ, def.ReadOnly, exp.readOnly)
		}
		if def.ValidateParams == nil {
			t.Fatalf("action %q missing param validator", typ)
		}
		if !def.Cancelable {
			t.Fatalf("action %q should be cancelable", typ)
		}
	}
}

func TestUnknownAndDangerousActionsRejected(t *testing.T) {
	dangerous := []string{
		"exec", "shell", "script", "run_command", "raw.command", "raw_command",
		"sigkill", "process.kill", "docker exec", "docker.exec", "docker create",
		"docker.create", "docker.delete", "delete", "file.delete", "terminal.open",
		"service.stop", "container.stop", "safe_cleanup.execute", "", "SERVICE.RESTART",
	}
	for _, typ := range dangerous {
		if def, ok := LookupAction(typ); ok || def != nil {
			t.Fatalf("dangerous/unknown action %q must not be registered", typ)
		}
		def, params, err := ValidateActionRequest(typ, map[string]any{})
		if def != nil || params != nil {
			t.Fatalf("unknown action %q should not return definition/params", typ)
		}
		requireValidationError(t, err, "unsupported_action")
	}
	for _, typ := range ActionTypes() {
		lower := strings.ToLower(typ)
		for _, banned := range []string{"exec", "shell", "script", "sigkill", "docker", "delete"} {
			if strings.Contains(lower, banned) {
				t.Fatalf("registry contains banned action %q", typ)
			}
		}
	}
}

func TestValidateDiagnosticsParams(t *testing.T) {
	def, params, err := ValidateActionRequest("diagnostics.collect", nil)
	if err != nil || def == nil || len(params) != 0 {
		t.Fatalf("diagnostics.collect with empty params should be valid: def=%v params=%v err=%v", def, params, err)
	}
	_, _, err = ValidateActionRequest("diagnostics.collect", map[string]any{"unit": "nginx"})
	requireValidationError(t, err, "validation_failed")
}

func TestValidateServiceRestartParams(t *testing.T) {
	valid := []string{"nginx.service", "nginx@8080.service", "my_unit-1.service", "a"}
	for _, unit := range valid {
		_, params, err := ValidateActionRequest("service.restart", map[string]any{"unit": unit})
		if err != nil || params["unit"] != unit {
			t.Fatalf("service.restart unit %q should be valid: params=%v err=%v", unit, params, err)
		}
	}
	tooLong := strings.Repeat("a", 129)
	invalid := []map[string]any{
		{},
		{"unit": ""},
		{"unit": "nginx; rm -rf /"},
		{"unit": "nginx\n.service"},
		{"unit": "nginx service"},
		{"unit": "nginx/service"},
		{"unit": "/usr/bin/nginx"},
		{"unit": tooLong},
		{"unit": 123},
		{"unit": "nginx.service", "extra": true},
	}
	for _, raw := range invalid {
		_, _, err := ValidateActionRequest("service.restart", raw)
		requireValidationError(t, err, "validation_failed")
	}
}

func TestValidateContainerRestartParams(t *testing.T) {
	validIDs := []string{
		"0123456789ab",
		strings.Repeat("a", 64),
		strings.Repeat("0123456789abcdef", 4),
	}
	for _, id := range validIDs {
		_, params, err := ValidateActionRequest("container.restart", map[string]any{"container_id": id})
		if err != nil || params["container_id"] != id {
			t.Fatalf("container id %q should be valid: params=%v err=%v", id, params, err)
		}
	}
	invalid := []map[string]any{
		{},
		{"container_id": ""},
		{"container_id": "0123456789a"},
		{"container_id": strings.Repeat("a", 65)},
		{"container_id": strings.ToUpper(strings.Repeat("a", 12))},
		{"container_id": "0123456789az"},
		{"container_id": "0123456789ab;id"},
		{"container_id": 123},
		{"container_id": "0123456789ab", "force": true},
	}
	for _, raw := range invalid {
		_, _, err := ValidateActionRequest("container.restart", raw)
		requireValidationError(t, err, "validation_failed")
	}
}

func TestValidateSafeCleanupParams(t *testing.T) {
	_, params, err := ValidateActionRequest("safe_cleanup", map[string]any{"kind": "journald"})
	if err != nil {
		t.Fatalf("safe_cleanup journald should be valid: %v", err)
	}
	if got, ok := params["days"].(int64); !ok || got != 7 {
		t.Fatalf("default days = %#v, want int64(7)", params["days"])
	}
	for _, kind := range []string{"journald", "apt_cache", "dnf_cache"} {
		for _, days := range []any{1, 30, json.Number("15"), float64(2)} {
			_, p, err := ValidateActionRequest("safe_cleanup", map[string]any{"kind": kind, "days": days})
			if err != nil {
				t.Fatalf("safe_cleanup kind=%s days=%v should be valid: %v", kind, days, err)
			}
			if _, ok := p["days"].(int64); !ok {
				t.Fatalf("normalized days must be int64, got %T", p["days"])
			}
		}
	}
	invalid := []map[string]any{
		{},
		{"kind": "tmp"},
		{"kind": "shell"},
		{"kind": 123},
		{"kind": "journald", "days": 0},
		{"kind": "journald", "days": 31},
		{"kind": "journald", "days": -1},
		{"kind": "journald", "days": 1.5},
		{"kind": "journald", "days": "7"},
		{"kind": "journald", "days": true},
		{"kind": "journald", "command": "rm -rf /"},
	}
	for _, raw := range invalid {
		_, _, err := ValidateActionRequest("safe_cleanup", raw)
		requireValidationError(t, err, "validation_failed")
	}
}

func TestValidateProcessSignalParams(t *testing.T) {
	_, params, err := ValidateActionRequest("process.signal", map[string]any{"pid": 1234, "start_time": json.Number("9876543210")})
	if err != nil {
		t.Fatalf("valid process.signal rejected: %v", err)
	}
	if params["pid"] != int64(1234) || params["start_time"] != int64(9876543210) {
		t.Fatalf("unexpected normalized params: %#v", params)
	}
	if _, exists := params["signal"]; exists {
		t.Fatalf("normalized params must not contain signal")
	}
	invalid := []map[string]any{
		{},
		{"pid": 1, "start_time": 1},
		{"pid": 0, "start_time": 1},
		{"pid": -5, "start_time": 1},
		{"pid": 123, "start_time": 0},
		{"pid": 123, "start_time": -1},
		{"pid": 123},
		{"pid": "123", "start_time": 10},
		{"pid": 12.5, "start_time": 10},
		{"pid": 123, "start_time": 1.5},
		{"pid": 123, "start_time": 10, "signal": "SIGTERM"},
		{"pid": 123, "start_time": 10, "signal": "SIGKILL"},
		{"pid": 123, "start_time": 10, "signal": ""},
		{"pid": 123, "start_time": 10, "force": true},
	}
	for _, raw := range invalid {
		_, _, err := ValidateActionRequest("process.signal", raw)
		requireValidationError(t, err, "validation_failed")
	}
}

func TestValidatePortACLApplyParams(t *testing.T) {
	base := func() map[string]any {
		return map[string]any{
			"port_id": "port_01", "mode": "open",
			"allow_group_ids": []any{}, "deny_group_ids": []any{}, "reason": "变更窗口",
		}
	}
	t.Run("open and local_only ignore groups", func(t *testing.T) {
		for _, mode := range []string{"open", "local_only"} {
			raw := base()
			raw["mode"] = mode
			raw["allow_group_ids"] = []any{"g1", "g1"}
			raw["deny_group_ids"] = []any{"g2"}
			_, params, err := ValidateActionRequest("port.acl.apply", raw)
			if err != nil {
				t.Fatalf("mode %s should be valid: %v", mode, err)
			}
			if len(params["allow_group_ids"].([]string)) != 0 || len(params["deny_group_ids"].([]string)) != 0 {
				t.Fatalf("mode %s should ignore group lists, got %#v", mode, params)
			}
		}
	})
	t.Run("allowlist requires non-empty allow groups and dedupes", func(t *testing.T) {
		raw := base()
		raw["mode"] = "allowlist"
		raw["allow_group_ids"] = []any{"g1", "g2", "g1"}
		raw["deny_group_ids"] = []any{"g3", "g3"}
		_, params, err := ValidateActionRequest("port.acl.apply", raw)
		if err != nil {
			t.Fatalf("valid allowlist rejected: %v", err)
		}
		if !reflect.DeepEqual(params["allow_group_ids"], []string{"g1", "g2"}) {
			t.Fatalf("allow groups = %#v", params["allow_group_ids"])
		}
		if !reflect.DeepEqual(params["deny_group_ids"], []string{"g3"}) {
			t.Fatalf("deny groups = %#v", params["deny_group_ids"])
		}
		raw["allow_group_ids"] = []any{}
		_, _, err = ValidateActionRequest("port.acl.apply", raw)
		requireValidationError(t, err, "validation_failed")
		raw["allow_group_ids"] = nil
		_, _, err = ValidateActionRequest("port.acl.apply", raw)
		requireValidationError(t, err, "validation_failed")
	})
	t.Run("denylist requires non-empty deny groups", func(t *testing.T) {
		raw := base()
		raw["mode"] = "denylist"
		raw["allow_group_ids"] = []any{"g1"}
		raw["deny_group_ids"] = []any{"g2", "g2"}
		_, params, err := ValidateActionRequest("port.acl.apply", raw)
		if err != nil {
			t.Fatalf("valid denylist rejected: %v", err)
		}
		if len(params["allow_group_ids"].([]string)) != 0 || !reflect.DeepEqual(params["deny_group_ids"], []string{"g2"}) {
			t.Fatalf("unexpected denylist normalization: %#v", params)
		}
		raw["deny_group_ids"] = []any{}
		_, _, err = ValidateActionRequest("port.acl.apply", raw)
		requireValidationError(t, err, "validation_failed")
	})
	t.Run("invalid inputs rejected", func(t *testing.T) {
		mutate := []func(map[string]any){
			func(m map[string]any) { m["mode"] = "bogus" },
			func(m map[string]any) { m["mode"] = "blockall" },
			func(m map[string]any) { m["reason"] = "" },
			func(m map[string]any) { m["reason"] = " " },
			func(m map[string]any) { m["reason"] = "a" },
			func(m map[string]any) { m["reason"] = 123 },
			func(m map[string]any) { delete(m, "reason") },
			func(m map[string]any) { m["port_id"] = "" },
			func(m map[string]any) { delete(m, "port_id") },
			func(m map[string]any) { m["port_id"] = "port 1;drop" },
			func(m map[string]any) { m["allow_group_ids"] = "g1" },
			func(m map[string]any) { m["deny_group_ids"] = []any{123} },
			func(m map[string]any) { m["allow_group_ids"] = []any{"bad id"} },
			func(m map[string]any) { m["nft_script"] = "flush ruleset" },
			func(m map[string]any) { m["table"] = "other_table" },
			func(m map[string]any) { m["signal"] = "SIGKILL" },
		}
		for i, fn := range mutate {
			raw := base()
			fn(raw)
			_, _, err := ValidateActionRequest("port.acl.apply", raw)
			requireValidationError(t, err, "validation_failed")
			_ = i
		}
	})
	t.Run("group list limit", func(t *testing.T) {
		raw := base()
		raw["mode"] = "allowlist"
		groups := make([]any, 0, 101)
		for i := 0; i < 101; i++ {
			groups = append(groups, "group_"+strings.Repeat("x", i%5)+"_"+string(rune('a'+i%26))+"_"+strconvItoa(i))
		}
		raw["allow_group_ids"] = groups
		_, _, err := ValidateActionRequest("port.acl.apply", raw)
		requireValidationError(t, err, "validation_failed")
	})
}

func strconvItoa(i int) string {
	b, _ := json.Marshal(i)
	return string(b)
}

func TestNormalizeTargets(t *testing.T) {
	got, err := NormalizeTargets([]string{"h1", "h2", "h1", "h-3"})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !reflect.DeepEqual(got, []string{"h1", "h2", "h-3"}) {
		t.Fatalf("dedup/order wrong: %v", got)
	}
	for _, bad := range [][]string{{}, {""}, {"h1", " "}, {"h1", "bad id"}, {"h1", "h1;drop"}} {
		if _, err := NormalizeTargets(bad); err == nil {
			t.Fatalf("targets %v should be rejected", bad)
		} else {
			requireValidationError(t, err, "validation_failed")
		}
	}
	many := make([]string, 0, 101)
	for i := 0; i < 101; i++ {
		many = append(many, "h"+strconvItoa(i))
	}
	if _, err := NormalizeTargets(many); err == nil {
		t.Fatalf("101 targets should be rejected")
	} else {
		requireValidationError(t, err, "validation_failed")
	}
	ok100 := append([]string{}, many[:100]...)
	if got, err := NormalizeTargets(ok100); err != nil || len(got) != 100 {
		t.Fatalf("100 targets should be accepted: len=%d err=%v", len(got), err)
	}
	dups := append(append([]string{}, many[:100]...), many[:10]...)
	if got, err := NormalizeTargets(dups); err != nil || len(got) != 100 {
		t.Fatalf("101 raw / 100 unique targets should be accepted after dedupe: len=%d err=%v", len(got), err)
	}
}

func TestValidateIdempotencyKey(t *testing.T) {
	valid := []string{"abcd1234", strings.Repeat("a", 128), "A-b_c.d:e123", "01234567"}
	for _, k := range valid {
		if err := ValidateIdempotencyKey(k); err != nil {
			t.Fatalf("key %q should be valid: %v", k, err)
		}
	}
	invalid := []string{"", "short", strings.Repeat("a", 129), "abcdefg ", " abcdefgh", "abcd/efgh", "abcd\nefgh", "abcd efgh", "密钥密钥密钥密钥", "abcd;efgh"}
	for _, k := range invalid {
		err := ValidateIdempotencyKey(k)
		requireValidationError(t, err, "validation_failed")
	}
}

func TestDecideIdempotency(t *testing.T) {
	same := "prev_1"
	other := "prev_2"
	empty := ""
	if got := DecideIdempotency(nil, "prev_1"); got != IdempotencyNew {
		t.Fatalf("nil existing should be New, got %v", got)
	}
	if got := DecideIdempotency(&same, "prev_1"); got != IdempotencyReplay {
		t.Fatalf("same preview should be Replay, got %v", got)
	}
	if got := DecideIdempotency(&other, "prev_1"); got != IdempotencyConflict {
		t.Fatalf("different preview should be Conflict, got %v", got)
	}
	if got := DecideIdempotency(&empty, "prev_1"); got != IdempotencyConflict {
		t.Fatalf("existing job without preview binding must conflict, got %v", got)
	}
	if got := DecideIdempotency(&same, "prev_2"); got != IdempotencyConflict {
		t.Fatalf("reusing key with another preview must conflict, got %v", got)
	}
}

func TestRequiredPermissions(t *testing.T) {
	operator := &auth.Principal{Role: "operator", Permissions: auth.PermissionSet("operator")}
	viewer := &auth.Principal{Role: "viewer", Permissions: auth.PermissionSet("viewer")}
	admin := &auth.Principal{Role: "admin", Permissions: auth.PermissionSet("admin")}
	readToken := &auth.Principal{Role: "operator", Permissions: map[string]bool{auth.PermActionsRead: true}}

	for _, typ := range ActionTypes() {
		def, _ := LookupAction(typ)
		if missing := MissingPermissions(def, operator); len(missing) != 0 {
			t.Fatalf("operator should have permissions for %s, missing %v", typ, missing)
		}
		if missing := MissingPermissions(def, admin); len(missing) != 0 {
			t.Fatalf("admin should have permissions for %s, missing %v", typ, missing)
		}
		if missing := MissingPermissions(def, viewer); len(missing) == 0 {
			t.Fatalf("viewer must not have permissions for %s", typ)
		}
		if missing := MissingPermissions(def, readToken); len(missing) == 0 {
			t.Fatalf("read-only token must not have execution permissions for %s", typ)
		}
		if missing := MissingPermissions(def, nil); len(missing) == 0 {
			t.Fatalf("nil principal must not have permissions for %s", typ)
		}
	}
	cases := []struct {
		typ    string
		remove string
	}{
		{"service.restart", auth.PermServiceManage},
		{"container.restart", auth.PermContainerManage},
		{"process.signal", auth.PermServiceManage},
		{"port.acl.apply", auth.PermPortACLManage},
		{"safe_cleanup", auth.PermActionsL2},
		{"diagnostics.collect", auth.PermActionsL1},
	}
	for _, tc := range cases {
		perms := auth.PermissionSet("operator")
		delete(perms, tc.remove)
		p := &auth.Principal{Role: "operator", Permissions: perms}
		def, _ := LookupAction(tc.typ)
		missing := MissingPermissions(def, p)
		found := false
		for _, m := range missing {
			if m == tc.remove {
				found = true
			}
		}
		if !found {
			t.Fatalf("removing %s should deny %s, missing=%v", tc.remove, tc.typ, missing)
		}
	}
}

func TestNormalizeReason(t *testing.T) {
	paramsUnit := map[string]any{"unit": "nginx.service"}
	if got, err := NormalizeReason("diagnostics.collect", map[string]any{}, ""); err != nil || got != "只读诊断" {
		t.Fatalf("diagnostics default reason = %q, err=%v", got, err)
	}
	if got, err := NormalizeReason("diagnostics.collect", map[string]any{}, " 巡检 "); err != nil || got != "巡检" {
		t.Fatalf("diagnostics explicit reason = %q, err=%v", got, err)
	}
	if _, err := NormalizeReason("service.restart", paramsUnit, ""); err == nil {
		t.Fatalf("L2 action without reason must be rejected")
	} else {
		requireValidationError(t, err, "validation_failed")
	}
	if _, err := NormalizeReason("service.restart", paramsUnit, " a "); err == nil {
		t.Fatalf("L2 reason shorter than 2 characters must be rejected")
	} else {
		requireValidationError(t, err, "validation_failed")
	}
	if got, err := NormalizeReason("service.restart", paramsUnit, " 变更窗口 "); err != nil || got != "变更窗口" {
		t.Fatalf("L2 valid reason = %q, err=%v", got, err)
	}
	aclParams := map[string]any{"reason": "维护窗口"}
	if got, err := NormalizeReason("port.acl.apply", aclParams, ""); err != nil || got != "维护窗口" {
		t.Fatalf("ACL params reason = %q, err=%v", got, err)
	}
	if got, err := NormalizeReason("port.acl.apply", aclParams, " 维护窗口 "); err != nil || got != "维护窗口" {
		t.Fatalf("ACL matching top-level reason = %q, err=%v", got, err)
	}
	_, err := NormalizeReason("port.acl.apply", aclParams, "另一个原因")
	requireValidationError(t, err, "reason_mismatch")
	_, err = NormalizeReason("port.acl.apply", map[string]any{"reason": "a"}, "")
	requireValidationError(t, err, "validation_failed")
	_, err = NormalizeReason("not.registered", map[string]any{}, "原因")
	requireValidationError(t, err, "unsupported_action")
}
