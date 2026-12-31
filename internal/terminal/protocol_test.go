package terminal

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/mkzhou1991/micro-ops/internal/api"
	"github.com/mkzhou1991/micro-ops/internal/auth"
)

func TestValidateCreateRequest(t *testing.T) {
	valid := createTerminalRequest{OSUser: "ops", Reason: "检查磁盘使用情况", Cols: 120, Rows: 36}
	if err := validateCreateRequest(&valid); err != nil {
		t.Fatalf("valid request rejected: %v", err)
	}
	trimmed := createTerminalRequest{OSUser: " root ", Reason: "  abc  ", Cols: 20, Rows: 5}
	if err := validateCreateRequest(&trimmed); err != nil {
		t.Fatalf("trimmed request rejected: %v", err)
	}
	if trimmed.OSUser != "root" || trimmed.Reason != "abc" {
		t.Fatalf("request was not normalized: %+v", trimmed)
	}
	tooLongUser := "a" + strings.Repeat("b", 32)
	cases := []struct {
		name string
		req  createTerminalRequest
	}{
		{"nil-like empty", createTerminalRequest{}},
		{"uppercase user", createTerminalRequest{OSUser: "Root", Reason: "valid reason", Cols: 80, Rows: 24}},
		{"leading digit", createTerminalRequest{OSUser: "1root", Reason: "valid reason", Cols: 80, Rows: 24}},
		{"leading hyphen", createTerminalRequest{OSUser: "-root", Reason: "valid reason", Cols: 80, Rows: 24}},
		{"user too long", createTerminalRequest{OSUser: tooLongUser, Reason: "valid reason", Cols: 80, Rows: 24}},
		{"user injection", createTerminalRequest{OSUser: "root;id", Reason: "valid reason", Cols: 80, Rows: 24}},
		{"user space", createTerminalRequest{OSUser: "ro ot", Reason: "valid reason", Cols: 80, Rows: 24}},
		{"reason too short", createTerminalRequest{OSUser: "root", Reason: " ab ", Cols: 80, Rows: 24}},
		{"reason blank", createTerminalRequest{OSUser: "root", Reason: "     ", Cols: 80, Rows: 24}},
		{"reason too long", createTerminalRequest{OSUser: "root", Reason: strings.Repeat("x", 513), Cols: 80, Rows: 24}},
		{"reason control char", createTerminalRequest{OSUser: "root", Reason: "abc\ndef", Cols: 80, Rows: 24}},
		{"cols low", createTerminalRequest{OSUser: "root", Reason: "valid reason", Cols: 19, Rows: 24}},
		{"cols high", createTerminalRequest{OSUser: "root", Reason: "valid reason", Cols: 401, Rows: 24}},
		{"rows low", createTerminalRequest{OSUser: "root", Reason: "valid reason", Cols: 80, Rows: 4}},
		{"rows high", createTerminalRequest{OSUser: "root", Reason: "valid reason", Cols: 80, Rows: 201}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			req := tc.req
			if err := validateCreateRequest(&req); err == nil {
				t.Fatalf("expected validation error for %+v", tc.req)
			}
		})
	}
	var nilReq *createTerminalRequest
	if err := validateCreateRequest(nilReq); err == nil {
		t.Fatal("nil request accepted")
	}
	// Exactly at the bounds.
	maxReq := createTerminalRequest{OSUser: "_" + strings.Repeat("a", 31), Reason: strings.Repeat("原", 512), Cols: 400, Rows: 200}
	if err := validateCreateRequest(&maxReq); err != nil {
		t.Fatalf("max boundary request rejected: %v", err)
	}
}

func TestCheckTerminalPrincipal(t *testing.T) {
	tokenAdmin := &auth.Principal{Role: "admin", AuthType: "token", Permissions: map[string]bool{auth.PermTerminalUse: true}}
	if err := checkTerminalPrincipal(tokenAdmin); !errors.Is(err, errInteractiveOnly) {
		t.Fatalf("admin API token must be rejected as non-interactive, got %v", err)
	}
	viewer := &auth.Principal{Role: "viewer", AuthType: "session", Permissions: auth.PermissionSet("viewer")}
	if err := checkTerminalPrincipal(viewer); !errors.Is(err, errTerminalForbidden) {
		t.Fatalf("viewer must lack terminal.use, got %v", err)
	}
	operator := &auth.Principal{Role: "operator", AuthType: "session", Permissions: auth.PermissionSet("operator")}
	if err := checkTerminalPrincipal(operator); err != nil {
		t.Fatalf("operator should be allowed: %v", err)
	}
	admin := &auth.Principal{Role: "admin", AuthType: "session", Permissions: auth.PermissionSet("admin")}
	if err := checkTerminalPrincipal(admin); err != nil {
		t.Fatalf("admin session should be allowed: %v", err)
	}
	if err := checkTerminalPrincipal(nil); !errors.Is(err, errAuthenticationNeed) {
		t.Fatalf("nil principal error = %v", err)
	}
}

func TestWritePrincipalErrorStatuses(t *testing.T) {
	cases := []struct {
		err  error
		want int
	}{
		{errInteractiveOnly, http.StatusForbidden},
		{errTerminalForbidden, http.StatusForbidden},
		{errAuthenticationNeed, http.StatusUnauthorized},
	}
	for _, tc := range cases {
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodPost, "/api/v1/hosts/h1/terminal", nil)
		writePrincipalError(rec, req, tc.err)
		if rec.Code != tc.want {
			t.Fatalf("writePrincipalError(%v) status = %d, want %d", tc.err, rec.Code, tc.want)
		}
		var body api.ErrorBody
		if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
			t.Fatalf("error body is not JSON: %v", err)
		}
		if body.Error.Code != "auth.forbidden" && body.Error.Code != "auth.required" {
			t.Fatalf("unexpected error code %q", body.Error.Code)
		}
	}
}

func TestHostInScope(t *testing.T) {
	admin := &auth.Principal{Role: "admin", ScopeGroups: map[string]bool{"g1": true}}
	if !hostInScope(admin, "g_other") {
		t.Fatal("admin must have global host scope")
	}
	scoped := &auth.Principal{Role: "operator", ScopeGroups: map[string]bool{"g1": true}}
	if !hostInScope(scoped, "g1") || hostInScope(scoped, "g2") || hostInScope(scoped, "") {
		t.Fatal("scoped operator must only see its groups")
	}
	unscoped := &auth.Principal{Role: "operator"}
	if hostInScope(unscoped, "anything") || hostInScope(unscoped, "") {
		t.Fatal("operator without scope groups must have no host access")
	}
}

func TestOriginAllowed(t *testing.T) {
	cases := []struct {
		origin string
		host   string
		want   bool
	}{
		{"", "micromgr.local:8080", true},
		{"http://micromgr.local:8080", "micromgr.local:8080", true},
		{"https://micromgr.local:8443", "micromgr.local:8443", true},
		{"http://micromgr.local", "micromgr.local", true},
		{"http://micromgr.local:80", "micromgr.local", true},
		{"http://micromgr.local", "micromgr.local:80", true},
		{"https://micromgr.local:443", "micromgr.local", true},
		{"http://micromgr.local:8080", "micromgr.local:9090", false},
		{"http://evil.example", "micromgr.local:8080", false},
		{"http://micromgr.local.evil.example", "micromgr.local", false},
		{"http://micromgr.local.evil.example:80", "micromgr.local", false},
		{"HTTPS://MicroMgr.Local:8443", "micromgr.local:8443", true},
		{"null", "micromgr.local", false},
		{"file:///etc/passwd", "micromgr.local", false},
		{"ws://micromgr.local:8080", "micromgr.local:8080", false},
		{"not a url", "micromgr.local", false},
		{"http://127.0.0.1:8080", "127.0.0.1:8080", true},
		{"http://[::1]:8080", "[::1]:8080", true},
		{"http://[::1]:8080", "[::1]:9090", false},
	}
	for _, tc := range cases {
		if got := originAllowed(tc.origin, tc.host); got != tc.want {
			t.Errorf("originAllowed(%q, %q) = %v, want %v", tc.origin, tc.host, got, tc.want)
		}
	}
}

func TestParseClientMessage(t *testing.T) {
	msg, err := parseClientMessage([]byte(`{"type":"input","data":"ls\n"}`))
	if err != nil || msg.Type != "input" || msg.Data != "ls\n" {
		t.Fatalf("input parse = %+v, %v", msg, err)
	}
	msg, err = parseClientMessage([]byte(`{"type":"resize","cols":120,"rows":40}`))
	if err != nil || msg.Type != "resize" || msg.Cols != 120 || msg.Rows != 40 {
		t.Fatalf("resize parse = %+v, %v", msg, err)
	}
	msg, err = parseClientMessage([]byte(`{"type":"ping"}`))
	if err != nil || msg.Type != "ping" {
		t.Fatalf("ping parse = %+v, %v", msg, err)
	}
	msg, err = parseClientMessage([]byte(`{"type":"close"}`))
	if err != nil || msg.Type != "close" {
		t.Fatalf("close parse = %+v, %v", msg, err)
	}
	// Unknown types still parse; the read loop answers with an error frame.
	msg, err = parseClientMessage([]byte(`{"type":"custom"}`))
	if err != nil || msg.Type != "custom" {
		t.Fatalf("unknown type parse = %+v, %v", msg, err)
	}
	bad := []string{
		``, `   `, `null`, `[]`, `"input"`, `{`, `{"data":"x"}`, `{"type":""}`,
		`{"type":"input","data":123}`, `{"type":"resize","cols":1.5,"rows":20}`,
		`{"type":"input","data":"a"}{"type":"ping"}`,
	}
	for _, raw := range bad {
		if _, err := parseClientMessage([]byte(raw)); err == nil {
			t.Errorf("parseClientMessage(%q) unexpectedly succeeded", raw)
		}
	}
}

func TestValidResize(t *testing.T) {
	if !validResize(20, 5) || !validResize(400, 200) || !validResize(120, 36) {
		t.Fatal("valid dimensions rejected")
	}
	for _, dim := range [][2]int{{0, 0}, {19, 24}, {401, 24}, {80, 4}, {80, 201}, {-1, 24}} {
		if validResize(dim[0], dim[1]) {
			t.Errorf("validResize(%d, %d) should be false", dim[0], dim[1])
		}
	}
}

func TestEncodeFrames(t *testing.T) {
	var frame map[string]any
	if err := json.Unmarshal(encodeDataFrame([]byte("hello")), &frame); err != nil {
		t.Fatalf("data frame invalid JSON: %v", err)
	}
	if frame["type"] != "data" || frame["data"] != "hello" {
		t.Fatalf("unexpected data frame: %v", frame)
	}
	if encodeDataFrame(nil) != nil {
		t.Fatal("empty output must not emit a frame")
	}
	// Invalid UTF-8 must still yield valid JSON with replacement characters.
	var invalid map[string]any
	if err := json.Unmarshal(encodeDataFrame([]byte{0xff, 'o', 'k'}), &invalid); err != nil {
		t.Fatalf("invalid UTF-8 data produced invalid JSON: %v", err)
	}
	if invalid["type"] != "data" || !strings.Contains(invalid["data"].(string), "\ufffd") {
		t.Fatalf("invalid UTF-8 not replaced: %q", invalid["data"])
	}
	closed := map[string]any{}
	if err := json.Unmarshal(encodeClosedFrame("agent_offline"), &closed); err != nil || closed["type"] != "closed" || closed["error"] != "agent_offline" {
		t.Fatalf("closed frame = %v, %v", closed, err)
	}
	errFrame := map[string]any{}
	if err := json.Unmarshal(encodeErrorFrame("invalid_resize"), &errFrame); err != nil || errFrame["type"] != "error" || errFrame["message"] != "invalid_resize" {
		t.Fatalf("error frame = %v, %v", errFrame, err)
	}
	for _, raw := range [][]byte{encodeReadyFrame(), encodePongFrame()} {
		var m map[string]any
		if err := json.Unmarshal(raw, &m); err != nil {
			t.Fatalf("control frame invalid: %v", err)
		}
		if m["type"] != "ready" && m["type"] != "pong" {
			t.Fatalf("unexpected control frame %v", m)
		}
	}
}
