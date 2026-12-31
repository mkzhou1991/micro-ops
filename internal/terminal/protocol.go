// Package terminal implements the MicroOps interactive Web SSH terminal
// (M2a): session creation, WebSocket bridging to the agent tunnel, quota and
// policy enforcement, encrypted session recordings and audit trail.
package terminal

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/url"
	"regexp"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/mkzhou1991/micro-ops/internal/auth"
)

const (
	minCols = 20
	maxCols = 400
	minRows = 5
	maxRows = 200

	wsReadLimit     = 64 << 10
	wsWriteTimeout  = 10 * time.Second
	maxPendingBytes = 256 << 10
	maxPendingCount = 256
	wsQueueSize     = 256
)

var (
	terminalUserRE      = regexp.MustCompile(`^[a-z_][a-z0-9_-]{0,31}$`)
	terminalSessionIDRE = regexp.MustCompile(`^term_[A-Za-z0-9]{6,64}$`)

	errInteractiveOnly    = errors.New("interactive terminal requires a browser session")
	errTerminalForbidden  = errors.New("terminal permission required")
	errAuthenticationNeed = errors.New("authentication required")
)

type createTerminalRequest struct {
	OSUser string `json:"os_user"`
	Reason string `json:"reason"`
	Cols   int    `json:"cols"`
	Rows   int    `json:"rows"`
}

// validateCreateRequest normalizes and validates a terminal create body.
func validateCreateRequest(req *createTerminalRequest) error {
	if req == nil {
		return errors.New("请求体不能为空")
	}
	req.OSUser = strings.TrimSpace(req.OSUser)
	req.Reason = strings.TrimSpace(req.Reason)
	if !terminalUserRE.MatchString(req.OSUser) {
		return errors.New("os_user 仅允许 1-32 位小写字母、数字、下划线或短横线，且不能以数字或短横线开头")
	}
	n := utf8.RuneCountInString(req.Reason)
	if n < 3 || n > 512 {
		return errors.New("reason 长度需为 3-512 个字符")
	}
	for _, r := range req.Reason {
		if unicode.IsControl(r) {
			return errors.New("reason 不能包含控制字符")
		}
	}
	if req.Cols < minCols || req.Cols > maxCols {
		return errors.New("cols 需在 20-400 之间")
	}
	if req.Rows < minRows || req.Rows > maxRows {
		return errors.New("rows 需在 5-200 之间")
	}
	return nil
}

// checkTerminalPrincipal enforces the interactive-only and permission rules
// for terminal create/connect/kill. API tokens are always rejected.
func checkTerminalPrincipal(p *auth.Principal) error {
	if p == nil {
		return errAuthenticationNeed
	}
	if p.AuthType != "session" {
		return errInteractiveOnly
	}
	if !p.Can(auth.PermTerminalUse) {
		return errTerminalForbidden
	}
	return nil
}

func hostInScope(p *auth.Principal, groupID string) bool {
	if p == nil {
		return false
	}
	if p.HasGlobalScope() {
		return true
	}
	return p.ScopeGroups[groupID]
}

func defaultSchemePort(scheme string) string {
	if strings.EqualFold(scheme, "https") {
		return "443"
	}
	return "80"
}

// originAllowed implements the WebSocket Origin check: browsers must present
// an http(s) Origin whose host (and effective port) matches the request Host.
// An absent Origin (non-browser clients and tests) is allowed; such clients
// still need a valid session cookie.
func originAllowed(origin, host string) bool {
	origin = strings.TrimSpace(origin)
	if origin == "" {
		return true
	}
	u, err := url.Parse(origin)
	if err != nil || u.Host == "" {
		return false
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return false
	}
	host = strings.TrimSpace(host)
	if host == "" {
		return false
	}
	if strings.EqualFold(u.Host, host) {
		return true
	}
	oHost, oPort := strings.ToLower(u.Hostname()), u.Port()
	if oPort == "" {
		oPort = defaultSchemePort(u.Scheme)
	}
	rHost, rPort := splitRequestHost(host, u.Scheme)
	return oHost != "" && strings.EqualFold(oHost, rHost) && oPort == rPort
}

func splitRequestHost(raw, scheme string) (string, string) {
	if h, p, err := net.SplitHostPort(raw); err == nil {
		return strings.ToLower(h), p
	}
	return strings.ToLower(strings.Trim(raw, "[]")), defaultSchemePort(scheme)
}

// ---- WebSocket JSON protocol ----

type wsClientMessage struct {
	Type string `json:"type"`
	Data string `json:"data"`
	Cols int    `json:"cols"`
	Rows int    `json:"rows"`
}

func parseClientMessage(raw []byte) (wsClientMessage, error) {
	var msg wsClientMessage
	if len(bytes.TrimSpace(raw)) == 0 {
		return msg, errors.New("empty message")
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	if err := dec.Decode(&msg); err != nil {
		return wsClientMessage{}, errors.New("invalid message")
	}
	if err := dec.Decode(&struct{}{}); err != io.EOF {
		return wsClientMessage{}, errors.New("invalid message")
	}
	msg.Type = strings.TrimSpace(msg.Type)
	if msg.Type == "" {
		return wsClientMessage{}, errors.New("missing message type")
	}
	return msg, nil
}

func validResize(cols, rows int) bool {
	return cols >= minCols && cols <= maxCols && rows >= minRows && rows <= maxRows
}

type wsServerMessage struct {
	Type    string `json:"type"`
	Data    string `json:"data,omitempty"`
	Error   string `json:"error,omitempty"`
	Message string `json:"message,omitempty"`
}

func encodeServerMessage(m wsServerMessage) []byte {
	b, err := json.Marshal(m)
	if err != nil {
		return []byte(`{"type":"error","message":"encode_failed"}`)
	}
	return b
}

// encodeDataFrame encodes terminal output. encoding/json replaces invalid
// UTF-8 bytes in strings with U+FFFD; the frame is always a JSON text frame.
func encodeDataFrame(data []byte) []byte {
	if len(data) == 0 {
		return nil
	}
	return encodeServerMessage(wsServerMessage{Type: "data", Data: string(data)})
}

func encodeClosedFrame(errMsg string) []byte {
	return encodeServerMessage(wsServerMessage{Type: "closed", Error: errMsg})
}

func encodeErrorFrame(msg string) []byte {
	return encodeServerMessage(wsServerMessage{Type: "error", Message: msg})
}

func encodeReadyFrame() []byte {
	return encodeServerMessage(wsServerMessage{Type: "ready"})
}

func encodePongFrame() []byte {
	return encodeServerMessage(wsServerMessage{Type: "pong"})
}
