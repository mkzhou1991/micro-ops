package helper

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"time"

	"github.com/mkzhou1991/micro-ops/gen/helperv1"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/peer"
	"google.golang.org/grpc/status"
)

var (
	unitRE        = regexp.MustCompile(`^[A-Za-z0-9_.@-]{1,128}$`)
	containerIDRE = regexp.MustCompile(`^[a-f0-9]{12,64}$`)
)

type codedError struct {
	Code    string
	Message string
}

func (e *codedError) Error() string { return e.Message }

func codeErr(code, msg string) error { return &codedError{Code: code, Message: msg} }

type Ops interface {
	HostInfo(ctx context.Context) (any, error)
	Diagnostics(ctx context.Context) (any, error)
	ServicesList(ctx context.Context) (any, error)
	ServiceAction(ctx context.Context, unit, action string) (any, error)
	ContainersList(ctx context.Context) (any, error)
	ContainerAction(ctx context.Context, id, action string) (any, error)
	ContainerLogs(ctx context.Context, id string, lines int) (any, error)
	LogsTail(ctx context.Context, source, unit, container string, lines int) (any, error)
	CleanupPreview(ctx context.Context, kind string, days int) (any, error)
	CleanupExecute(ctx context.Context, kind string, days int) (any, error)
	ProcessList(ctx context.Context, limit int) (any, error)
	ProcessSignal(ctx context.Context, pid int, startTime int64) (any, error)
	NetworkPorts(ctx context.Context) (any, error)
	NetworkFlows(ctx context.Context, limit int) (any, error)
	ThreatSignals(ctx context.Context) (any, error)
	PortACLStatus(ctx context.Context) (any, error)
	PortACLApply(ctx context.Context, policy map[string]any) (any, error)
}

type Service struct {
	helperv1.UnimplementedHelperServer
	policy Policy
	ops    Ops
}

func NewService(policy Policy) *Service {
	return &Service{policy: policy, ops: platformOps(policy)}
}

type peerUIDer interface{ PeerUID() int }

func peerUID(ctx context.Context) (int, bool) {
	p, ok := peer.FromContext(ctx)
	if !ok || p.AuthInfo == nil {
		return 0, false
	}
	if u, ok := p.AuthInfo.(peerUIDer); ok {
		return u.PeerUID(), true
	}
	return 0, false
}

func (s *Service) authorizedPeer(ctx context.Context) error {
	uid, ok := peerUID(ctx)
	if !ok {
		return status.Error(codes.Unauthenticated, "peer credentials unavailable")
	}
	// Root is allowed only when the explicitly configured agent_uid is 0
	// (container/test setups); production policies must pin a non-root UID.
	if uid != s.policy.AgentUID {
		return status.Error(codes.PermissionDenied, "peer UID is not allowed")
	}
	return nil
}

// methodCategories is the closed helper whitelist. Anything not listed here is
// rejected before any dispatch.
var readMethods = map[string]bool{
	"host.info": true, "diagnostics.collect": true, "services.list": true, "containers.list": true,
	"containers.logs": true, "logs.tail": true, "processes.list": true, "network.ports": true,
	"network.flows": true, "threat.signals": true, "port.acl.status": true, "disk.analyze": true,
}

var writeMethods = map[string]bool{
	"service.restart": true, "service.start": true, "service.stop": true,
	"container.restart": true, "container.start": true, "container.stop": true,
	"safe_cleanup.preview": true, "safe_cleanup.execute": true, "safe_cleanup": true,
	"process.signal": true, "port.acl.apply": true, "terminal.open": true,
}

func (s *Service) Call(ctx context.Context, req *helperv1.HelperRequest) (*helperv1.HelperResponse, error) {
	start := time.Now()
	resp := &helperv1.HelperResponse{}
	if err := s.authorizedPeer(ctx); err != nil {
		resp.ErrorCode, resp.Message = "peer_not_authorized", err.Error()
		return resp, nil
	}
	method := strings.TrimSpace(req.GetMethod())
	if !readMethods[method] && !writeMethods[method] {
		resp.ErrorCode, resp.Message = "method_not_allowed", "method is not in the helper whitelist"
		return resp, nil
	}
	data, err := s.dispatch(ctx, method, json.RawMessage(req.GetPayloadJson()))
	resp.DurationMs = time.Since(start).Milliseconds()
	if err != nil {
		resp.ErrorCode, resp.Message = "helper_error", err.Error()
		var ce *codedError
		if errors.As(err, &ce) {
			resp.ErrorCode, resp.Message = ce.Code, ce.Message
		}
		return resp, nil
	}
	raw, err := json.Marshal(data)
	if err != nil {
		resp.ErrorCode, resp.Message = "encode_error", err.Error()
		return resp, nil
	}
	resp.Ok, resp.DataJson = true, string(raw)
	return resp, nil
}

type actionPayload struct {
	Params map[string]any `json:"params"`
	Reason string         `json:"reason"`
}

func (s *Service) dispatch(ctx context.Context, method string, payload json.RawMessage) (any, error) {
	if len(payload) == 0 {
		payload = json.RawMessage("{}")
	}
	var p map[string]any
	if err := json.Unmarshal(payload, &p); err != nil {
		return nil, codeErr("validation_failed", "payload must be a JSON object")
	}
	// Action requests wrap the declared params in {"params":..., "reason":...}.
	params := p
	if isWriteMethod(method) {
		if inner, ok := p["params"]; ok {
			if m, ok := inner.(map[string]any); ok {
				params = m
			} else {
				return nil, codeErr("validation_failed", "params must be an object")
			}
		}
	}
	str := func(key string) string {
		if v, ok := params[key].(string); ok {
			return strings.TrimSpace(v)
		}
		return ""
	}
	intVal := func(key string, def int) int {
		if v, ok := params[key].(float64); ok {
			return int(v)
		}
		return def
	}
	switch method {
	case "host.info":
		return s.ops.HostInfo(ctx)
	case "diagnostics.collect":
		return s.ops.Diagnostics(ctx)
	case "services.list":
		return s.ops.ServicesList(ctx)
	case "service.restart":
		return s.serviceAction(ctx, str("unit"), "restart")
	case "service.start":
		return s.serviceAction(ctx, str("unit"), "start")
	case "service.stop":
		return s.serviceAction(ctx, str("unit"), "stop")
	case "containers.list":
		return s.ops.ContainersList(ctx)
	case "container.restart":
		return s.containerAction(ctx, str("container_id"), "restart")
	case "container.start":
		return s.containerAction(ctx, str("container_id"), "start")
	case "container.stop":
		return s.containerAction(ctx, str("container_id"), "stop")
	case "containers.logs":
		id := str("container_id")
		if !containerIDRE.MatchString(id) {
			return nil, codeErr("validation_failed", "invalid container id")
		}
		return s.ops.ContainerLogs(ctx, id, clamp(linesArg(params, 100), 1, 500))
	case "logs.tail":
		source, unit, cid := str("source"), str("unit"), str("container_id")
		if source == "container" && !containerIDRE.MatchString(cid) {
			return nil, codeErr("validation_failed", "invalid container id")
		}
		if unit != "" && !unitRE.MatchString(unit) {
			return nil, codeErr("validation_failed", "invalid unit")
		}
		return s.ops.LogsTail(ctx, source, unit, cid, clamp(intVal("lines", 100), 1, 500))
	case "safe_cleanup.preview":
		if err := s.requireCleanup(str("kind")); err != nil {
			return nil, err
		}
		return s.ops.CleanupPreview(ctx, str("kind"), clamp(intVal("days", 7), 1, 30))
	case "safe_cleanup", "safe_cleanup.execute":
		if err := s.requireCleanup(str("kind")); err != nil {
			return nil, err
		}
		return s.ops.CleanupExecute(ctx, str("kind"), clamp(intVal("days", 7), 1, 30))
	case "processes.list":
		return s.ops.ProcessList(ctx, clamp(intVal("limit", 500), 1, 2000))
	case "process.signal":
		return s.processSignal(ctx, params)
	case "network.ports":
		return s.ops.NetworkPorts(ctx)
	case "network.flows":
		return s.ops.NetworkFlows(ctx, clamp(intVal("limit", 500), 1, 2000))
	case "threat.signals":
		return s.ops.ThreatSignals(ctx)
	case "port.acl.status":
		return s.ops.PortACLStatus(ctx)
	case "port.acl.apply":
		if !s.policy.AllowPortACL {
			return nil, codeErr("policy_denied", "port.acl is disabled by the local helper policy")
		}
		return s.ops.PortACLApply(ctx, params)
	}
	return nil, codeErr("method_not_allowed", fmt.Sprintf("unknown method %q", method))
}

func isWriteMethod(m string) bool { return writeMethods[m] }

func linesArg(params map[string]any, def int) int {
	if v, ok := params["lines"].(float64); ok {
		return int(v)
	}
	return def
}

func clamp(v, min, max int) int {
	if v < min {
		return min
	}
	if v > max {
		return max
	}
	return v
}

func (s *Service) requireCleanup(kind string) error {
	if !s.policy.AllowCleanup {
		return codeErr("policy_denied", "safe cleanup is disabled by the local helper policy")
	}
	if kind != "journald" && kind != "apt_cache" && kind != "dnf_cache" {
		return codeErr("validation_failed", "unsupported cleanup kind")
	}
	return nil
}

func (s *Service) serviceAction(ctx context.Context, unit, action string) (any, error) {
	if !s.policy.AllowServiceManage {
		return nil, codeErr("policy_denied", "service.manage is disabled by the local helper policy")
	}
	if !unitRE.MatchString(unit) || !s.policy.unitAllowed(unit) {
		return nil, codeErr("policy_denied", "unit is not in the local allowlist")
	}
	return s.ops.ServiceAction(ctx, unit, action)
}

func (s *Service) containerAction(ctx context.Context, id, action string) (any, error) {
	if !s.policy.AllowContainerManage {
		return nil, codeErr("policy_denied", "container.manage is disabled by the local helper policy")
	}
	if !containerIDRE.MatchString(id) {
		return nil, codeErr("validation_failed", "invalid container id")
	}
	return s.ops.ContainerAction(ctx, id, action)
}

func (s *Service) processSignal(ctx context.Context, params map[string]any) (any, error) {
	if !s.policy.AllowProcessSignal {
		return nil, codeErr("policy_denied", "process.signal is disabled by the local helper policy")
	}
	pid, ok := params["pid"].(float64)
	startAt, ok2 := params["start_time"].(float64)
	if !ok || !ok2 || int(pid) <= 1 || startAt <= 0 {
		return nil, codeErr("validation_failed", "pid and start_time are required")
	}
	return s.ops.ProcessSignal(ctx, int(pid), int64(startAt))
}

// Terminal is the M2a interactive terminal stream. Policy, peer credentials,
// the first "open" frame and the shell/size validation are enforced by the
// helper before any PTY is created.
func (s *Service) Terminal(stream helperv1.Helper_TerminalServer) error {
	return s.serveTerminalStream(stream)
}
