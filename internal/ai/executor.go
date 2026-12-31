package ai

import (
	"context"
	"encoding/json"
	"errors"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/mkzhou1991/micro-ops/internal/api"
	"github.com/mkzhou1991/micro-ops/internal/audit"
	"github.com/mkzhou1991/micro-ops/internal/auth"
)

const toolCacheTTL = 30 * time.Second

// ToolCallRecord is persisted to ai.tool_calls alongside the assistant message.
type ToolCallRecord struct {
	ID           string
	ToolName     string
	ArgsRedacted map[string]any
	ResultMeta   map[string]any
	DurationMS   int64
	Truncated    bool
	CreatedAt    time.Time
}

type toolCacheEntry struct {
	expires time.Time
	result  ToolResult
}

// Executor adds per-server 30s de-duplication of identical tool+arguments
// calls and fail-closed audit logging (AI_TOOL_CALL). If audit cannot be
// written, the tool data is suppressed and replaced by an audit_failed error.
type Executor struct {
	srv   *api.Server
	reg   *Registry
	mu    sync.Mutex
	cache map[string]toolCacheEntry
}

func NewExecutor(srv *api.Server, reg *Registry) *Executor {
	return &Executor{srv: srv, reg: reg, cache: map[string]toolCacheEntry{}}
}

func (e *Executor) cacheKey(p *auth.Principal, name string, args map[string]any) string {
	raw, _ := json.Marshal(args)
	user := ""
	role := ""
	scope := ""
	if p != nil {
		user = p.UserID
		role = p.Role
		if !p.HasGlobalScope() {
			scope = strings.Join(sortedKeys(p.ScopeGroups), ",")
		} else {
			scope = "*"
		}
	}
	return user + "|" + role + "|" + scope + "|" + name + "|" + string(raw)
}

func (e *Executor) cacheGet(key string, now time.Time) (ToolResult, bool) {
	e.mu.Lock()
	defer e.mu.Unlock()
	entry, ok := e.cache[key]
	if !ok {
		return ToolResult{}, false
	}
	if !now.Before(entry.expires) {
		delete(e.cache, key)
		return ToolResult{}, false
	}
	return entry.result, true
}

func (e *Executor) cachePut(key string, res ToolResult, now time.Time) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if len(e.cache) > 512 {
		for k, v := range e.cache {
			if !now.Before(v.expires) {
				delete(e.cache, k)
			}
		}
		if len(e.cache) > 1024 {
			e.cache = map[string]toolCacheEntry{}
		}
	}
	e.cache[key] = toolCacheEntry{expires: now.Add(toolCacheTTL), result: res}
}

// Run executes one tool call (with RBAC/scope/schema enforcement in Registry),
// audits it fail-closed, and returns a record suitable for ai.tool_calls.
func (e *Executor) Run(ctx context.Context, p *auth.Principal, conversationID, messageID, name string, args map[string]any) (ToolResult, ToolCallRecord, *ToolError) {
	_ = conversationID
	_ = messageID
	started := time.Now().UTC()
	if args == nil {
		args = map[string]any{}
	}
	argsClean := sanitizeArgs(args)
	callID := newID("tc")

	var result ToolResult
	var terr *ToolError
	cached := false
	if e.reg == nil {
		terr = &ToolError{Code: "tool_unavailable", Message: "工具注册表不可用"}
	} else {
		key := e.cacheKey(p, name, args)
		if hit, ok := e.cacheGet(key, started); ok {
			result = hit
			cached = true
		} else {
			res, err := e.reg.Execute(ctx, p, name, args)
			if err != nil {
				terr = toolErrFrom(err)
			} else {
				result = res
				e.cachePut(key, res, started)
			}
		}
	}
	duration := time.Since(started).Milliseconds()
	hostID := result.HostID
	if hostID == "" {
		if v, ok := args["host_id"].(string); ok {
			hostID = v
		}
	}
	resultCount := 0
	truncated := false
	if terr == nil {
		resultCount = result.ResultCount
		truncated = result.Truncated
	}

	// Audit AI_TOOL_CALL with only tool name, host, duration, truncated and
	// result count. Never raw args, logs, results or keys.
	ev := audit.FromPrincipal(p, "AI_TOOL_CALL", "tool", name, hostID)
	ev.DurationMS = duration
	ev.Params = map[string]any{
		"tool_name": name, "host_id": hostID, "duration_ms": duration,
		"truncated": truncated, "result_count": resultCount,
	}
	if terr != nil {
		ev.Result = "error"
		ev.ResultCode = terr.Code
	} else {
		ev.Result = "success"
	}
	var auditErr error
	if e.srv == nil || e.srv.Store == nil || e.srv.Store.Pool == nil {
		auditErr = errors.New("audit store unavailable")
	} else {
		auditErr = audit.Log(ctx, e.srv.Store.Pool, ev)
	}
	if auditErr != nil {
		terr = &ToolError{Code: "audit_failed", Message: "AI_TOOL_CALL 审计写入失败，工具结果已阻止"}
		result = ToolResult{}
		resultCount = 0
		truncated = false
	}

	meta := map[string]any{"result_count": resultCount, "cached": cached && terr == nil}
	if terr != nil {
		meta["error_code"] = terr.Code
		meta["result_count"] = 0
		meta["cached"] = false
	}
	rec := ToolCallRecord{
		ID: callID, ToolName: name, ArgsRedacted: argsClean, ResultMeta: meta,
		DurationMS: duration, Truncated: truncated, CreatedAt: started,
	}
	if terr != nil {
		return ToolResult{}, rec, terr
	}
	return result, rec, nil
}

// sortedScopeGroups is a tiny helper for deterministic cache keys/tests.
func sortedScopeGroups(p *auth.Principal) []string {
	if p == nil || p.HasGlobalScope() {
		return []string{}
	}
	out := make([]string, 0, len(p.ScopeGroups))
	for g := range p.ScopeGroups {
		out = append(out, g)
	}
	sort.Strings(out)
	return out
}
