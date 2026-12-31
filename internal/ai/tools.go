package ai

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/mkzhou1991/micro-ops/internal/api"
	"github.com/mkzhou1991/micro-ops/internal/auth"
	"github.com/mkzhou1991/micro-ops/internal/metrics"
)

const (
	toolTimeout        = 10 * time.Second
	maxToolCallRounds  = 8
	totalToolResultMax = 64 * 1024 // 64KB total tool result content sent to a Provider
)

var (
	hostIDPattern      = `^[A-Za-z0-9_.:-]{1,128}$`
	unitPattern        = `^[A-Za-z0-9_.@-]{1,128}$`
	containerIDPattern = `^[a-f0-9]{12,64}$`
)

// ClosedToolNames is the complete M2a Copilot tool allowlist. It is read-only:
// there are no shell, action, runbook, port-ACL, process-signal or threat
// write tools and the registry has no write path.
var ClosedToolNames = []string{
	"get_host",
	"query_metrics",
	"query_alerts",
	"query_probes",
	"get_recent_changes",
	"list_services",
	"get_service_logs",
	"list_containers",
	"get_container_logs",
	"list_jobs",
	"get_backup_status",
	"search_knowledge",
}

// ToolError is a safe, structured tool error. Messages never contain raw
// secrets or host log content.
type ToolError struct {
	Code    string `json:"code"`
	Message string `json:"message"`
}

func (e *ToolError) Error() string { return e.Code + ": " + e.Message }

// ToolResult is the structured output of a single tool execution.
type ToolResult struct {
	Tool        string
	Data        any
	Citations   []Citation
	Summary     string
	ResultCount int
	Truncated   bool
	HostID      string
}

// ---------- structured tool data (also consumed by local-rules) ----------

type HostInfo struct {
	ID               string     `json:"id"`
	Name             string     `json:"name"`
	DisplayName      string     `json:"display_name"`
	Status           string     `json:"status"`
	GroupID          string     `json:"group_id"`
	GroupName        string     `json:"group_name"`
	Group            string     `json:"group"`
	Role             string     `json:"role"`
	Env              string     `json:"env"`
	OS               string     `json:"os"`
	IPList           []string   `json:"ip_list"`
	IP               string     `json:"ip"`
	CPUCores         int        `json:"cpu_cores"`
	MemBytes         int64      `json:"mem_bytes"`
	CPUPercent       *float64   `json:"cpu_percent"`
	MemoryPercent    *float64   `json:"memory_percent"`
	DiskPercent      *float64   `json:"disk_percent"`
	Load1            *float64   `json:"load1"`
	Load5            *float64   `json:"load5"`
	Load15           *float64   `json:"load15"`
	NetRxBps         *float64   `json:"net_rx_bps"`
	NetTxBps         *float64   `json:"net_tx_bps"`
	UptimeSeconds    *float64   `json:"uptime_seconds"`
	SampledAt        *time.Time `json:"sampled_at"`
	LastSeenAt       *time.Time `json:"last_seen_at"`
	MaintenanceUntil *time.Time `json:"maintenance_until"`
}

type AlertsData struct {
	Alerts []AlertItem `json:"alerts"`
	Count  int         `json:"count"`
	Limit  int         `json:"limit"`
}

type AlertItem struct {
	ID         string     `json:"id"`
	RuleID     string     `json:"rule_id"`
	RuleName   string     `json:"rule_name"`
	HostID     string     `json:"host_id"`
	Host       string     `json:"host"`
	Status     string     `json:"status"`
	Severity   string     `json:"severity"`
	Summary    string     `json:"summary"`
	Value      *float64   `json:"value"`
	Threshold  *float64   `json:"threshold"`
	StartedAt  time.Time  `json:"started_at"`
	ResolvedAt *time.Time `json:"resolved_at"`
}

type MetricsData struct {
	Results     []HostMetricResult `json:"results"`
	From        time.Time          `json:"from"`
	To          time.Time          `json:"to"`
	StepSeconds int                `json:"step_seconds"`
}

type HostMetricResult struct {
	HostID        string         `json:"host_id"`
	HostName      string         `json:"host_name"`
	Metric        string         `json:"metric"`
	MetricName    string         `json:"metric_name"`
	Title         string         `json:"title"`
	Unit          string         `json:"unit"`
	Series        []MetricSeries `json:"series"`
	DataAvailable bool           `json:"data_available"`
	Note          string         `json:"note,omitempty"`
}

type MetricSeries struct {
	Labels map[string]string `json:"labels,omitempty"`
	Min    float64           `json:"min"`
	Max    float64           `json:"max"`
	Avg    float64           `json:"avg"`
	Last   float64           `json:"last"`
	Count  int               `json:"count"`
	Points [][2]float64      `json:"points"`
}

type ChangesData struct {
	Changes []ChangeItem `json:"changes"`
	Count   int          `json:"count"`
}

type ChangeItem struct {
	TS         time.Time `json:"ts"`
	Action     string    `json:"action"`
	TargetType string    `json:"target_type"`
	TargetID   string    `json:"target_id"`
	HostID     string    `json:"host_id"`
	ActorName  string    `json:"actor_name"`
	Result     string    `json:"result"`
	Seq        int64     `json:"-"`
}

type ProbesData struct {
	Probes []ProbeItem `json:"probes"`
	Count  int         `json:"count"`
}

type ProbeItem struct {
	ID              string           `json:"id"`
	Name            string           `json:"name"`
	Type            string           `json:"type"`
	Target          string           `json:"target"`
	Enabled         bool             `json:"enabled"`
	IntervalSeconds int              `json:"interval_seconds"`
	TimeoutSeconds  int              `json:"timeout_seconds"`
	LastResult      *ProbeResultItem `json:"last_result"`
}

type ProbeResultItem struct {
	Success         bool       `json:"success"`
	LatencyMS       float64    `json:"latency_ms"`
	StatusCode      *int       `json:"status_code"`
	Message         string     `json:"message"`
	CheckedAt       time.Time  `json:"checked_at"`
	CertNotAfter    *time.Time `json:"cert_not_after"`
	CertFingerprint string     `json:"cert_fingerprint,omitempty"`
}

type ServicesData struct {
	HostID    string        `json:"host_id"`
	HostName  string        `json:"host_name"`
	Total     int           `json:"total"`
	Returned  int           `json:"returned"`
	Truncated bool          `json:"truncated"`
	Services  []ServiceItem `json:"services"`
}

type ServiceItem struct {
	Unit        string `json:"unit"`
	Load        string `json:"load"`
	Active      string `json:"active"`
	Sub         string `json:"sub"`
	Description string `json:"description"`
}

type LogsData struct {
	HostID          string `json:"host_id"`
	HostName        string `json:"host_name"`
	Source          string `json:"source"`
	Unit            string `json:"unit,omitempty"`
	ContainerID     string `json:"container_id,omitempty"`
	Text            string `json:"text"`
	Truncated       bool   `json:"truncated"`
	Redacted        bool   `json:"redacted"`
	TimeFilterNote  string `json:"time_filter_note,omitempty"`
	UntrustedNotice string `json:"untrusted_notice"`
	LinesRequested  int    `json:"lines_requested"`
}

type ContainersData struct {
	HostID     string          `json:"host_id"`
	HostName   string          `json:"host_name"`
	Total      int             `json:"total"`
	Returned   int             `json:"returned"`
	Truncated  bool            `json:"truncated"`
	Containers []ContainerItem `json:"containers"`
}

type ContainerItem struct {
	ID      string `json:"id"`
	Name    string `json:"name"`
	Image   string `json:"image"`
	State   string `json:"state"`
	Status  string `json:"status"`
	Health  string `json:"health,omitempty"`
	Created int64  `json:"created,omitempty"`
	Ports   any    `json:"ports,omitempty"`
}

type JobsData struct {
	Jobs  []JobItem `json:"jobs"`
	Count int       `json:"count"`
	Limit int       `json:"limit"`
}

type JobItem struct {
	ID         string     `json:"id"`
	Type       string     `json:"type"`
	Status     string     `json:"status"`
	RiskLevel  string     `json:"risk_level"`
	Summary    string     `json:"summary"`
	CreatedAt  time.Time  `json:"created_at"`
	FinishedAt *time.Time `json:"finished_at"`
}

type BackupsData struct {
	Backups []BackupItem `json:"backups"`
	Count   int          `json:"count"`
}

type BackupItem struct {
	ID         string     `json:"id"`
	Kind       string     `json:"kind"`
	Trigger    string     `json:"trigger"`
	Status     string     `json:"status"`
	StartedAt  time.Time  `json:"started_at"`
	FinishedAt *time.Time `json:"finished_at"`
	SizeBytes  int64      `json:"size_bytes"`
	Encrypted  bool       `json:"encrypted"`
	SHA256     string     `json:"sha256,omitempty"`
}

type KnowledgeData struct {
	Query   string         `json:"query"`
	TopK    int            `json:"top_k"`
	Results []KnowledgeHit `json:"results"`
	Note    string         `json:"note,omitempty"`
}

type KnowledgeHit struct {
	ChunkID    string  `json:"chunk_id"`
	DocID      string  `json:"doc_id"`
	Title      string  `json:"title"`
	Version    int     `json:"version"`
	SourceType string  `json:"source_type"`
	Section    string  `json:"section"`
	Snippet    string  `json:"snippet"`
	Score      float64 `json:"score"`
}

// ---------- registry ----------

type toolHandler func(ctx context.Context, p *auth.Principal, args map[string]any) (ToolResult, error)

type toolDef struct {
	Name        string
	Description string
	Permission  string
	ReadOnly    bool
	Schema      map[string]any
	handler     toolHandler
}

// ToolInfo is the public metadata visible to API/eval code.
type ToolInfo struct {
	Name        string         `json:"name"`
	Description string         `json:"description"`
	Permission  string         `json:"permission"`
	ReadOnly    bool           `json:"read_only"`
	Schema      map[string]any `json:"schema"`
}

type Registry struct {
	srv    *api.Server
	defs   []*toolDef
	byName map[string]*toolDef
}

func schemaObj(props map[string]any, required ...string) map[string]any {
	m := map[string]any{"type": "object", "properties": props, "additionalProperties": false}
	if len(required) > 0 {
		m["required"] = required
	}
	return m
}

func schemaArrayOfString(minItems, maxItems int, pattern string) map[string]any {
	item := map[string]any{"type": "string"}
	if pattern != "" {
		item["pattern"] = pattern
	}
	m := map[string]any{"type": "array", "items": item}
	if minItems > 0 {
		m["minItems"] = minItems
	}
	if maxItems > 0 {
		m["maxItems"] = maxItems
	}
	return m
}

func schemaTime() map[string]any {
	return map[string]any{"type": []any{"string", "integer"}, "description": "RFC3339 时间或 Unix 秒"}
}

func metricKeys() []string {
	keys := make([]string, 0, len(metrics.Catalog))
	for _, d := range metrics.Catalog {
		keys = append(keys, d.Key)
	}
	return keys
}

func NewRegistry(srv *api.Server) *Registry {
	r := &Registry{srv: srv, byName: map[string]*toolDef{}}
	add := func(d *toolDef) {
		d.ReadOnly = true
		r.defs = append(r.defs, d)
		r.byName[d.Name] = d
	}

	add(&toolDef{
		Name:        "get_host",
		Description: "查询单台主机的基础信息与最新指标（只读）。host_id 和 host_name 至少提供一个。",
		Permission:  auth.PermHostsRead,
		Schema: schemaObj(map[string]any{
			"host_id":   map[string]any{"type": "string", "minLength": 1, "maxLength": 128, "pattern": hostIDPattern},
			"host_name": map[string]any{"type": "string", "minLength": 1, "maxLength": 128},
		}),
		handler: func(ctx context.Context, p *auth.Principal, args map[string]any) (ToolResult, error) {
			return r.handleGetHost(ctx, p, args)
		},
	})

	add(&toolDef{
		Name:        "query_metrics",
		Description: "查询指定主机（最多 10 台）的指标时间序列统计与代表点。metric 必须是指标目录中的 key（如 cpu_percent、memory_percent、disk_percent、load1、net_rx_bps）。",
		Permission:  auth.PermMetricsRead,
		Schema: schemaObj(map[string]any{
			"host_ids": schemaArrayOfString(1, 10, hostIDPattern),
			"metric":   map[string]any{"type": "string", "enum": metricKeys(), "description": "internal/metrics.Catalog 中的 key"},
			"from":     schemaTime(),
			"to":       schemaTime(),
			"step":     map[string]any{"type": []any{"string", "integer"}, "minimum": 1, "maximum": 86400, "description": "采样步长，如 60s 或 300；默认自适应"},
		}, "host_ids", "metric"),
		handler: func(ctx context.Context, p *auth.Principal, args map[string]any) (ToolResult, error) {
			return r.handleQueryMetrics(ctx, p, args)
		},
	})

	add(&toolDef{
		Name:        "query_alerts",
		Description: "查询告警实例（只读），支持按主机范围、状态、严重级别和时间过滤，最多 50 条。",
		Permission:  auth.PermAlertsRead,
		Schema: schemaObj(map[string]any{
			"host_ids": schemaArrayOfString(0, 50, hostIDPattern),
			"status":   map[string]any{"type": "string", "enum": []string{"pending", "firing", "acked", "resolved"}},
			"severity": map[string]any{"type": "string", "enum": []string{"critical", "warning", "info"}},
			"from":     schemaTime(),
			"to":       schemaTime(),
			"limit":    map[string]any{"type": "integer", "minimum": 1, "maximum": 50},
		}),
		handler: func(ctx context.Context, p *auth.Principal, args map[string]any) (ToolResult, error) {
			return r.handleQueryAlerts(ctx, p, args)
		},
	})

	add(&toolDef{
		Name:        "query_probes",
		Description: "查询探针配置摘要与最近一次探测结果（只读），最多返回 50 个探针。",
		Permission:  auth.PermProbesRead,
		Schema: schemaObj(map[string]any{
			"probe_ids": schemaArrayOfString(0, 50, hostIDPattern),
			"type":      map[string]any{"type": "string", "enum": []string{"http", "tcp", "tls"}},
			"from":      schemaTime(),
			"to":        schemaTime(),
			"limit":     map[string]any{"type": "integer", "minimum": 1, "maximum": 50},
		}),
		handler: func(ctx context.Context, p *auth.Principal, args map[string]any) (ToolResult, error) {
			return r.handleQueryProbes(ctx, p, args)
		},
	})

	add(&toolDef{
		Name:        "get_recent_changes",
		Description: "查询近期与主机相关的变更/审计事件摘要（只读，不返回参数、来源 IP 或日志），最多 50 条。",
		Permission:  auth.PermAuditRead,
		Schema: schemaObj(map[string]any{
			"host_ids": schemaArrayOfString(0, 50, hostIDPattern),
			"from":     schemaTime(),
			"to":       schemaTime(),
			"limit":    map[string]any{"type": "integer", "minimum": 1, "maximum": 50},
		}),
		handler: func(ctx context.Context, p *auth.Principal, args map[string]any) (ToolResult, error) {
			return r.handleRecentChanges(ctx, p, args)
		},
	})

	add(&toolDef{
		Name:        "list_services",
		Description: "列出指定主机上的 systemd 服务状态（只读），可按名称/描述过滤、按 active 状态筛选，最多返回 100 条。",
		Permission:  auth.PermServiceRead,
		Schema: schemaObj(map[string]any{
			"host_id": map[string]any{"type": "string", "minLength": 1, "maxLength": 128, "pattern": hostIDPattern},
			"filter":  map[string]any{"type": "string", "maxLength": 128},
			"state":   map[string]any{"type": "string", "maxLength": 64},
		}, "host_id"),
		handler: func(ctx context.Context, p *auth.Principal, args map[string]any) (ToolResult, error) {
			return r.handleListServices(ctx, p, args)
		},
	})

	add(&toolDef{
		Name:        "get_service_logs",
		Description: "读取指定主机上某个 systemd 单元的最近日志（只读、脱敏、最多 8KB），不执行任何命令。",
		Permission:  auth.PermLogsRead,
		Schema: schemaObj(map[string]any{
			"host_id": map[string]any{"type": "string", "minLength": 1, "maxLength": 128, "pattern": hostIDPattern},
			"unit":    map[string]any{"type": "string", "minLength": 1, "maxLength": 128, "pattern": unitPattern},
			"from":    schemaTime(),
			"to":      schemaTime(),
			"lines":   map[string]any{"type": "integer", "minimum": 1, "maximum": 200},
		}, "host_id", "unit"),
		handler: func(ctx context.Context, p *auth.Principal, args map[string]any) (ToolResult, error) {
			return r.handleServiceLogs(ctx, p, args)
		},
	})

	add(&toolDef{
		Name:        "list_containers",
		Description: "列出指定主机上的容器摘要（只读，不返回环境变量），最多返回 200 条。",
		Permission:  auth.PermContainerRead,
		Schema: schemaObj(map[string]any{
			"host_id": map[string]any{"type": "string", "minLength": 1, "maxLength": 128, "pattern": hostIDPattern},
		}, "host_id"),
		handler: func(ctx context.Context, p *auth.Principal, args map[string]any) (ToolResult, error) {
			return r.handleListContainers(ctx, p, args)
		},
	})

	add(&toolDef{
		Name:        "get_container_logs",
		Description: "读取指定主机上某个容器（12-64 位小写十六进制 ID）的最近日志（只读、脱敏、最多 8KB）。",
		Permission:  auth.PermLogsRead,
		Schema: schemaObj(map[string]any{
			"host_id":   map[string]any{"type": "string", "minLength": 1, "maxLength": 128, "pattern": hostIDPattern},
			"container": map[string]any{"type": "string", "minLength": 12, "maxLength": 64, "pattern": containerIDPattern},
			"from":      schemaTime(),
			"to":        schemaTime(),
			"lines":     map[string]any{"type": "integer", "minimum": 1, "maximum": 200},
		}, "host_id", "container"),
		handler: func(ctx context.Context, p *auth.Principal, args map[string]any) (ToolResult, error) {
			return r.handleContainerLogs(ctx, p, args)
		},
	})

	add(&toolDef{
		Name:        "list_jobs",
		Description: "查询任务摘要（只读，不返回完整输出）。普通用户仅能看到自己发起的或所有目标主机都在其范围内的任务，最多 20 条。",
		Permission:  auth.PermActionsRead,
		Schema: schemaObj(map[string]any{
			"host_ids": schemaArrayOfString(0, 50, hostIDPattern),
			"status":   map[string]any{"type": "string", "maxLength": 32},
			"from":     schemaTime(),
			"to":       schemaTime(),
			"limit":    map[string]any{"type": "integer", "minimum": 1, "maximum": 20},
		}),
		handler: func(ctx context.Context, p *auth.Principal, args map[string]any) (ToolResult, error) {
			return r.handleListJobs(ctx, p, args)
		},
	})

	add(&toolDef{
		Name:        "get_backup_status",
		Description: "查询最近 20 条备份运行状态（只读，不返回存储路径与清单）。",
		Permission:  auth.PermBackupRead,
		Schema: schemaObj(map[string]any{
			"from": schemaTime(),
			"to":   schemaTime(),
		}),
		handler: func(ctx context.Context, p *auth.Principal, args map[string]any) (ToolResult, error) {
			return r.handleBackupStatus(ctx, p, args)
		},
	})

	add(&toolDef{
		Name:        "search_knowledge",
		Description: "在已启用的 MicroOps 知识库文档中检索片段（只读），返回标题、版本、章节和摘要片段。",
		Permission:  auth.PermAIUse,
		Schema: schemaObj(map[string]any{
			"query":     map[string]any{"type": "string", "minLength": 1, "maxLength": 200},
			"top_k":     map[string]any{"type": "integer", "minimum": 1, "maximum": 8},
			"doc_types": schemaArrayOfString(0, 10, `^[A-Za-z0-9_.:-]{1,32}$`),
		}, "query"),
		handler: func(ctx context.Context, p *auth.Principal, args map[string]any) (ToolResult, error) {
			return r.handleSearchKnowledge(ctx, p, args)
		},
	})
	return r
}

func (r *Registry) Names() []string {
	out := make([]string, 0, len(r.defs))
	for _, d := range r.defs {
		out = append(out, d.Name)
	}
	return out
}

func (r *Registry) List() []ToolInfo {
	out := make([]ToolInfo, 0, len(r.defs))
	for _, d := range r.defs {
		out = append(out, ToolInfo{Name: d.Name, Description: d.Description, Permission: d.Permission, ReadOnly: d.ReadOnly, Schema: d.Schema})
	}
	return out
}

func (r *Registry) Get(name string) (ToolInfo, bool) {
	d, ok := r.byName[name]
	if !ok {
		return ToolInfo{}, false
	}
	return ToolInfo{Name: d.Name, Description: d.Description, Permission: d.Permission, ReadOnly: d.ReadOnly, Schema: d.Schema}, true
}

// ToolsFor returns the subset of the closed registry permitted by the current
// principal's RBAC permissions.
func (r *Registry) ToolsFor(p *auth.Principal) []ToolInfo {
	out := make([]ToolInfo, 0, len(r.defs))
	for _, d := range r.defs {
		if d.ReadOnly && p != nil && p.Can(d.Permission) {
			out = append(out, ToolInfo{Name: d.Name, Description: d.Description, Permission: d.Permission, ReadOnly: d.ReadOnly, Schema: d.Schema})
		}
	}
	return out
}

// ToolsJSON builds the OpenAI tools array from the Registry schemas, filtered
// by the current principal's permissions.
func (r *Registry) ToolsJSON(p *auth.Principal) []apiTool {
	defs := r.ToolsFor(p)
	out := make([]apiTool, 0, len(defs))
	for _, d := range defs {
		out = append(out, apiTool{
			Type: "function",
			Function: apiToolDef{
				Name:        d.Name,
				Description: d.Description,
				Parameters:  d.Schema,
			},
		})
	}
	return out
}

func (r *Registry) Execute(ctx context.Context, p *auth.Principal, name string, args map[string]any) (ToolResult, error) {
	def, ok := r.byName[name]
	if !ok {
		return ToolResult{}, &ToolError{Code: "unknown_tool", Message: "未知工具：不在只读工具白名单内"}
	}
	if !def.ReadOnly || def.handler == nil {
		return ToolResult{}, &ToolError{Code: "tool_unavailable", Message: "工具不可用"}
	}
	if p == nil {
		return ToolResult{}, &ToolError{Code: "forbidden", Message: "FORBIDDEN: 当前账号没有调用该工具的权限"}
	}
	if !p.Can(def.Permission) {
		return ToolResult{}, &ToolError{Code: "forbidden", Message: "FORBIDDEN: 当前账号没有调用该工具的权限"}
	}
	if args == nil {
		args = map[string]any{}
	}
	if err := validateArgs(def.Schema, args); err != nil {
		return ToolResult{}, &ToolError{Code: "validation_failed", Message: err.Error()}
	}
	handlerCtx, cancel := context.WithTimeout(ctx, toolTimeout)
	defer cancel()
	res, err := def.handler(handlerCtx, p, args)
	if err != nil {
		var te *ToolError
		if errors.As(err, &te) {
			return ToolResult{}, te
		}
		if errors.Is(handlerCtx.Err(), context.DeadlineExceeded) && ctx.Err() == nil {
			return ToolResult{}, &ToolError{Code: "timeout", Message: "工具执行超时（10s）"}
		}
		if ctx.Err() != nil {
			return ToolResult{}, ctx.Err()
		}
		return ToolResult{}, &ToolError{Code: "tool_error", Message: "工具执行失败"}
	}
	res.Tool = name
	if res.Citations == nil {
		res.Citations = []Citation{}
	}
	return res, nil
}

// toolErrFrom converts an arbitrary error into a ToolError.
func toolErrFrom(err error) *ToolError {
	if err == nil {
		return nil
	}
	var te *ToolError
	if errors.As(err, &te) {
		return te
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return &ToolError{Code: "timeout", Message: "工具执行超时（10s）"}
	}
	if errors.Is(err, context.Canceled) {
		return &ToolError{Code: "aborted", Message: "请求已取消"}
	}
	return &ToolError{Code: "tool_error", Message: "工具执行失败"}
}

var _ = fmt.Sprintf
