package actions

import (
	"bytes"
	"encoding/json"
	"fmt"
	"strings"
	"unicode/utf8"

	"github.com/mkzhou1991/micro-ops/gen/agentv1"
)

const (
	TargetQueued     = "queued"
	TargetRunning    = "running"
	TargetDispatched = "dispatched"
	TargetSuccess    = "success"
	TargetFailed     = "failed"
	TargetTimeout    = "timeout"
	TargetUnknown    = "unknown"
	TargetCancelled  = "cancelled"

	JobQueued        = "queued"
	JobRunning       = "running"
	JobSuccess       = "success"
	JobPartialFailed = "partial_failed"
	JobFailed        = "failed"
	JobTimeout       = "timeout"
	JobUnknown       = "unknown"
	JobCancelled     = "cancelled"
)

const (
	resultJSONMaxBytes   = 256 * 1024
	outputChunkMaxBytes  = 64 * 1024
	errorMessageMaxBytes = 4096
)

// TargetCounts aggregates job_targets statuses.
type TargetCounts struct {
	Success   int
	Failed    int
	Timeout   int
	Unknown   int
	Cancelled int
	Pending   int
}

func (c TargetCounts) Total() int {
	return c.Success + c.Failed + c.Timeout + c.Unknown + c.Cancelled + c.Pending
}

// FailedCount counts every terminal non-success target.
func (c TargetCounts) FailedCount() int {
	return c.Failed + c.Timeout + c.Unknown + c.Cancelled
}

// CountTargets classifies target statuses. Unknown strings are counted as
// unknown (conservative, never as success).
func CountTargets(statuses []string) TargetCounts {
	var c TargetCounts
	for _, s := range statuses {
		switch s {
		case TargetSuccess:
			c.Success++
		case TargetFailed:
			c.Failed++
		case TargetTimeout:
			c.Timeout++
		case TargetUnknown:
			c.Unknown++
		case TargetCancelled:
			c.Cancelled++
		case TargetQueued, TargetRunning, TargetDispatched:
			c.Pending++
		default:
			c.Unknown++
		}
	}
	return c
}

func HasPendingStatus(statuses []string) bool {
	return CountTargets(statuses).Pending > 0
}

// DeriveJobStatus derives the parent job status from all target statuses.
// When any target is still queued/running/dispatched it returns running; the
// caller keeps an already-cancelled parent unchanged while work drains.
func DeriveJobStatus(statuses []string, cancelRequested bool) string {
	c := CountTargets(statuses)
	if c.Pending > 0 {
		return JobRunning
	}
	if c.Total() == 0 {
		return JobUnknown
	}
	if cancelRequested && c.Success != c.Total() {
		return JobCancelled
	}
	if c.Unknown > 0 {
		return JobUnknown
	}
	if c.Cancelled > 0 {
		if c.Success > 0 {
			if cancelRequested {
				return JobCancelled
			}
			return JobPartialFailed
		}
		return JobCancelled
	}
	if c.Success == c.Total() {
		return JobSuccess
	}
	if c.Timeout > 0 && c.Failed == 0 && c.Success == 0 {
		return JobTimeout
	}
	if c.Success > 0 {
		return JobPartialFailed
	}
	if c.Failed > 0 || c.Timeout > 0 {
		return JobFailed
	}
	return JobUnknown
}

// SummarizeJob renders a human-readable status summary for a job.
func SummarizeJob(status string, c TargetCounts) string {
	total := c.Total()
	failed := c.FailedCount()
	if c.Pending > 0 {
		verb := "执行中"
		if status == JobCancelled {
			verb = "取消中"
		}
		return fmt.Sprintf("%s：%d 个成功，%d 个待结束，%d 个未成功（共 %d 个目标）", verb, c.Success, c.Pending, failed, total)
	}
	switch status {
	case JobSuccess:
		return fmt.Sprintf("全部成功：%d/%d 个目标完成", c.Success, total)
	case JobPartialFailed:
		return fmt.Sprintf("部分失败：%d 个成功，%d 个未成功（共 %d 个目标）", c.Success, failed, total)
	case JobFailed:
		return fmt.Sprintf("执行失败：%d 个目标失败（共 %d 个目标）", failed, total)
	case JobTimeout:
		return fmt.Sprintf("执行超时：%d 个目标超时（共 %d 个目标，未自动重试）", c.Timeout, total)
	case JobUnknown:
		return fmt.Sprintf("结果未知：%d 个目标待人工确认，%d 个成功（共 %d 个目标；未自动重放）", c.Unknown, c.Success, total)
	case JobCancelled:
		return fmt.Sprintf("已取消：%d 个成功，%d 个未成功（共 %d 个目标）", c.Success, failed, total)
	default:
		return fmt.Sprintf("任务状态 %s：%d 个成功，%d 个未成功（共 %d 个目标）", status, c.Success, failed, total)
	}
}

type targetOutputLine struct {
	Stream string
	Chunk  string
}

// targetOutcome is the pure result of one target execution attempt.
type targetOutcome struct {
	Status       string
	ExitCode     *int32
	ErrorCode    string
	ErrorMessage string
	ResultJSON   string
	Outputs      []targetOutputLine
	AbortJob     bool
	Skip         bool
}

func int32Ptr(v int32) *int32 { return &v }

// classifyActionResult maps an Agent ActionResult to a target outcome. Only
// "success" is success; an explicit "failed" is a definitive failure; unknown
// or missing statuses stay unknown and abort remaining undelivered targets.
func classifyActionResult(res *agentv1.ActionResult) targetOutcome {
	if res == nil {
		return targetOutcome{Status: TargetUnknown, ErrorCode: "result_unknown",
			ErrorMessage: "Agent 未返回结果，结果未知，未自动重放", ResultJSON: "{}", AbortJob: true}
	}
	switch res.Status {
	case "success":
		return targetOutcome{Status: TargetSuccess, ExitCode: int32Ptr(res.ExitCode), ResultJSON: res.ResultJson}
	case "failed":
		ec := strings.TrimSpace(res.ErrorCode)
		if ec == "" {
			ec = "action_failed"
		}
		return targetOutcome{Status: TargetFailed, ExitCode: int32Ptr(res.ExitCode), ErrorCode: ec,
			ErrorMessage: res.Message, ResultJSON: res.ResultJson}
	case "cancelled", "canceled":
		return targetOutcome{Status: TargetCancelled, ExitCode: int32Ptr(res.ExitCode), ErrorCode: "cancelled",
			ErrorMessage: res.Message, ResultJSON: res.ResultJson, AbortJob: true}
	default:
		ec := strings.TrimSpace(res.ErrorCode)
		if ec == "" {
			ec = "result_unknown"
		}
		msg := res.Message
		if msg == "" {
			msg = fmt.Sprintf("Agent 返回未知状态 %q，结果未知", res.Status)
		}
		return targetOutcome{Status: TargetUnknown, ErrorCode: ec, ErrorMessage: msg,
			ResultJSON: res.ResultJson, AbortJob: true}
	}
}

// truncateUTF8 truncates a string at a valid UTF-8 boundary with a suffix.
func truncateUTF8(s string, max int) string {
	if max <= 0 || len(s) <= max {
		return s
	}
	const suffix = "…[truncated]"
	if max <= len(suffix) {
		cut := max
		for cut > 0 && !utf8.RuneStart(s[cut]) {
			cut--
		}
		return s[:cut]
	}
	cut := max - len(suffix)
	for cut > 0 && !utf8.RuneStart(s[cut]) {
		cut--
	}
	return s[:cut] + suffix
}

// normalizeResultJSON guarantees a valid JSON value for the jsonb column.
func normalizeResultJSON(raw string, max int) []byte {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return []byte("{}")
	}
	if max > 0 && len(trimmed) > max {
		wrapped, _ := json.Marshal(map[string]any{"truncated": true, "raw": truncateUTF8(trimmed, max)})
		return wrapped
	}
	if !json.Valid([]byte(trimmed)) {
		wrapped, _ := json.Marshal(map[string]any{"raw": truncateUTF8(trimmed, max)})
		return wrapped
	}
	var compact bytes.Buffer
	if err := json.Compact(&compact, []byte(trimmed)); err == nil {
		return compact.Bytes()
	}
	return []byte("{}")
}

// buildTargetOutputs converts the outcome to bounded job_target_outputs rows.
func buildTargetOutputs(o targetOutcome) []targetOutputLine {
	out := make([]targetOutputLine, 0, 2)
	if o.Outputs != nil {
		for _, line := range o.Outputs {
			out = append(out, targetOutputLine{Stream: line.Stream, Chunk: truncateUTF8(line.Chunk, outputChunkMaxBytes)})
		}
		return out
	}
	if msg := strings.TrimSpace(o.ErrorMessage); msg != "" {
		out = append(out, targetOutputLine{Stream: "stderr", Chunk: truncateUTF8(msg, outputChunkMaxBytes)})
	}
	raw := strings.TrimSpace(o.ResultJSON)
	if raw != "" && raw != "{}" && raw != "null" {
		out = append(out, targetOutputLine{Stream: "stdout", Chunk: truncateUTF8(raw, outputChunkMaxBytes)})
	}
	return out
}
