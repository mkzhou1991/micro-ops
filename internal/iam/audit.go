package iam

import (
	"bytes"
	"context"
	"encoding/csv"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/mkzhou1991/micro-ops/internal/api"
	"github.com/mkzhou1991/micro-ops/internal/audit"
	"github.com/mkzhou1991/micro-ops/internal/auth"
)

const (
	maxAuditExportRows = 10000
	maxAuditFilterLen  = 128
)

var auditGenesisHash = strings.Repeat("0", 64)

type auditEventDTO struct {
	Seq        int64           `json:"seq"`
	TS         time.Time       `json:"ts"`
	ActorID    string          `json:"actor_id"`
	ActorName  string          `json:"actor_name"`
	ActorType  string          `json:"actor_type"`
	SourceIP   string          `json:"source_ip"`
	Action     string          `json:"action"`
	TargetType string          `json:"target_type"`
	TargetID   string          `json:"target_id"`
	HostID     string          `json:"host_id"`
	ParamsJSON json.RawMessage `json:"params_json"`
	Result     string          `json:"result"`
	ResultCode string          `json:"result_code"`
	DurationMS int64           `json:"duration_ms"`
	JobID      string          `json:"job_id"`
	RequestID  string          `json:"request_id"`
	PrevHash   string          `json:"prev_hash"`
	Hash       string          `json:"hash"`
}

type auditFilters struct {
	Action string
	Actor  string
	Result string
	HostID string
	From   *time.Time
	To     *time.Time
}

func parseAuditTime(raw, name string) (*time.Time, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil, nil
	}
	t, err := time.Parse(time.RFC3339, raw)
	if err != nil {
		return nil, validationError(name + " 必须是 RFC3339 时间")
	}
	t = t.UTC()
	return &t, nil
}

func parseAuditFilters(q url.Values) (auditFilters, error) {
	var f auditFilters
	f.Action = strings.TrimSpace(q.Get("action"))
	f.Actor = strings.TrimSpace(q.Get("actor"))
	f.Result = strings.ToLower(strings.TrimSpace(q.Get("result")))
	f.HostID = strings.TrimSpace(q.Get("host_id"))

	if len(f.Action) > maxAuditFilterLen {
		return f, validationError("action 长度不能超过 128 个字符")
	}
	if len(f.Actor) > maxAuditFilterLen {
		return f, validationError("actor 长度不能超过 128 个字符")
	}
	if len(f.HostID) > maxAuditFilterLen {
		return f, validationError("host_id 长度不能超过 128 个字符")
	}
	if f.Result != "" {
		switch f.Result {
		case "success", "failure", "denied", "error":
		default:
			return f, validationError("result 仅支持 success、failure、denied 或 error")
		}
	}
	var err error
	if f.From, err = parseAuditTime(q.Get("from"), "from"); err != nil {
		return f, err
	}
	if f.To, err = parseAuditTime(q.Get("to"), "to"); err != nil {
		return f, err
	}
	if f.From != nil && f.To != nil && f.From.After(*f.To) {
		return f, validationError("from 不能晚于 to")
	}
	return f, nil
}

// buildAuditWhere applies filters and the caller's host-group scope. Events
// without a host_id are visible to scoped users; events tied to a host are
// visible only when that host belongs to one of the user's groups.
func buildAuditWhere(f auditFilters, p *auth.Principal) (string, []any) {
	conds := make([]string, 0, 8)
	args := make([]any, 0, 8)
	add := func(v any) string {
		args = append(args, v)
		return "$" + strconv.Itoa(len(args))
	}
	if f.Action != "" {
		conds = append(conds, "e.action = "+add(f.Action))
	}
	if f.Actor != "" {
		ph := add(f.Actor)
		conds = append(conds, fmt.Sprintf("(e.actor_id = %s OR e.actor_name = %s)", ph, ph))
	}
	if f.Result != "" {
		conds = append(conds, "e.result = "+add(f.Result))
	}
	if f.HostID != "" {
		conds = append(conds, "e.host_id = "+add(f.HostID))
	}
	if f.From != nil {
		conds = append(conds, "e.ts >= "+add(*f.From))
	}
	if f.To != nil {
		conds = append(conds, "e.ts <= "+add(*f.To))
	}
	if p != nil && !p.HasGlobalScope() {
		ph := add(sortedScopeGroups(p))
		conds = append(conds, fmt.Sprintf(
			"(e.host_id = '' OR EXISTS (SELECT 1 FROM config.hosts scope_h WHERE scope_h.id = e.host_id AND scope_h.group_id = ANY(%s::text[])))", ph))
	}
	if len(conds) == 0 {
		return "", args
	}
	return " WHERE " + strings.Join(conds, " AND "), args
}

const auditSelectColumns = `e.seq, e.ts, e.actor_id, e.actor_name, e.actor_type, e.source_ip,
	e.action, e.target_type, e.target_id, e.host_id, e.params_json, e.result,
	e.result_code, e.duration_ms, e.job_id, e.request_id, e.prev_hash, e.hash`

func scanAuditEvents(rows pgx.Rows) ([]auditEventDTO, error) {
	items := make([]auditEventDTO, 0)
	for rows.Next() {
		var e auditEventDTO
		var paramsRaw []byte
		if err := rows.Scan(&e.Seq, &e.TS, &e.ActorID, &e.ActorName, &e.ActorType, &e.SourceIP,
			&e.Action, &e.TargetType, &e.TargetID, &e.HostID, &paramsRaw, &e.Result,
			&e.ResultCode, &e.DurationMS, &e.JobID, &e.RequestID, &e.PrevHash, &e.Hash); err != nil {
			return nil, err
		}
		e.TS = e.TS.UTC()
		paramsRaw = bytes.TrimSpace(paramsRaw)
		if len(paramsRaw) == 0 || bytes.Equal(paramsRaw, []byte("null")) {
			paramsRaw = []byte("{}")
		}
		e.ParamsJSON = json.RawMessage(append([]byte(nil), paramsRaw...))
		items = append(items, e)
	}
	return items, rows.Err()
}

func queryAuditEvents(ctx context.Context, pool *pgxpool.Pool, f auditFilters, p *auth.Principal, limit, offset int) ([]auditEventDTO, error) {
	where, args := buildAuditWhere(f, p)
	query := `SELECT ` + auditSelectColumns + ` FROM audit.audit_events e` + where + ` ORDER BY e.seq DESC`
	if limit > 0 {
		args = append(args, limit)
		query += fmt.Sprintf(" LIMIT $%d", len(args))
	}
	if offset > 0 {
		args = append(args, offset)
		query += fmt.Sprintf(" OFFSET $%d", len(args))
	}
	rows, err := pool.Query(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	return scanAuditEvents(rows)
}

func (svc *service) handleListAuditEvents(w http.ResponseWriter, r *http.Request) {
	p, ok := principalFrom(r)
	if !ok {
		api.WriteError(w, r, http.StatusUnauthorized, "auth.required", "请先登录")
		return
	}
	q := r.URL.Query()
	page, pageSize, err := parsePagination(q)
	if err != nil {
		svc.fail(w, r, err, "审计事件查询失败")
		return
	}
	filters, err := parseAuditFilters(q)
	if err != nil {
		svc.fail(w, r, err, "审计事件查询失败")
		return
	}
	where, args := buildAuditWhere(filters, p)
	ctx := r.Context()
	var total int
	if err := svc.s.Store.Pool.QueryRow(ctx, `SELECT count(*) FROM audit.audit_events e`+where, args...).Scan(&total); err != nil {
		svc.fail(w, r, err, "审计事件查询失败")
		return
	}
	items, err := queryAuditEvents(ctx, svc.s.Store.Pool, filters, p, pageSize, (page-1)*pageSize)
	if err != nil {
		svc.fail(w, r, err, "审计事件查询失败")
		return
	}
	api.WriteJSON(w, http.StatusOK, map[string]any{
		"items": items, "total": total, "page": page, "page_size": pageSize,
	})
}

var auditCSVHeader = []string{
	"seq", "ts", "actor_name", "actor_type", "source_ip", "action",
	"target_type", "target_id", "host_id", "result", "result_code", "job_id", "hash",
}

// sanitizeCSVCell neutralizes spreadsheet formula injection for cells that
// begin with =, +, - or @.
func sanitizeCSVCell(s string) string {
	if s != "" && strings.ContainsRune("=+-@", rune(s[0])) {
		return "'" + s
	}
	return s
}

func auditCSVRecord(e auditEventDTO) []string {
	return []string{
		sanitizeCSVCell(strconv.FormatInt(e.Seq, 10)),
		sanitizeCSVCell(e.TS.UTC().Format(time.RFC3339Nano)),
		sanitizeCSVCell(e.ActorName),
		sanitizeCSVCell(e.ActorType),
		sanitizeCSVCell(e.SourceIP),
		sanitizeCSVCell(e.Action),
		sanitizeCSVCell(e.TargetType),
		sanitizeCSVCell(e.TargetID),
		sanitizeCSVCell(e.HostID),
		sanitizeCSVCell(e.Result),
		sanitizeCSVCell(e.ResultCode),
		sanitizeCSVCell(e.JobID),
		sanitizeCSVCell(e.Hash),
	}
}

func renderAuditCSV(out io.Writer, events []auditEventDTO) error {
	cw := csv.NewWriter(out)
	if err := cw.Write(auditCSVHeader); err != nil {
		return err
	}
	for _, event := range events {
		if err := cw.Write(auditCSVRecord(event)); err != nil {
			return err
		}
	}
	cw.Flush()
	return cw.Error()
}

func renderAuditJSONL(out io.Writer, events []auditEventDTO) error {
	enc := json.NewEncoder(out)
	for _, event := range events {
		if err := enc.Encode(event); err != nil {
			return err
		}
	}
	return nil
}

func (svc *service) handleExportAuditEvents(w http.ResponseWriter, r *http.Request) {
	p, ok := principalFrom(r)
	if !ok {
		api.WriteError(w, r, http.StatusUnauthorized, "auth.required", "请先登录")
		return
	}
	q := r.URL.Query()
	format := strings.ToLower(strings.TrimSpace(q.Get("format")))
	if format == "" {
		format = "csv"
	}
	if format != "csv" && format != "jsonl" {
		svc.fail(w, r, validationError("format 仅支持 csv 或 jsonl"), "审计导出失败")
		return
	}
	filters, err := parseAuditFilters(q)
	if err != nil {
		svc.fail(w, r, err, "审计导出失败")
		return
	}
	ctx := r.Context()
	events, err := queryAuditEvents(ctx, svc.s.Store.Pool, filters, p, maxAuditExportRows+1, 0)
	if err != nil {
		svc.fail(w, r, err, "审计导出失败")
		return
	}
	truncated := len(events) > maxAuditExportRows
	if truncated {
		events = events[:maxAuditExportRows]
	}

	var buf bytes.Buffer
	if format == "csv" {
		err = renderAuditCSV(&buf, events)
	} else {
		err = renderAuditJSONL(&buf, events)
	}
	if err != nil {
		svc.fail(w, r, err, "审计导出失败")
		return
	}

	params := map[string]any{
		"format": format, "row_count": len(events), "truncated": truncated,
	}
	if filters.Action != "" {
		params["action"] = filters.Action
	}
	if filters.Actor != "" {
		params["actor"] = filters.Actor
	}
	if filters.Result != "" {
		params["result"] = filters.Result
	}
	if filters.HostID != "" {
		params["host_id"] = filters.HostID
	}
	if filters.From != nil {
		params["from"] = filters.From.Format(time.RFC3339)
	}
	if filters.To != nil {
		params["to"] = filters.To.Format(time.RFC3339)
	}
	ev := audit.FromPrincipal(p, "AUDIT_EXPORTED", "audit", "", "")
	ev.Params = params
	if err := audit.Log(ctx, svc.s.Store.Pool, ev); err != nil {
		svc.fail(w, r, err, "审计导出失败")
		return
	}

	filename := fmt.Sprintf("audit-events-%s.%s", time.Now().UTC().Format("20060102"), format)
	if format == "csv" {
		w.Header().Set("Content-Type", "text/csv; charset=utf-8")
	} else {
		w.Header().Set("Content-Type", "application/x-ndjson; charset=utf-8")
	}
	w.Header().Set("Content-Disposition", `attachment; filename="`+filename+`"`)
	w.Header().Set("Cache-Control", "no-store")
	if truncated {
		w.Header().Set("X-MicroOps-Truncated", "true")
	}
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(buf.Bytes())
}

func (svc *service) handleVerifyAudit(w http.ResponseWriter, r *http.Request) {
	if !decodeOptionalEmptyBody(w, r) {
		return
	}
	res, err := audit.Verify(r.Context(), svc.s.Store.Pool)
	if err != nil {
		svc.fail(w, r, err, "审计链校验失败")
		return
	}
	body := map[string]any{
		"valid": res.Valid, "checked": res.Checked, "head_seq": res.HeadSeq,
		"head_hash": res.HeadHash, "message": res.Message,
	}
	if res.FirstBadSeq != 0 {
		body["first_bad_seq"] = res.FirstBadSeq
	}
	api.WriteJSON(w, http.StatusOK, body)
}

type auditAnchorDTO struct {
	Day       string    `json:"day"`
	FirstSeq  int64     `json:"first_seq"`
	LastSeq   int64     `json:"last_seq"`
	BaseHash  string    `json:"base_hash"`
	HeadHash  string    `json:"head_hash"`
	CreatedAt time.Time `json:"created_at"`
	CreatedBy string    `json:"created_by"`
}

func scanAuditAnchor(row rowScanner) (*auditAnchorDTO, error) {
	var a auditAnchorDTO
	if err := row.Scan(&a.Day, &a.FirstSeq, &a.LastSeq, &a.BaseHash, &a.HeadHash, &a.CreatedAt, &a.CreatedBy); err != nil {
		return nil, err
	}
	a.CreatedAt = a.CreatedAt.UTC()
	return &a, nil
}

func (svc *service) handleListAuditAnchors(w http.ResponseWriter, r *http.Request) {
	rows, err := svc.s.Store.Pool.Query(r.Context(), `SELECT day, first_seq, last_seq, base_hash, head_hash, created_at, created_by
		FROM audit.anchors ORDER BY day DESC`)
	if err != nil {
		svc.fail(w, r, err, "审计锚点查询失败")
		return
	}
	defer rows.Close()
	items := make([]auditAnchorDTO, 0)
	for rows.Next() {
		a, err := scanAuditAnchor(rows)
		if err != nil {
			svc.fail(w, r, err, "审计锚点查询失败")
			return
		}
		items = append(items, *a)
	}
	if err := rows.Err(); err != nil {
		svc.fail(w, r, err, "审计锚点查询失败")
		return
	}
	api.WriteJSON(w, http.StatusOK, map[string]any{"items": items})
}

func readAuditHead(ctx context.Context, tx pgx.Tx) (seq int64, hash string, err error) {
	err = tx.QueryRow(ctx, `SELECT seq, hash FROM audit.audit_events ORDER BY seq DESC LIMIT 1`).Scan(&seq, &hash)
	if errors.Is(err, pgx.ErrNoRows) {
		return 0, auditGenesisHash, nil
	}
	if err != nil {
		return 0, "", err
	}
	return seq, hash, nil
}

func readAnchorStart(ctx context.Context, tx pgx.Tx, day string, headSeq int64) (int64, string, error) {
	var firstSeq int64
	var baseHash string
	err := tx.QueryRow(ctx, `SELECT first_seq, base_hash FROM audit.anchors WHERE day=$1`, day).Scan(&firstSeq, &baseHash)
	if err == nil {
		// Re-anchoring the same day keeps the original range start.
		return firstSeq, baseHash, nil
	}
	if !errors.Is(err, pgx.ErrNoRows) {
		return 0, "", err
	}
	var prevFirst, prevLast int64
	var prevBase, prevHead string
	err = tx.QueryRow(ctx, `SELECT first_seq, last_seq, base_hash, head_hash
		FROM audit.anchors WHERE day < $1 ORDER BY day DESC LIMIT 1`, day).
		Scan(&prevFirst, &prevLast, &prevBase, &prevHead)
	if err == nil {
		if prevLast < headSeq {
			return prevLast + 1, prevHead, nil
		}
		return prevFirst, prevBase, nil
	}
	if !errors.Is(err, pgx.ErrNoRows) {
		return 0, "", err
	}
	var firstEventSeq int64
	var firstPrevHash string
	err = tx.QueryRow(ctx, `SELECT seq, prev_hash FROM audit.audit_events ORDER BY seq ASC LIMIT 1`).
		Scan(&firstEventSeq, &firstPrevHash)
	if err == nil {
		if firstPrevHash == "" {
			firstPrevHash = auditGenesisHash
		}
		return firstEventSeq, firstPrevHash, nil
	}
	if errors.Is(err, pgx.ErrNoRows) {
		return 0, auditGenesisHash, nil
	}
	return 0, "", err
}

func (svc *service) handleCreateAuditAnchor(w http.ResponseWriter, r *http.Request) {
	p, ok := principalFrom(r)
	if !ok {
		api.WriteError(w, r, http.StatusUnauthorized, "auth.required", "请先登录")
		return
	}
	if !decodeOptionalEmptyBody(w, r) {
		return
	}
	day := time.Now().UTC().Format("2006-01-02")
	ctx := r.Context()
	var anchor *auditAnchorDTO
	err := svc.s.Store.InTx(ctx, func(tx pgx.Tx) error {
		// Serialize with audit.Insert so the head recorded in the anchor is
		// exactly the chain head before the anchor event is appended.
		if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(742001)`); err != nil {
			return err
		}
		headSeq, headHash, err := readAuditHead(ctx, tx)
		if err != nil {
			return err
		}
		firstSeq, baseHash, err := readAnchorStart(ctx, tx, day, headSeq)
		if err != nil {
			return err
		}
		row := tx.QueryRow(ctx, `INSERT INTO audit.anchors
			(day, first_seq, last_seq, base_hash, head_hash, created_by, created_at)
			VALUES ($1,$2,$3,$4,$5,$6,now())
			ON CONFLICT (day) DO UPDATE SET
				first_seq=EXCLUDED.first_seq, last_seq=EXCLUDED.last_seq,
				base_hash=EXCLUDED.base_hash, head_hash=EXCLUDED.head_hash,
				created_by=EXCLUDED.created_by, created_at=now()
			RETURNING day, first_seq, last_seq, base_hash, head_hash, created_at, created_by`,
			day, firstSeq, headSeq, baseHash, headHash, p.UserID)
		anchor, err = scanAuditAnchor(row)
		if err != nil {
			return err
		}
		ev := audit.FromPrincipal(p, "AUDIT_ANCHOR_CREATED", "audit_anchor", day, "")
		ev.Params = map[string]any{
			"day": anchor.Day, "first_seq": anchor.FirstSeq, "last_seq": anchor.LastSeq,
			"base_hash": anchor.BaseHash, "head_hash": anchor.HeadHash,
		}
		return audit.Insert(ctx, tx, ev)
	})
	if err != nil {
		svc.fail(w, r, err, "审计锚点生成失败")
		return
	}
	api.WriteJSON(w, http.StatusOK, anchor)
}
