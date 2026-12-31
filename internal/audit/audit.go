package audit

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/mkzhou1991/micro-ops/internal/auth"
)

const genesisHash = "0000000000000000000000000000000000000000000000000000000000000000"

type Event struct {
	ActorID    string
	ActorName  string
	ActorType  string
	SourceIP   string
	Action     string
	TargetType string
	TargetID   string
	HostID     string
	Params     any
	Result     string
	ResultCode string
	DurationMS int64
	JobID      string
	RequestID  string
}

type hashPayload struct {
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
	Params     json.RawMessage `json:"params_json"`
	Result     string          `json:"result"`
	ResultCode string          `json:"result_code"`
	DurationMS int64           `json:"duration_ms"`
	JobID      string          `json:"job_id"`
	RequestID  string          `json:"request_id"`
}

// FromPrincipal fills actor fields using the authenticated request context.
func FromPrincipal(p *auth.Principal, action, targetType, targetID, hostID string) Event {
	e := Event{Action: action, TargetType: targetType, TargetID: targetID, HostID: hostID,
		ActorType: "user", Result: "success"}
	if p != nil {
		e.ActorID, e.ActorName, e.ActorType, e.SourceIP, e.RequestID = p.UserID, p.Username, p.AuthType, p.SourceIP, p.RequestID
		if e.ActorType == "" {
			e.ActorType = "user"
		}
		if e.ActorType == "token" {
			e.ActorName = "token:" + p.Username
		}
	}
	return e
}

func canonicalJSON(v any) (json.RawMessage, error) {
	var raw []byte
	switch t := v.(type) {
	case nil:
		raw = []byte("{}")
	case json.RawMessage:
		raw = []byte(t)
	case []byte:
		raw = t
	case string:
		if t == "" {
			raw = []byte("{}")
		} else {
			raw = []byte(t)
		}
	default:
		b, err := json.Marshal(Sanitize(t))
		if err != nil {
			return nil, err
		}
		raw = b
	}
	if len(bytes.TrimSpace(raw)) == 0 {
		raw = []byte("{}")
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var val any
	if err := dec.Decode(&val); err != nil {
		// Non-JSON params are stored as a redacted string rather than failing
		// the business write.
		val = map[string]any{"value": string(raw)}
	}
	out, err := json.Marshal(val)
	if err != nil {
		return nil, err
	}
	return out, nil
}

var sensitiveKeyParts = []string{"password", "secret", "token", "api_key", "apikey", "authorization", "passphrase", "private_key", "credential"}

// Sanitize recursively redacts sensitive fields before persistence.
func Sanitize(v any) any {
	raw, err := json.Marshal(v)
	if err != nil {
		return map[string]any{"redacted": true}
	}
	var out any
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	if err := dec.Decode(&out); err != nil {
		return map[string]any{"redacted": true}
	}
	return sanitizeAny(out)
}

func sanitizeAny(v any) any {
	switch t := v.(type) {
	case map[string]any:
		out := make(map[string]any, len(t))
		for k, val := range t {
			lk := strings.ToLower(k)
			redact := false
			for _, part := range sensitiveKeyParts {
				if strings.Contains(lk, part) {
					redact = true
					break
				}
			}
			if redact {
				out[k] = "***"
			} else {
				out[k] = sanitizeAny(val)
			}
		}
		return out
	case []any:
		for i := range t {
			t[i] = sanitizeAny(t[i])
		}
		return t
	default:
		return v
	}
}

func computeHash(p hashPayload, prev string) (string, error) {
	p.Params = canonicalRaw(p.Params)
	b, err := json.Marshal(p)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(append([]byte(prev), b...))
	return hex.EncodeToString(sum[:]), nil
}

func canonicalRaw(raw json.RawMessage) json.RawMessage {
	if len(raw) == 0 {
		return json.RawMessage("{}")
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var val any
	if err := dec.Decode(&val); err != nil {
		return json.RawMessage("{}")
	}
	out, err := json.Marshal(val)
	if err != nil {
		return json.RawMessage("{}")
	}
	return out
}

// Insert appends one event inside the caller's transaction. Any error must
// fail the surrounding write (audit is fail-closed).
func Insert(ctx context.Context, tx pgx.Tx, e Event) error {
	if strings.TrimSpace(e.Action) == "" {
		return errors.New("audit action is required")
	}
	if e.Result == "" {
		e.Result = "success"
	}
	if e.ActorType == "" {
		e.ActorType = "system"
	}
	params, err := canonicalJSON(e.Params)
	if err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(742001)`); err != nil {
		return err
	}
	var lastSeq int64
	prev := genesisHash
	err = tx.QueryRow(ctx, `SELECT seq, hash FROM audit.audit_events ORDER BY seq DESC LIMIT 1`).Scan(&lastSeq, &prev)
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return err
	}
	seq := lastSeq + 1
	ts := time.Now().UTC().Truncate(time.Microsecond)
	payload := hashPayload{
		Seq: seq, TS: ts, ActorID: e.ActorID, ActorName: e.ActorName, ActorType: e.ActorType,
		SourceIP: e.SourceIP, Action: e.Action, TargetType: e.TargetType, TargetID: e.TargetID,
		HostID: e.HostID, Params: params, Result: e.Result, ResultCode: e.ResultCode,
		DurationMS: e.DurationMS, JobID: e.JobID, RequestID: e.RequestID,
	}
	hash, err := computeHash(payload, prev)
	if err != nil {
		return err
	}
	_, err = tx.Exec(ctx, `INSERT INTO audit.audit_events
		(seq, ts, actor_id, actor_name, actor_type, source_ip, action, target_type, target_id,
		 host_id, params_json, result, result_code, duration_ms, job_id, request_id, prev_hash, hash)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11::jsonb,$12,$13,$14,$15,$16,$17,$18)`,
		seq, ts, e.ActorID, e.ActorName, e.ActorType, e.SourceIP, e.Action, e.TargetType, e.TargetID,
		e.HostID, string(params), e.Result, e.ResultCode, e.DurationMS, e.JobID, e.RequestID, prev, hash)
	return err
}

// Log is a convenience wrapper that starts a transaction for standalone events.
func Log(ctx context.Context, pool *pgxpool.Pool, e Event) error {
	tx, err := pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if err := Insert(ctx, tx, e); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

type VerifyResult struct {
	Valid       bool   `json:"valid"`
	Checked     int64  `json:"checked"`
	HeadSeq     int64  `json:"head_seq"`
	HeadHash    string `json:"head_hash"`
	FirstBadSeq int64  `json:"first_bad_seq,omitempty"`
	Message     string `json:"message"`
}

// Verify recomputes the complete chain and reports the first mismatching seq.
func Verify(ctx context.Context, pool *pgxpool.Pool) (VerifyResult, error) {
	rows, err := pool.Query(ctx, `SELECT seq, ts, actor_id, actor_name, actor_type, source_ip, action,
		target_type, target_id, host_id, params_json, result, result_code, duration_ms, job_id, request_id, prev_hash, hash
		FROM audit.audit_events ORDER BY seq ASC`)
	if err != nil {
		return VerifyResult{}, err
	}
	defer rows.Close()
	prev := genesisHash
	var checked, headSeq int64
	for rows.Next() {
		var p hashPayload
		var prevHash, storedHash string
		if err := rows.Scan(&p.Seq, &p.TS, &p.ActorID, &p.ActorName, &p.ActorType, &p.SourceIP, &p.Action,
			&p.TargetType, &p.TargetID, &p.HostID, &p.Params, &p.Result, &p.ResultCode, &p.DurationMS,
			&p.JobID, &p.RequestID, &prevHash, &storedHash); err != nil {
			return VerifyResult{}, err
		}
		p.TS = p.TS.UTC()
		want, err := computeHash(p, prev)
		if err != nil {
			return VerifyResult{}, err
		}
		if prevHash != prev || want != storedHash {
			return VerifyResult{Valid: false, Checked: checked, HeadSeq: headSeq, HeadHash: prev,
				FirstBadSeq: p.Seq, Message: fmt.Sprintf("审计链在 seq %d 校验失败", p.Seq)}, nil
		}
		prev = storedHash
		headSeq = p.Seq
		checked++
	}
	if err := rows.Err(); err != nil {
		return VerifyResult{}, err
	}
	return VerifyResult{Valid: true, Checked: checked, HeadSeq: headSeq, HeadHash: prev, Message: "审计链校验通过"}, nil
}
