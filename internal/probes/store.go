package probes

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/mkzhou1991/micro-ops/internal/ids"
)

func normalizeConfigRaw(raw []byte) json.RawMessage {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) || !json.Valid(trimmed) || trimmed[0] != '{' {
		return json.RawMessage("{}")
	}
	out := make(json.RawMessage, len(trimmed))
	copy(out, trimmed)
	return out
}

func scanProbe(row pgx.Row) (Probe, error) {
	var p Probe
	var cfgRaw []byte
	var createdAt, updatedAt time.Time
	err := row.Scan(&p.ID, &p.Name, &p.Type, &p.Target, &p.IntervalSeconds, &p.TimeoutSeconds,
		&cfgRaw, &p.Enabled, &createdAt, &updatedAt)
	if err != nil {
		return Probe{}, err
	}
	p.CreatedAt = createdAt.UTC()
	p.UpdatedAt = updatedAt.UTC()
	p.ConfigRaw = normalizeConfigRaw(cfgRaw)
	return p, nil
}

func scanProbeItem(row pgx.Row) (ProbeListItem, error) {
	var p Probe
	var cfgRaw []byte
	var createdAt, updatedAt time.Time
	var lrCheckedAt *time.Time
	var lrSuccess *bool
	var lrLatency *float64
	var lrStatus *int
	var lrCertNA *time.Time
	var lrCertFP *string
	var lrMessage *string
	err := row.Scan(&p.ID, &p.Name, &p.Type, &p.Target, &p.IntervalSeconds, &p.TimeoutSeconds, &cfgRaw,
		&p.Enabled, &createdAt, &updatedAt,
		&lrCheckedAt, &lrSuccess, &lrLatency, &lrStatus, &lrCertNA, &lrCertFP, &lrMessage)
	if err != nil {
		return ProbeListItem{}, err
	}
	p.CreatedAt = createdAt.UTC()
	p.UpdatedAt = updatedAt.UTC()
	p.ConfigRaw = normalizeConfigRaw(cfgRaw)
	item := ProbeListItem{Probe: p}
	if lrCheckedAt != nil {
		rs := &ResultSummary{CheckedAt: lrCheckedAt.UTC()}
		if lrSuccess != nil {
			rs.Success = *lrSuccess
		}
		if lrLatency != nil {
			rs.LatencyMS = *lrLatency
		}
		rs.StatusCode = lrStatus
		if lrCertNA != nil {
			t := lrCertNA.UTC()
			rs.CertNotAfter = &t
		}
		if lrCertFP != nil {
			rs.CertFingerprint = *lrCertFP
		}
		if lrMessage != nil {
			rs.Message = *lrMessage
		}
		item.LastResult = rs
		success := rs.Success
		latency := rs.LatencyMS
		message := rs.Message
		checkedAt := rs.CheckedAt
		item.LastSuccess = &success
		item.LastLatencyMS = &latency
		item.LastMessage = &message
		item.LastCheckedAt = &checkedAt
		if rs.StatusCode != nil {
			code := *rs.StatusCode
			item.LastStatusCode = &code
		}
	}
	return item, nil
}

func (s *Service) getProbe(ctx context.Context, id string) (Probe, error) {
	row := s.srv.Store.Pool.QueryRow(ctx, `SELECT id, name, type, target, interval_seconds, timeout_seconds,
		config_json, enabled, created_at, updated_at
		FROM config.probes WHERE id=$1`, id)
	return scanProbe(row)
}

const probeItemSelect = `SELECT p.id, p.name, p.type, p.target, p.interval_seconds, p.timeout_seconds,
		p.config_json, p.enabled, p.created_at, p.updated_at,
		lr.checked_at, lr.success, lr.latency_ms, lr.status_code, lr.cert_not_after, lr.cert_fingerprint, lr.message
	FROM config.probes p
	LEFT JOIN LATERAL (
		SELECT r.checked_at, r.success, r.latency_ms, r.status_code, r.cert_not_after, r.cert_fingerprint, r.message
		FROM config.probe_results r
		WHERE r.probe_id = p.id
		ORDER BY r.checked_at DESC, r.id DESC
		LIMIT 1
	) lr ON true`

func (s *Service) getProbeItem(ctx context.Context, id string) (*ProbeListItem, error) {
	row := s.srv.Store.Pool.QueryRow(ctx, probeItemSelect+` WHERE p.id=$1`, id)
	item, err := scanProbeItem(row)
	if err != nil {
		return nil, err
	}
	return &item, nil
}

func (s *Service) listProbes(ctx context.Context, filter ProbeFilter) ([]ProbeListItem, error) {
	var where []string
	var args []any
	add := func(v any) string {
		args = append(args, v)
		return "$" + strconv.Itoa(len(args))
	}
	if filter.Type != "" {
		where = append(where, "p.type = "+add(filter.Type))
	}
	if filter.Enabled != nil {
		where = append(where, "p.enabled = "+add(*filter.Enabled))
	}
	if filter.Q != "" {
		arg := add("%" + EscapeLike(filter.Q) + "%")
		where = append(where, fmt.Sprintf("(p.name ILIKE %s ESCAPE '\\' OR p.target ILIKE %s ESCAPE '\\')", arg, arg))
	}
	query := probeItemSelect
	if len(where) > 0 {
		query += " WHERE " + strings.Join(where, " AND ")
	}
	query += " ORDER BY p.created_at DESC, p.id ASC"
	rows, err := s.srv.Store.Pool.Query(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	items := make([]ProbeListItem, 0, 16)
	for rows.Next() {
		item, err := scanProbeItem(rows)
		if err != nil {
			return nil, err
		}
		items = append(items, item)
	}
	return items, rows.Err()
}

func insertProbeTx(ctx context.Context, tx pgx.Tx, p Probe, createdBy string) (Probe, error) {
	var createdAt, updatedAt time.Time
	err := tx.QueryRow(ctx, `INSERT INTO config.probes
		(id, name, type, target, interval_seconds, timeout_seconds, config_json, enabled, created_by)
		VALUES ($1,$2,$3,$4,$5,$6,$7::jsonb,$8,$9)
		RETURNING created_at, updated_at`,
		p.ID, p.Name, p.Type, p.Target, p.IntervalSeconds, p.TimeoutSeconds,
		string(p.ConfigRaw), p.Enabled, createdBy).Scan(&createdAt, &updatedAt)
	if err != nil {
		return Probe{}, err
	}
	p.CreatedAt = createdAt.UTC()
	p.UpdatedAt = updatedAt.UTC()
	return p, nil
}

func (s *Service) fetchDueProbes(ctx context.Context, now time.Time) ([]Probe, error) {
	rows, err := s.srv.Store.Pool.Query(ctx, `SELECT p.id, p.name, p.type, p.target, p.interval_seconds, p.timeout_seconds,
			p.config_json, p.enabled, p.created_at, p.updated_at
		FROM config.probes p
		LEFT JOIN LATERAL (
			SELECT r.checked_at FROM config.probe_results r
			WHERE r.probe_id = p.id
			ORDER BY r.checked_at DESC, r.id DESC
			LIMIT 1
		) lr ON true
		WHERE p.enabled
		  AND (lr.checked_at IS NULL
		       OR lr.checked_at + (p.interval_seconds * interval '1 second') <= $1)
		ORDER BY COALESCE(lr.checked_at, 'epoch'::timestamptz) ASC, p.id ASC
		LIMIT $2`, now.UTC(), dueProbeBatchSize)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	probes := make([]Probe, 0, 16)
	for rows.Next() {
		p, err := scanProbe(rows)
		if err != nil {
			return nil, err
		}
		probes = append(probes, p)
	}
	return probes, rows.Err()
}

func insertResultTx(ctx context.Context, tx pgx.Tx, probeID string, res Result) error {
	checkedAt := res.CheckedAt.UTC()
	if _, err := tx.Exec(ctx, `INSERT INTO config.probe_results
		(probe_id, checked_at, success, latency_ms, status_code, cert_not_after, cert_fingerprint, message)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8)`,
		probeID, checkedAt, res.Success, res.LatencyMS, res.StatusCode, res.CertNotAfter, res.CertFingerprint, res.Message); err != nil {
		return err
	}
	if res.Cert != nil {
		if _, err := tx.Exec(ctx, `INSERT INTO config.certificates
			(id, probe_id, host_id, domain, port, issuer, not_before, not_after, fingerprint, last_checked_at, source)
			VALUES ($1,$2,NULL,$3,$4,$5,$6,$7,$8,$9,'probe')
			ON CONFLICT (probe_id, domain, port) DO UPDATE SET
				issuer = EXCLUDED.issuer,
				not_before = EXCLUDED.not_before,
				not_after = EXCLUDED.not_after,
				fingerprint = EXCLUDED.fingerprint,
				last_checked_at = EXCLUDED.last_checked_at,
				source = 'probe'`,
			ids.New("cert"), probeID, res.Cert.Domain, res.Cert.Port, res.Cert.Issuer,
			res.Cert.NotBefore.UTC(), res.Cert.NotAfter.UTC(), res.Cert.Fingerprint, checkedAt); err != nil {
			return err
		}
	}
	return nil
}

func (s *Service) saveResult(ctx context.Context, probeID string, res Result) error {
	return s.srv.Store.InTx(ctx, func(tx pgx.Tx) error {
		return insertResultTx(ctx, tx, probeID, res)
	})
}

func (s *Service) listResults(ctx context.Context, probeID string, limit int) ([]ResultItem, error) {
	rows, err := s.srv.Store.Pool.Query(ctx, `SELECT id, checked_at, success, latency_ms, status_code,
			cert_not_after, cert_fingerprint, message
		FROM config.probe_results
		WHERE probe_id=$1
		ORDER BY checked_at DESC, id DESC
		LIMIT $2`, probeID, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	items := make([]ResultItem, 0, limit)
	for rows.Next() {
		var it ResultItem
		var checkedAt time.Time
		var certNA *time.Time
		var certFP *string
		if err := rows.Scan(&it.ID, &checkedAt, &it.Success, &it.LatencyMS, &it.StatusCode,
			&certNA, &certFP, &it.Message); err != nil {
			return nil, err
		}
		it.CheckedAt = checkedAt.UTC()
		if certNA != nil {
			t := certNA.UTC()
			it.CertNotAfter = &t
		}
		if certFP != nil {
			it.CertFingerprint = *certFP
		}
		items = append(items, it)
	}
	return items, rows.Err()
}

func (s *Service) listCertificates(ctx context.Context, now time.Time) ([]CertificateItem, error) {
	rows, err := s.srv.Store.Pool.Query(ctx, `SELECT c.id, c.probe_id, p.name, c.domain, c.port, c.issuer,
			c.not_before, c.not_after, c.fingerprint, c.last_checked_at
		FROM config.certificates c
		JOIN config.probes p ON p.id = c.probe_id
		ORDER BY c.not_after ASC NULLS LAST, c.id ASC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	items := make([]CertificateItem, 0, 16)
	for rows.Next() {
		var it CertificateItem
		var notBefore, notAfter *time.Time
		var lastChecked time.Time
		if err := rows.Scan(&it.ID, &it.ProbeID, &it.ProbeName, &it.Domain, &it.Port, &it.Issuer,
			&notBefore, &notAfter, &it.Fingerprint, &lastChecked); err != nil {
			return nil, err
		}
		if notBefore != nil {
			t := notBefore.UTC()
			it.NotBefore = &t
		}
		if notAfter != nil {
			t := notAfter.UTC()
			it.NotAfter = &t
			it.DaysLeft, it.Status = CertStatus(t, now)
		} else {
			it.DaysLeft, it.Status = 0, "ok"
		}
		it.LastCheckedAt = lastChecked.UTC()
		items = append(items, it)
	}
	return items, rows.Err()
}
