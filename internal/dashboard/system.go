package dashboard

import (
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"math"
	"net/http"
	"sync"
	"time"

	"github.com/mkzhou1991/micro-ops/internal/api"
)

type databaseStatus struct {
	OK        bool    `json:"ok"`
	LatencyMS float64 `json:"latency_ms"`
}

type metricsStoreStatus struct {
	OK      bool   `json:"ok"`
	Backend string `json:"backend,omitempty"`
}

type caSummary struct {
	Fingerprint string     `json:"fingerprint"`
	NotAfter    *time.Time `json:"not_after,omitempty"`
}

func (h *handler) handleSystemHealth(w http.ResponseWriter, r *http.Request) {
	db, ms := h.checkDependencies(r.Context())
	status := "ok"
	if !db.OK || !ms.OK {
		status = "degraded"
	}
	// The VictoriaMetrics URL is intentionally never returned: it may embed
	// internal addresses or credentials.
	api.WriteJSON(w, http.StatusOK, map[string]any{
		"status":        status,
		"version":       api.Version,
		"time":          time.Now().UTC(),
		"database":      db,
		"metrics_store": ms,
	})
}

func (h *handler) handleSystemVersion(w http.ResponseWriter, r *http.Request) {
	api.WriteJSON(w, http.StatusOK, map[string]any{
		"version":     api.Version,
		"api_version": "v1",
		"started_at":  h.startedAt,
	})
}

func (h *handler) pingDatabase(ctx context.Context) databaseStatus {
	if h.s == nil || h.s.Store == nil || h.s.Store.Pool == nil {
		return databaseStatus{}
	}
	pctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	start := time.Now()
	err := h.s.Store.Pool.Ping(pctx)
	latency := float64(time.Since(start).Microseconds()) / 1000.0
	latency = math.Round(latency*100) / 100
	return databaseStatus{OK: err == nil, LatencyMS: latency}
}

func (h *handler) pingMetricsStore(ctx context.Context) metricsStoreStatus {
	if h.s == nil || h.s.VM == nil {
		return metricsStoreStatus{}
	}
	pctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	return metricsStoreStatus{OK: h.s.VM.Health(pctx) == nil, Backend: h.s.VM.BackendName()}
}

func (h *handler) checkDependencies(ctx context.Context) (databaseStatus, metricsStoreStatus) {
	var db databaseStatus
	var ms metricsStoreStatus
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		db = h.pingDatabase(ctx)
	}()
	go func() {
		defer wg.Done()
		ms = h.pingMetricsStore(ctx)
	}()
	wg.Wait()
	return db, ms
}

// caInfoFromPEM returns the SHA-256 fingerprint of the CA certificate's DER
// bytes and its NotAfter timestamp when the PEM parses as a certificate.
func caInfoFromPEM(pemBytes []byte) (string, *time.Time) {
	block, _ := pem.Decode(pemBytes)
	if block == nil {
		return "", nil
	}
	sum := sha256.Sum256(block.Bytes)
	fp := hex.EncodeToString(sum[:])
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return fp, nil
	}
	notAfter := cert.NotAfter.UTC()
	return fp, &notAfter
}

func (h *handler) handleSelfMonitoring(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	db, ms := h.checkDependencies(ctx)

	var agentsOnline, hostsTotal int
	var jobsQueued, jobsActive, alertsActive int
	var lastStatus string
	var lastSuccess *time.Time
	var lastSize int64

	if h.s != nil && h.s.Store != nil && h.s.Store.Pool != nil {
		pool := h.s.Store.Pool
		if err := pool.QueryRow(ctx, `SELECT
			count(*) FILTER (WHERE status = 'online')::int,
			count(*) FILTER (WHERE status IN ('online','offline','pending'))::int
			FROM config.hosts`).Scan(&agentsOnline, &hostsTotal); err != nil {
			h.warn("self-monitoring host stats failed", "error", err)
		}
		if err := pool.QueryRow(ctx, `SELECT
			count(*) FILTER (WHERE status = 'queued')::int,
			count(*) FILTER (WHERE status IN ('queued','dispatched','running'))::int
			FROM jobs.jobs`).Scan(&jobsQueued, &jobsActive); err != nil {
			h.warn("self-monitoring job stats failed", "error", err)
		}
		if err := pool.QueryRow(ctx, `SELECT count(*)::int FROM config.alert_instances
			WHERE status IN ('firing','acked')`).Scan(&alertsActive); err != nil {
			h.warn("self-monitoring alert stats failed", "error", err)
		}
		if err := pool.QueryRow(ctx, `SELECT
			COALESCE((SELECT status FROM config.backup_runs ORDER BY started_at DESC, id DESC LIMIT 1), ''),
			(SELECT COALESCE(finished_at, started_at) FROM config.backup_runs
				WHERE status = 'success' ORDER BY COALESCE(finished_at, started_at) DESC, started_at DESC LIMIT 1),
			COALESCE((SELECT size_bytes FROM config.backup_runs
				WHERE status = 'success' ORDER BY COALESCE(finished_at, started_at) DESC, started_at DESC LIMIT 1), 0)`).
			Scan(&lastStatus, &lastSuccess, &lastSize); err != nil {
			h.warn("self-monitoring backup stats failed", "error", err)
		}
	}

	var caPEM []byte
	if h.s != nil && h.s.PKI != nil {
		caPEM = h.s.PKI.CACertPEM
	}
	fingerprint, notAfter := caInfoFromPEM(caPEM)

	scrapeSeconds := 15
	if h.s != nil {
		d := h.s.Cfg.ScrapeInterval
		if d <= 0 && h.s.Proxy != nil {
			d = h.s.Proxy.ScrapeInterval
		}
		if d > 0 {
			scrapeSeconds = int(d / time.Second)
		}
	}
	uptime := int64(0)
	if h != nil && !h.startedAt.IsZero() {
		uptime = int64(time.Since(h.startedAt) / time.Second)
		if uptime < 0 {
			uptime = 0
		}
	}

	dbState := "unavailable"
	if db.OK {
		dbState = "ok"
	}
	msState := "unavailable"
	if ms.OK {
		msState = "ok"
	}
	backupState := "unknown"
	if lastStatus != "" {
		backupState = lastStatus
	}
	gatewayState := "unavailable"
	if h.s != nil && h.s.Proxy != nil {
		gatewayState = "ok"
	}
	services := []map[string]any{
		{"name": "database", "status": dbState, "detail": "PostgreSQL"},
		{"name": "metrics_store", "status": msState, "detail": ms.Backend},
		{"name": "backup", "status": backupState, "detail": "平台备份"},
		{"name": "agent_gateway", "status": gatewayState, "detail": "Agent 接入网关"},
	}
	ingest := map[string]any{}
	if h.s != nil && h.s.Proxy != nil {
		st := h.s.Proxy.IngestStats()
		ingest = map[string]any{
			"scrapes_total": st.ScrapesTotal, "scrapes_failed": st.ScrapesFailed,
			"import_failures": st.ImportFailures, "samples_accepted": st.SamplesAccepted,
			"samples_rejected": st.SamplesRejected, "scrape_duration_seconds": st.ScrapeDurationSeconds,
		}
	}
	retentionDays := 0
	alertRetentionDays := 0
	if h.s != nil {
		retentionDays = h.s.Cfg.MetricsRetentionDays
		alertRetentionDays = h.s.Cfg.AlertRetentionDays
	}

	api.WriteJSON(w, http.StatusOK, map[string]any{
		"version":                 api.Version,
		"uptime_seconds":          uptime,
		"agents_online":           agentsOnline,
		"hosts_total":             hostsTotal,
		"scrape_interval_seconds": scrapeSeconds,
		"jobs_queued":             jobsQueued,
		"jobs_active":             jobsActive,
		"alerts_active":           alertsActive,
		"database":                db,
		"metrics_store":           ms,
		"metrics_retention_days":  retentionDays,
		"alert_retention_days":    alertRetentionDays,
		"ingest":                  ingest,
		"backup": map[string]any{
			"last_status":     lastStatus,
			"last_success_at": lastSuccess,
			"last_size_bytes": lastSize,
		},
		"ca":       caSummary{Fingerprint: fingerprint, NotAfter: notAfter},
		"services": services,
	})
}
