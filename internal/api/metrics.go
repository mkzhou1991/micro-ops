package api

import (
	"context"
	"crypto/subtle"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"
)

func promLabelValue(v string) string {
	v = strings.ReplaceAll(v, `\`, `\\`)
	v = strings.ReplaceAll(v, "\n", `\n`)
	v = strings.ReplaceAll(v, `"`, `\"`)
	return v
}

// handleMetrics exports control-plane self-monitoring metrics in the
// Prometheus text exposition format. Access is restricted to loopback callers,
// authenticated API clients, or a scraper presenting the configured bearer
// token. No secrets, labels derived from user input, or host IPs are exported.
func (s *Server) handleMetrics(w http.ResponseWriter, r *http.Request) {
	tokenOK := false
	if want := strings.TrimSpace(s.Cfg.MetricsScrapeToken); want != "" {
		authz := strings.TrimSpace(r.Header.Get("Authorization"))
		if strings.HasPrefix(strings.ToLower(authz), "bearer ") {
			got := strings.TrimSpace(authz[len("bearer "):])
			tokenOK = subtle.ConstantTimeCompare([]byte(got), []byte(want)) == 1
		}
	}
	if !tokenOK {
		_, err := s.authenticate(r)
		ip := clientIP(r)
		if err != nil && ip != "127.0.0.1" && ip != "::1" {
			writeError(w, r, http.StatusUnauthorized, "auth.required", "authentication required")
			return
		}
	}

	ctx, cancel := context.WithTimeout(r.Context(), 4*time.Second)
	defer cancel()
	var b strings.Builder
	header := func(name, help, typ string) {
		fmt.Fprintf(&b, "# HELP %s %s\n# TYPE %s %s\n", name, help, name, typ)
	}
	fmt.Fprintf(&b, "# HELP micromgr_build_info Control-plane build information\n# TYPE micromgr_build_info gauge\nmicromgr_build_info{version=\"%s\"} 1\n",
		promLabelValue(Version))
	header("micromgr_start_time_seconds", "Unix timestamp when the control plane process started", "gauge")
	fmt.Fprintf(&b, "micromgr_start_time_seconds %d\n", s.startedAt.Unix())
	header("micromgr_uptime_seconds", "Control-plane process uptime in seconds", "gauge")
	fmt.Fprintf(&b, "micromgr_uptime_seconds %.3f\n", time.Since(s.startedAt).Seconds())
	header("micromgr_scrape_interval_seconds", "Configured interval for pulling agent metrics", "gauge")
	fmt.Fprintf(&b, "micromgr_scrape_interval_seconds %.0f\n", s.Cfg.ScrapeInterval.Seconds())

	// Hosts / agents.
	hostsByStatus := map[string]int64{}
	var hostsTotal int64
	if rows, err := s.Store.Pool.Query(ctx, `SELECT status, count(*) FROM config.hosts GROUP BY status`); err == nil {
		for rows.Next() {
			var st string
			var n int64
			if rows.Scan(&st, &n) == nil {
				hostsByStatus[st] = n
				hostsTotal += n
			}
		}
		rows.Close()
	}
	header("micromgr_hosts", "Managed hosts grouped by lifecycle status", "gauge")
	for _, st := range []string{"online", "offline", "pending", "rejected", "revoked"} {
		fmt.Fprintf(&b, "micromgr_hosts{status=\"%s\"} %d\n", st, hostsByStatus[st])
	}
	for st, n := range hostsByStatus {
		if st != "online" && st != "offline" && st != "pending" && st != "rejected" && st != "revoked" {
			fmt.Fprintf(&b, "micromgr_hosts{status=\"%s\"} %d\n", promLabelValue(st), n)
		}
	}
	header("micromgr_hosts_total", "Total managed hosts", "gauge")
	fmt.Fprintf(&b, "micromgr_hosts_total %d\n", hostsTotal)
	header("micromgr_agents_online", "Approved hosts with an active agent tunnel", "gauge")
	fmt.Fprintf(&b, "micromgr_agents_online %d\n", hostsByStatus["online"])
	header("micromgr_hosts_scrape_failing", "Hosts whose most recent metric scrape failed", "gauge")
	var scrapeFailing int64
	_ = s.Store.Pool.QueryRow(ctx, `SELECT count(*) FROM config.hosts WHERE last_scrape_ok = false`).Scan(&scrapeFailing)
	fmt.Fprintf(&b, "micromgr_hosts_scrape_failing %d\n", scrapeFailing)

	// Jobs.
	jobsByStatus := map[string]int64{}
	if rows, err := s.Store.Pool.Query(ctx, `SELECT status, count(*) FROM jobs.jobs GROUP BY status`); err == nil {
		for rows.Next() {
			var st string
			var n int64
			if rows.Scan(&st, &n) == nil {
				jobsByStatus[st] = n
			}
		}
		rows.Close()
	}
	header("micromgr_jobs", "Jobs grouped by status", "gauge")
	seenJob := map[string]bool{}
	for _, st := range []string{"queued", "dispatched", "running", "succeeded", "failed", "cancelled", "timeout"} {
		seenJob[st] = true
		fmt.Fprintf(&b, "micromgr_jobs{status=\"%s\"} %d\n", st, jobsByStatus[st])
	}
	for st, n := range jobsByStatus {
		if !seenJob[st] {
			fmt.Fprintf(&b, "micromgr_jobs{status=\"%s\"} %d\n", promLabelValue(st), n)
		}
	}
	header("micromgr_jobs_queued", "Jobs waiting to be dispatched", "gauge")
	fmt.Fprintf(&b, "micromgr_jobs_queued %d\n", jobsByStatus["queued"])
	header("micromgr_jobs_active", "Jobs dispatched or running", "gauge")
	fmt.Fprintf(&b, "micromgr_jobs_active %d\n", jobsByStatus["dispatched"]+jobsByStatus["running"])

	// Alerts.
	alertsByKey := map[string]int64{}
	var alertsActive int64
	if rows, err := s.Store.Pool.Query(ctx, `SELECT status, severity, count(*) FROM config.alert_instances GROUP BY status, severity`); err == nil {
		for rows.Next() {
			var st, sev string
			var n int64
			if rows.Scan(&st, &sev, &n) == nil {
				alertsByKey[st+"|"+sev] = n
				if st == "pending" || st == "firing" || st == "acked" {
					alertsActive += n
				}
			}
		}
		rows.Close()
	}
	header("micromgr_alerts", "Alert instances grouped by status and severity", "gauge")
	for _, st := range []string{"pending", "firing", "acked", "resolved"} {
		for _, sev := range []string{"critical", "warning", "info"} {
			fmt.Fprintf(&b, "micromgr_alerts{status=\"%s\",severity=\"%s\"} %d\n", st, sev, alertsByKey[st+"|"+sev])
		}
	}
	header("micromgr_alerts_active", "Alerts pending, firing or acknowledged", "gauge")
	fmt.Fprintf(&b, "micromgr_alerts_active %d\n", alertsActive)
	header("micromgr_alert_rules", "Alert rules grouped by type and enabled state", "gauge")
	if rows, err := s.Store.Pool.Query(ctx, `SELECT type, enabled, count(*) FROM config.alert_rules GROUP BY type, enabled`); err == nil {
		for rows.Next() {
			var typ string
			var enabled bool
			var n int64
			if rows.Scan(&typ, &enabled, &n) == nil {
				fmt.Fprintf(&b, "micromgr_alert_rules{type=\"%s\",enabled=\"%t\"} %d\n", promLabelValue(typ), enabled, n)
			}
		}
		rows.Close()
	}

	// Probes.
	header("micromgr_probes", "Configured probes grouped by enabled state", "gauge")
	if rows, err := s.Store.Pool.Query(ctx, `SELECT enabled, count(*) FROM config.probes GROUP BY enabled`); err == nil {
		for rows.Next() {
			var enabled bool
			var n int64
			if rows.Scan(&enabled, &n) == nil {
				fmt.Fprintf(&b, "micromgr_probes{enabled=\"%t\"} %d\n", enabled, n)
			}
		}
		rows.Close()
	}
	header("micromgr_probe_results_24h", "Probe executions in the past 24 hours grouped by result", "gauge")
	if rows, err := s.Store.Pool.Query(ctx, `SELECT success, count(*) FROM config.probe_results WHERE checked_at > now() - interval '24 hours' GROUP BY success`); err == nil {
		for rows.Next() {
			var ok bool
			var n int64
			if rows.Scan(&ok, &n) == nil {
				fmt.Fprintf(&b, "micromgr_probe_results_24h{success=\"%t\"} %d\n", ok, n)
			}
		}
		rows.Close()
	}

	// Notification outbox and channels.
	header("micromgr_notification_deliveries", "Notification outbox deliveries grouped by status", "gauge")
	if rows, err := s.Store.Pool.Query(ctx, `SELECT status, count(*) FROM config.notification_deliveries GROUP BY status`); err == nil {
		for rows.Next() {
			var st string
			var n int64
			if rows.Scan(&st, &n) == nil {
				fmt.Fprintf(&b, "micromgr_notification_deliveries{status=\"%s\"} %d\n", promLabelValue(st), n)
			}
		}
		rows.Close()
	}
	header("micromgr_notification_channels", "Notification channels grouped by enabled state", "gauge")
	if rows, err := s.Store.Pool.Query(ctx, `SELECT enabled, count(*) FROM config.notification_channels GROUP BY enabled`); err == nil {
		for rows.Next() {
			var enabled bool
			var n int64
			if rows.Scan(&enabled, &n) == nil {
				fmt.Fprintf(&b, "micromgr_notification_channels{enabled=\"%t\"} %d\n", enabled, n)
			}
		}
		rows.Close()
	}

	// Backup recency.
	header("micromgr_backup_last_success_timestamp_seconds", "Unix timestamp of the most recent successful platform backup", "gauge")
	header("micromgr_backup_last_run_success", "Whether the most recent platform backup run succeeded (1) or not (0); 0 when none exist", "gauge")
	header("micromgr_backup_last_size_bytes", "Size of the most recent successful platform backup", "gauge")
	var bLastSuccess *time.Time
	var bStatus string
	var bSize int64
	_ = s.Store.Pool.QueryRow(ctx, `SELECT COALESCE((SELECT status FROM config.backup_runs ORDER BY started_at DESC, id DESC LIMIT 1), ''),
		(SELECT COALESCE(finished_at, started_at) FROM config.backup_runs WHERE status IN ('succeeded','success','ok') ORDER BY COALESCE(finished_at, started_at) DESC LIMIT 1),
		COALESCE((SELECT size_bytes FROM config.backup_runs WHERE status IN ('succeeded','success','ok') ORDER BY COALESCE(finished_at, started_at) DESC LIMIT 1), 0)`).
		Scan(&bStatus, &bLastSuccess, &bSize)
	successTS := float64(0)
	if bLastSuccess != nil {
		successTS = float64(bLastSuccess.Unix())
	}
	backupOK := 0
	if bStatus == "succeeded" || bStatus == "success" || bStatus == "ok" {
		backupOK = 1
	}
	fmt.Fprintf(&b, "micromgr_backup_last_success_timestamp_seconds %.0f\n", successTS)
	fmt.Fprintf(&b, "micromgr_backup_last_run_success %d\n", backupOK)
	fmt.Fprintf(&b, "micromgr_backup_last_size_bytes %d\n", bSize)

	// Database pool and size.
	header("micromgr_database_up", "Whether PostgreSQL responds to a ping (1) or not (0)", "gauge")
	header("micromgr_database_ping_duration_seconds", "PostgreSQL ping latency in seconds", "gauge")
	pingStart := time.Now()
	dbOK := 0
	if s.Store != nil && s.Store.Pool != nil && s.Store.Pool.Ping(ctx) == nil {
		dbOK = 1
	}
	fmt.Fprintf(&b, "micromgr_database_up %d\n", dbOK)
	fmt.Fprintf(&b, "micromgr_database_ping_duration_seconds %.6f\n", time.Since(pingStart).Seconds())
	if s.Store != nil && s.Store.Pool != nil {
		st := s.Store.Pool.Stat()
		header("micromgr_database_pool_connections", "PostgreSQL pool connections by state", "gauge")
		fmt.Fprintf(&b, "micromgr_database_pool_connections{state=\"acquired\"} %d\n", st.AcquiredConns())
		fmt.Fprintf(&b, "micromgr_database_pool_connections{state=\"idle\"} %d\n", st.IdleConns())
		fmt.Fprintf(&b, "micromgr_database_pool_connections{state=\"total\"} %d\n", st.TotalConns())
		fmt.Fprintf(&b, "micromgr_database_pool_connections{state=\"max\"} %d\n", st.MaxConns())
		header("micromgr_database_size_bytes", "Current MicroOps database size in bytes", "gauge")
		var dbSize int64
		if s.Store.Pool.QueryRow(ctx, `SELECT pg_database_size(current_database())`).Scan(&dbSize) == nil {
			fmt.Fprintf(&b, "micromgr_database_size_bytes %d\n", dbSize)
		}
	}

	// Time-series store health.
	backend := "none"
	storeOK := 0
	if s.VM != nil {
		backend = s.VM.BackendName()
		if s.VM.Health(ctx) == nil {
			storeOK = 1
		}
	}
	header("micromgr_metrics_store_up", "Whether the metrics store responds to its health endpoint (1) or not (0)", "gauge")
	fmt.Fprintf(&b, "micromgr_metrics_store_up{backend=\"%s\"} %d\n", promLabelValue(backend), storeOK)

	// Agent scrape/ingest counters.
	if s.Proxy != nil {
		is := s.Proxy.IngestStats()
		header("micromgr_ingest_scrapes_total", "Agent metric scrapes attempted", "counter")
		fmt.Fprintf(&b, "micromgr_ingest_scrapes_total %d\n", is.ScrapesTotal)
		header("micromgr_ingest_scrape_failures_total", "Agent metric scrapes that failed", "counter")
		fmt.Fprintf(&b, "micromgr_ingest_scrape_failures_total %d\n", is.ScrapesFailed)
		header("micromgr_ingest_import_failures_total", "Failures writing samples to the metrics store", "counter")
		fmt.Fprintf(&b, "micromgr_ingest_import_failures_total %d\n", is.ImportFailures)
		header("micromgr_ingest_samples_accepted_total", "Agent samples accepted after allowlist validation", "counter")
		fmt.Fprintf(&b, "micromgr_ingest_samples_accepted_total %d\n", is.SamplesAccepted)
		header("micromgr_ingest_samples_rejected_total", "Agent samples rejected by the allowlist validator", "counter")
		fmt.Fprintf(&b, "micromgr_ingest_samples_rejected_total %d\n", is.SamplesRejected)
		header("micromgr_ingest_scrape_duration_seconds", "Cumulative time spent scraping agents", "counter")
		fmt.Fprintf(&b, "micromgr_ingest_scrape_duration_seconds %s\n", strconv.FormatFloat(is.ScrapeDurationSeconds, 'f', 6, 64))
	}

	w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	_, _ = w.Write([]byte(b.String()))
}
