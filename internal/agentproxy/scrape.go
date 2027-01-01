package agentproxy

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/mkzhou1991/micro-ops/internal/metrics"
)

// RunScraper is the pull scheduler. It never sends backfill bursts: each
// approved online host is pulled at most once per ScrapeInterval.
func (s *Server) RunScraper(ctx context.Context) {
	tick := time.NewTicker(time.Second)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
			s.dispatchDueScrapes(ctx)
		}
	}
}

func (s *Server) dispatchDueScrapes(ctx context.Context) {
	now := time.Now()
	s.mu.Lock()
	hosts := make([]*session, 0, len(s.sessions))
	for _, sess := range s.sessions {
		if s.inFlight[sess.hostID] {
			continue
		}
		if last, ok := s.lastScrapeAt[sess.hostID]; ok && now.Sub(last) < s.ScrapeInterval {
			continue
		}
		s.inFlight[sess.hostID] = true
		s.lastScrapeAt[sess.hostID] = now
		hosts = append(hosts, sess)
	}
	s.mu.Unlock()
	for _, sess := range hosts {
		go func(hostID, hostName string) {
			defer func() {
				s.mu.Lock()
				delete(s.inFlight, hostID)
				s.mu.Unlock()
			}()
			s.scrapeHost(ctx, hostID, hostName)
		}(sess.hostID, sess.hostName)
	}
}

func (s *Server) scrapeHost(ctx context.Context, hostID, hostName string) {
	started := time.Now()
	defer func() {
		s.scrapeCount.Add(1)
		s.scrapeDurationNanos.Add(time.Since(started).Nanoseconds())
	}()
	reqCtx, cancel := context.WithTimeout(ctx, 12*time.Second)
	defer cancel()
	res, err := s.Scrape(reqCtx, hostID, 9*time.Second)
	if err == nil && res.Error != "" {
		err = errors.New(res.Error)
	}
	if err != nil {
		s.scrapeFailureCount.Add(1)
		_, _ = s.Store.Pool.Exec(context.Background(), `UPDATE config.hosts
			SET last_scrape_at=now(), last_scrape_ok=false, last_scrape_error=$2 WHERE id=$1`, hostID, truncate(err.Error(), 300))
		s.Log.Debug("scrape failed", "host_id", hostID, "error", err)
		return
	}
	rawSamples, err := metrics.ParsePrometheusText(res.PrometheusText)
	if err != nil {
		s.scrapeFailureCount.Add(1)
		_, _ = s.Store.Pool.Exec(context.Background(), `UPDATE config.hosts
			SET last_scrape_at=now(), last_scrape_ok=false, last_scrape_error=$2 WHERE id=$1`, hostID, truncate("parse: "+err.Error(), 300))
		return
	}
	samples := metrics.ValidateAgentSamples(rawSamples)
	s.samplesAccepted.Add(int64(len(samples)))
	if rejected := len(rawSamples) - len(samples); rejected > 0 {
		s.samplesRejected.Add(int64(rejected))
	}
	if len(samples) == 0 {
		s.scrapeFailureCount.Add(1)
		_, _ = s.Store.Pool.Exec(context.Background(), `UPDATE config.hosts
			SET last_scrape_at=now(), last_scrape_ok=false, last_scrape_error='no allowed samples' WHERE id=$1`, hostID)
		return
	}
	now := time.Now().UTC()
	if err := s.VM.Import(reqCtx, hostID, hostName, samples, now); err != nil {
		s.scrapeFailureCount.Add(1)
		s.importFailureCount.Add(1)
		_, _ = s.Store.Pool.Exec(context.Background(), `UPDATE config.hosts
			SET last_scrape_at=now(), last_scrape_ok=false, last_scrape_error=$2 WHERE id=$1`, hostID, truncate("vm: "+err.Error(), 300))
		s.Log.Warn("metrics store import failed", "host_id", hostID, "backend", s.VM.BackendName(), "error", err)
		return
	}
	if err := s.updateLatest(ctx, hostID, samples, now); err != nil {
		s.Log.Warn("latest metrics update failed", "host_id", hostID, "error", err)
	}
	_, _ = s.Store.Pool.Exec(ctx, `UPDATE config.hosts
		SET status='online', last_seen_at=now(), last_scrape_at=now(), last_scrape_ok=true, last_scrape_error='' WHERE id=$1`, hostID)
	s.mu.Lock()
	fn := s.onHostStatus
	s.mu.Unlock()
	if fn != nil {
		fn(hostID, "online")
	}
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n]
}

type latestRaw struct {
	Name   string            `json:"name"`
	Labels map[string]string `json:"labels,omitempty"`
	Value  float64           `json:"value"`
}

func (s *Server) updateLatest(ctx context.Context, hostID string, samples []metrics.Sample, ts time.Time) error {
	var cpu, mem, disk, load1, load5, load15, rx, tx, uptime *float64
	rawOut := make([]latestRaw, 0, len(samples))
	for _, sample := range samples {
		rawOut = append(rawOut, latestRaw{Name: sample.Name, Labels: sample.Labels, Value: sample.Value})
		v := sample.Value
		switch sample.Name {
		case "micromgr_cpu_usage_percent":
			cpu = &v
		case "micromgr_memory_used_percent":
			mem = &v
		case "micromgr_filesystem_used_percent":
			if disk == nil || v > *disk {
				disk = &v
			}
		case "micromgr_load1":
			load1 = &v
		case "micromgr_load5":
			load5 = &v
		case "micromgr_load15":
			load15 = &v
		case "micromgr_network_receive_bytes_per_second":
			if rx == nil {
				zero := 0.0
				rx = &zero
			}
			*rx += v
		case "micromgr_network_transmit_bytes_per_second":
			if tx == nil {
				zero := 0.0
				tx = &zero
			}
			*tx += v
		case "micromgr_uptime_seconds":
			uptime = &v
		}
	}
	rawJSON, err := json.Marshal(rawOut)
	if err != nil {
		return err
	}
	_, err = s.Store.Pool.Exec(ctx, `INSERT INTO config.host_metrics_latest
		(host_id, cpu_percent, memory_percent, disk_percent, load1, load5, load15, net_rx_bps, net_tx_bps, uptime_seconds, sampled_at, raw)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12::jsonb)
		ON CONFLICT (host_id) DO UPDATE SET
			cpu_percent=EXCLUDED.cpu_percent, memory_percent=EXCLUDED.memory_percent, disk_percent=EXCLUDED.disk_percent,
			load1=EXCLUDED.load1, load5=EXCLUDED.load5, load15=EXCLUDED.load15,
			net_rx_bps=EXCLUDED.net_rx_bps, net_tx_bps=EXCLUDED.net_tx_bps, uptime_seconds=EXCLUDED.uptime_seconds,
			sampled_at=EXCLUDED.sampled_at, raw=EXCLUDED.raw`,
		hostID, cpu, mem, disk, load1, load5, load15, rx, tx, uptime, ts, string(rawJSON))
	return err
}

// RunHealthMonitor marks stale connections offline. Agent offline never
// deletes the host; alerts and last snapshots remain available.
func (s *Server) RunHealthMonitor(ctx context.Context) {
	tick := time.NewTicker(10 * time.Second)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
			cutoff := time.Now().Add(-s.HeartbeatTimeout)
			rows, err := s.Store.Pool.Query(ctx, `UPDATE config.hosts SET status='offline', updated_at=now()
				WHERE status='online' AND last_seen_at < $1 RETURNING id`, cutoff)
			if err != nil {
				s.Log.Warn("health monitor failed", "error", err)
				continue
			}
			s.mu.Lock()
			fn := s.onHostStatus
			s.mu.Unlock()
			for rows.Next() {
				var hostID string
				if rows.Scan(&hostID) == nil && fn != nil {
					fn(hostID, "offline")
				}
			}
			rows.Close()
		}
	}
}

func (s *Server) ScrapeStatus(hostID string) string {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.sessions[hostID] == nil {
		return "offline"
	}
	if s.inFlight[hostID] {
		return "scraping"
	}
	return "connected"
}

func (s *Server) ScrapeIntervalSeconds() int32 {
	return int32(s.ScrapeInterval / time.Second)
}

func (s *Server) DescribeSession(hostID string) string {
	s.mu.Lock()
	defer s.mu.Unlock()
	if sess := s.sessions[hostID]; sess != nil {
		return fmt.Sprintf("%s(%s)", sess.hostName, sess.hostID)
	}
	return "offline"
}
