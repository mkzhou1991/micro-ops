package probes

import (
	"context"
	"crypto/x509"
	"encoding/json"
	"errors"
	"log/slog"
	"net"
	"sync"
	"time"

	"github.com/mkzhou1991/micro-ops/internal/api"
	"github.com/mkzhou1991/micro-ops/internal/netguard"
)

const (
	maxConcurrentRuns = 4
	dueProbeBatchSize = 100
)

// Probe mirrors a row of config.probes.
type Probe struct {
	ID              string          `json:"id"`
	Name            string          `json:"name"`
	Type            string          `json:"type"`
	Target          string          `json:"target"`
	IntervalSeconds int             `json:"interval_seconds"`
	TimeoutSeconds  int             `json:"timeout_seconds"`
	ConfigRaw       json.RawMessage `json:"config_json"`
	Enabled         bool            `json:"enabled"`
	CreatedAt       time.Time       `json:"created_at"`
	UpdatedAt       time.Time       `json:"updated_at"`
}

// ResultSummary is the latest result attached to a probe list item.
type ResultSummary struct {
	CheckedAt       time.Time  `json:"checked_at"`
	Success         bool       `json:"success"`
	LatencyMS       float64    `json:"latency_ms"`
	StatusCode      *int       `json:"status_code"`
	CertNotAfter    *time.Time `json:"cert_not_after"`
	CertFingerprint string     `json:"cert_fingerprint"`
	Message         string     `json:"message"`
}

// ProbeListItem is the API representation of a probe with its latest result.
type ProbeListItem struct {
	Probe
	LastResult *ResultSummary `json:"last_result"`

	// Flattened convenience fields mirroring last_result (null when no result).
	LastSuccess    *bool      `json:"last_success"`
	LastLatencyMS  *float64   `json:"last_latency_ms"`
	LastMessage    *string    `json:"last_message"`
	LastStatusCode *int       `json:"last_status_code"`
	LastCheckedAt  *time.Time `json:"last_checked_at"`
}

// ResultItem mirrors a row of config.probe_results.
type ResultItem struct {
	ID              int64      `json:"id"`
	CheckedAt       time.Time  `json:"checked_at"`
	Success         bool       `json:"success"`
	LatencyMS       float64    `json:"latency_ms"`
	StatusCode      *int       `json:"status_code"`
	CertNotAfter    *time.Time `json:"cert_not_after"`
	CertFingerprint string     `json:"cert_fingerprint"`
	Message         string     `json:"message"`
}

// CertificateItem is the API representation of a certificate center row.
type CertificateItem struct {
	ID            string     `json:"id"`
	ProbeID       string     `json:"probe_id"`
	ProbeName     string     `json:"probe_name"`
	Domain        string     `json:"domain"`
	Port          int        `json:"port"`
	Issuer        string     `json:"issuer"`
	NotBefore     *time.Time `json:"not_before"`
	NotAfter      *time.Time `json:"not_after"`
	DaysLeft      int        `json:"days_left"`
	Status        string     `json:"status"`
	Fingerprint   string     `json:"fingerprint"`
	LastCheckedAt time.Time  `json:"last_checked_at"`
}

// ProbeFilter narrows GET /probes.
type ProbeFilter struct {
	Type    string
	Enabled *bool
	Q       string
}

// Service owns probe execution, scheduling, persistence and HTTP handlers.
type Service struct {
	srv          *api.Server
	allowed      []*net.IPNet
	allowlistRaw []string
	rootCAs      *x509.CertPool // test-only injection; nil in production
	now          func() time.Time
	log          *slog.Logger

	inflight sync.Map
	sem      chan struct{}
	wg       sync.WaitGroup

	// Hooks (defaults are the real DB/executor implementations; tests override).
	fetchDueFunc   func(ctx context.Context, now time.Time) ([]Probe, error)
	saveResultFunc func(ctx context.Context, probeID string, res Result) error
	execFunc       func(ctx context.Context, p Probe) Result
}

// NewService builds the probe service, parses the explicit SSRF allowlist and
// logs whether any private targets are allowed.
func NewService(s *api.Server) *Service {
	log := s.Log
	if log == nil {
		log = slog.Default()
	}
	allowed, err := netguard.ParseAllowlist(s.Cfg.ProbeAllowedCIDR)
	if err != nil {
		log.Error("probe allowlist invalid; using empty allowlist", "error", err)
		allowed = nil
	} else if len(allowed) > 0 {
		log.Warn("probe SSRF allowlist active (MICROMGR_PROBE_ALLOWED_CIDRS)", "cidrs", s.Cfg.ProbeAllowedCIDR)
	} else {
		log.Info("probe SSRF allowlist empty; private, loopback, link-local and metadata targets are blocked")
	}
	svc := &Service{
		srv:          s,
		allowed:      allowed,
		allowlistRaw: append([]string(nil), s.Cfg.ProbeAllowedCIDR...),
		now:          time.Now,
		log:          log,
		sem:          make(chan struct{}, maxConcurrentRuns),
	}
	svc.fetchDueFunc = svc.fetchDueProbes
	svc.saveResultFunc = svc.saveResult
	svc.execFunc = svc.Execute
	return svc
}

// Register wires the probe and certificate feature into the API server.
func Register(s *api.Server) {
	svc := NewService(s)
	s.AddFeature(svc.Routes, svc.Start)
}

// Execute runs a probe once, re-validating the target against the SSRF guard.
func (s *Service) Execute(ctx context.Context, p Probe) Result {
	return executeProbe(ctx, p, ExecOptions{Allowed: s.allowed, RootCAs: s.rootCAs, Now: s.now})
}

// Start runs the single-ticker scheduler until ctx is cancelled.
func (s *Service) Start(ctx context.Context) {
	interval := ProbeTickInterval(s.srv.Cfg.ProbeTick)
	s.log.Info("probe scheduler started", "tick", interval.String(), "max_concurrency", maxConcurrentRuns,
		"allowlist_entries", len(s.allowed), "allowlist_cidrs", s.allowlistRaw)
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	s.tick(ctx)
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			s.tick(ctx)
		}
	}
}

// tick finds due probes and launches at most maxConcurrentRuns of them, never
// more than one in flight per probe. Dispatch is non-blocking so the ticker is
// never stalled by a slow target; remaining due probes are picked up next tick.
func (s *Service) tick(ctx context.Context) {
	if ctx.Err() != nil {
		return
	}
	now := s.now().UTC()
	probes, err := s.fetchDueFunc(ctx, now)
	if err != nil {
		if ctx.Err() == nil {
			s.log.Warn("probe scheduler: load due probes failed", "error", err)
		}
		return
	}
	for _, p := range probes {
		if ctx.Err() != nil {
			return
		}
		if _, loaded := s.inflight.LoadOrStore(p.ID, struct{}{}); loaded {
			continue
		}
		select {
		case s.sem <- struct{}{}:
		default:
			// Concurrency budget exhausted; retry remaining probes next tick.
			s.inflight.Delete(p.ID)
			return
		}
		s.wg.Add(1)
		go s.runProbe(ctx, p)
	}
}

func (s *Service) runProbe(ctx context.Context, p Probe) {
	defer s.wg.Done()
	defer func() {
		<-s.sem
		s.inflight.Delete(p.ID)
	}()
	res := s.execFunc(ctx, p)
	if ctx.Err() != nil {
		return
	}
	saveCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	if err := s.saveResultFunc(saveCtx, p.ID, res); err != nil {
		s.log.Warn("probe scheduler: save result failed", "probe_id", p.ID, "error", err)
	}
}

// waitIdle blocks until all launched probe goroutines finish (used by tests).
func (s *Service) waitIdle() { s.wg.Wait() }

// IsValidationError reports whether err is a 422-style validation error.
func IsValidationError(err error) bool {
	var ve *ValidationError
	return errors.As(err, &ve)
}
