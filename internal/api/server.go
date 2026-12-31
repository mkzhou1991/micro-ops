package api

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/mkzhou1991/micro-ops/internal/agentproxy"
	"github.com/mkzhou1991/micro-ops/internal/auth"
	"github.com/mkzhou1991/micro-ops/internal/config"
	"github.com/mkzhou1991/micro-ops/internal/pki"
	"github.com/mkzhou1991/micro-ops/internal/secure"
	"github.com/mkzhou1991/micro-ops/internal/store"
	"github.com/mkzhou1991/micro-ops/internal/vmetrics"
)

type Server struct {
	Cfg      config.Config
	Store    *store.Store
	Key      []byte
	PKI      *pki.Authority
	VM       *vmetrics.Client
	Proxy    *agentproxy.Server
	Log      *slog.Logger
	StaticFS http.Handler

	setupToken     string
	setupGenerated bool
	loginLimiter   *loginLimiter
	features       []Feature
}

// Version is overridden at build time via -ldflags "-X ...".
var Version = "0.1.0-dev"

func SetVersion(v string) {
	if v != "" {
		Version = v
	}
}

// Features is filled by the application wiring with higher-level services
// (alerts, probes, jobs, backups, AI, network, ...). Keeping it a pointer on
// Server lets those modules register routes and workers without import cycles.
type Feature struct {
	Routes func(r chi.Router)
	Start  func(ctx context.Context)
}

func NewServer(cfg config.Config, st *store.Store, key []byte, authority *pki.Authority, vm *vmetrics.Client, proxy *agentproxy.Server, log *slog.Logger) *Server {
	s := &Server{Cfg: cfg, Store: st, Key: key, PKI: authority, VM: vm, Proxy: proxy, Log: log, loginLimiter: newLoginLimiter()}
	s.setupToken = cfg.SetupToken
	if s.setupToken == "" {
		if tok, err := secure.RandomToken(32); err == nil {
			s.setupToken = "setup_" + tok
			s.setupGenerated = true
		}
	}
	var initialized bool
	_ = st.Pool.QueryRow(context.Background(), `SELECT EXISTS(SELECT 1 FROM config.users)`).Scan(&initialized)
	if !initialized && s.setupGenerated {
		path := filepath.Join(cfg.DataDir, "setup-token.txt")
		if err := os.MkdirAll(cfg.DataDir, 0o700); err == nil {
			if werr := os.WriteFile(path, []byte(s.setupToken+"\n"), 0o600); werr == nil {
				log.Warn("first-run setup token generated; read it from the 0600 file and use it once", "setup_token_file", path)
			} else {
				log.Error("first-run setup token generated but could not be written; set MICROMGR_SETUP_TOKEN", "setup_token_file", path, "error", werr)
			}
		} else {
			log.Error("first-run setup token generated but data directory is unavailable; set MICROMGR_SETUP_TOKEN", "error", err)
		}
	}
	return s
}

func (s *Server) Router() http.Handler {
	r := chi.NewRouter()
	r.Use(s.baseMiddleware)

	r.Get("/healthz", s.handleHealthz)
	r.Get("/readyz", s.handleReadyz)
	r.Get("/metrics", s.handleMetrics)
	r.Get("/api/v1/pki/ca", s.handlePublicCA)
	r.Get("/api/v1/setup/status", s.handleSetupStatus)
	r.Post("/api/v1/setup/init", s.handleSetupInit)
	r.Post("/api/v1/auth/login", s.handleLogin)
	r.Post("/api/v1/auth/2fa/verify", s.handleVerify2FA)

	r.Route("/api/v1", func(r chi.Router) {
		r.Use(s.requireAuth)
		r.Post("/auth/logout", s.handleLogout)
		r.Get("/me", s.handleMe)
		r.Post("/me/password", s.handleChangePassword)
		r.Get("/hosts", s.require(auth.PermHostsRead, s.handleListHosts))
		r.Get("/hosts/{id}", s.require(auth.PermHostsRead, s.handleGetHost))
		r.Patch("/hosts/{id}", s.require(auth.PermHostsManage, s.handlePatchHost))
		r.Patch("/hosts/{id}/capabilities", s.require(auth.PermHostsManage, s.handlePatchCapabilities))
		r.Post("/hosts/{id}/approve", s.require(auth.PermHostsManage, s.handleApproveHost))
		r.Post("/hosts/{id}/reject", s.require(auth.PermHostsManage, s.handleRejectHost))
		r.Post("/hosts/{id}/revoke", s.require(auth.PermHostsManage, s.handleRevokeHost))
		r.Post("/hosts/{id}/maintenance", s.require(auth.PermHostsManage, s.handleMaintenanceHost))
		r.Get("/enrollment-tokens", s.require(auth.PermHostsManage, s.handleListEnrollmentTokens))
		r.Post("/enrollment-tokens", s.require(auth.PermHostsManage, s.handleCreateEnrollmentToken))
		r.Post("/enrollment-tokens/{id}/revoke", s.require(auth.PermHostsManage, s.handleRevokeEnrollmentToken))
		r.Get("/host-groups", s.require(auth.PermHostsRead, s.handleListGroups))
		for _, f := range s.features {
			if f.Routes != nil {
				f.Routes(r)
			}
		}
	})

	if s.StaticFS != nil {
		r.Handle("/*", s.StaticFS)
	}
	return r
}

func (s *Server) AddFeature(routes func(r chi.Router), start func(ctx context.Context)) {
	s.features = append(s.features, Feature{Routes: routes, Start: start})
}

func (s *Server) Start(ctx context.Context) {
	for _, f := range s.features {
		if f.Start != nil {
			go f.Start(ctx)
		}
	}
}

func (s *Server) handlePublicCA(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/x-pem-file")
	w.Header().Set("Cache-Control", "public, max-age=300")
	_, _ = w.Write(s.PKI.CACertPEM)
}

func (s *Server) handleHealthz(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{"status": "ok", "time": time.Now().UTC()})
}

func (s *Server) handleReadyz(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 2*time.Second)
	defer cancel()
	dbOK := s.Store.Pool.Ping(ctx) == nil
	vmOK := s.VM != nil && s.VM.Health(ctx) == nil
	status := http.StatusOK
	state := "ready"
	if !dbOK {
		status, state = http.StatusServiceUnavailable, "unavailable"
	} else if !vmOK {
		state = "degraded"
	}
	writeJSON(w, status, map[string]any{"status": state, "database": dbOK, "victoriametrics": vmOK, "time": time.Now().UTC()})
}

func (s *Server) handleMetrics(w http.ResponseWriter, r *http.Request) {
	// Only loopback callers may scrape the self-monitoring endpoint unless a
	// token is supplied; host header alone is not trusted.
	p, err := s.authenticate(r)
	if err != nil && clientIP(r) != "127.0.0.1" && clientIP(r) != "::1" {
		writeError(w, r, http.StatusUnauthorized, "auth.required", "authentication required")
		return
	}
	_ = p
	ctx, cancel := context.WithTimeout(r.Context(), 2*time.Second)
	defer cancel()
	var agentsOnline, hostsTotal int
	_ = s.Store.Pool.QueryRow(ctx, `SELECT count(*) FILTER (WHERE status='online'), count(*) FROM config.hosts`).Scan(&agentsOnline, &hostsTotal)
	var jobsQueued, jobsRunning int
	_ = s.Store.Pool.QueryRow(ctx, `SELECT count(*) FILTER (WHERE status='queued'), count(*) FILTER (WHERE status IN ('dispatched','running')) FROM jobs.jobs`).Scan(&jobsQueued, &jobsRunning)
	var alertsActive int
	_ = s.Store.Pool.QueryRow(ctx, `SELECT count(*) FROM config.alert_instances WHERE status IN ('pending','firing','acked')`).Scan(&alertsActive)
	w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
	_, _ = w.Write([]byte("# HELP micromgr_agents_online Approved hosts with an active agent tunnel\n# TYPE micromgr_agents_online gauge\n"))
	_, _ = w.Write([]byte("micromgr_agents_online " + itoa(agentsOnline) + "\n"))
	_, _ = w.Write([]byte("micromgr_hosts_total " + itoa(hostsTotal) + "\n"))
	_, _ = w.Write([]byte("micromgr_jobs_queued " + itoa(jobsQueued) + "\n"))
	_, _ = w.Write([]byte("micromgr_jobs_active " + itoa(jobsRunning) + "\n"))
	_, _ = w.Write([]byte("micromgr_alerts_active " + itoa(alertsActive) + "\n"))
}

func itoa(n int) string {
	b, _ := json.Marshal(n)
	return string(b)
}

func caFingerprint(pemBytes []byte) string {
	// Fingerprint the PEM block's DER content by decoding it.
	block, _ := pem.Decode(pemBytes)
	if block == nil {
		return ""
	}
	sum := sha256.Sum256(block.Bytes)
	return hex.EncodeToString(sum[:])
}
