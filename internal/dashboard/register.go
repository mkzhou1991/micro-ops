package dashboard

import (
	"net/http"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/mkzhou1991/micro-ops/internal/api"
	"github.com/mkzhou1991/micro-ops/internal/auth"
)

type handler struct {
	s         *api.Server
	startedAt time.Time
}

// Register wires the dashboard / observability routes into the API server.
// Callers only need to invoke dashboard.Register(srv) before building
// srv.Router().
func Register(s *api.Server) {
	if s == nil {
		return
	}
	h := &handler{s: s, startedAt: time.Now().UTC()}
	s.AddFeature(h.routes, nil)
}

func (h *handler) routes(r chi.Router) {
	r.Get("/dashboard/summary", h.s.Require(auth.PermHostsRead, h.handleSummary))

	r.Get("/hosts/{id}/metrics/series", h.s.Require(auth.PermMetricsRead, h.handleHostMetricsSeries))
	r.Get("/metrics/catalog", h.s.Require(auth.PermMetricsRead, h.handleMetricsCatalog))
	r.Get("/metrics/explore", h.s.Require(auth.PermMetricsRead, h.handleMetricsExplore))
	r.Get("/metrics/hosts", h.s.Require(auth.PermMetricsRead, h.handleMetricsHostOptions))
	r.Get("/hosts/{id}/services", h.s.Require(auth.PermHostsRead, h.handleHostServices))
	r.Get("/hosts/{id}/containers", h.s.Require(auth.PermHostsRead, h.handleHostContainers))
	r.Get("/hosts/{id}/logs", h.s.Require(auth.PermLogsRead, h.handleHostLogs))

	r.Get("/network/traffic", h.s.Require(auth.PermNetworkRead, h.handleNetworkTraffic))
	r.Get("/network/interfaces", h.s.Require(auth.PermNetworkRead, h.handleNetworkInterfaces))

	// Status endpoints are available to every authenticated principal; the
	// enclosing /api/v1 route group already enforces requireAuth.
	r.Get("/system/health", h.handleSystemHealth)
	r.Get("/system/version", h.handleSystemVersion)
	r.Get("/system/self-monitoring", h.handleSelfMonitoring)
}

func (h *handler) warn(msg string, args ...any) {
	if h != nil && h.s != nil && h.s.Log != nil {
		h.s.Log.Warn(msg, args...)
	}
}

func (h *handler) internalError(w http.ResponseWriter, r *http.Request, msg string) {
	api.WriteError(w, r, http.StatusInternalServerError, "internal_error", msg)
}
