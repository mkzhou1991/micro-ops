package config

import (
	"os"
	"strconv"
	"strings"
	"time"
)

// Config is intentionally environment-driven so the same binary works in
// Docker Compose, systemd and local tests. Secrets never have production
// defaults; test-only values live in scripts or the developer's shell.
type Config struct {
	Addr                 string
	AgentAddr            string
	AgentPublicAddr      string
	PublicURL            string
	DataDir              string
	DatabaseURL          string
	VMURL                string
	MetricsBackend       string
	MetricsRetentionDays int
	MetricsScrapeToken   string
	AlertRetentionDays   int
	PrometheusDataDir    string
	BackupDir            string
	SetupToken           string
	MasterKey            string
	TLSHostnames         []string
	ScrapeInterval       time.Duration
	HeartbeatTimeout     time.Duration
	EvalInterval         time.Duration
	ProbeTick            time.Duration
	ProbeAllowedCIDR     []string
	LogLevel             string
	DBMaxConns           int32
	AIEnabled            bool
}

func env(key, fallback string) string {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		return v
	}
	return fallback
}

func envBool(key string, fallback bool) bool {
	v := strings.TrimSpace(os.Getenv(key))
	if v == "" {
		return fallback
	}
	b, err := strconv.ParseBool(v)
	if err != nil {
		return fallback
	}
	return b
}

func durationSeconds(key string, fallback time.Duration) time.Duration {
	v := strings.TrimSpace(os.Getenv(key))
	if v == "" {
		return fallback
	}
	if d, err := time.ParseDuration(v); err == nil {
		return d
	}
	if n, err := strconv.Atoi(v); err == nil && n > 0 {
		return time.Duration(n) * time.Second
	}
	return fallback
}

func envInt(key string, fallback, min, max int) int {
	v := strings.TrimSpace(os.Getenv(key))
	if v == "" {
		return fallback
	}
	n, err := strconv.Atoi(v)
	if err != nil || n < min || n > max {
		return fallback
	}
	return n
}

func csv(key string) []string {
	var out []string
	for _, p := range strings.Split(os.Getenv(key), ",") {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}

func Load() Config {
	dataDir := env("MICROMGR_DATA_DIR", "./data")
	dbMax := int32(20)
	if n, err := strconv.Atoi(env("MICROMGR_DB_MAX_CONNS", "20")); err == nil && n > 0 {
		dbMax = int32(n)
	}
	metricsBackend := strings.ToLower(env("MICROMGR_METRICS_BACKEND", "auto"))
	switch metricsBackend {
	case "auto", "prometheus", "victoriametrics", "vm", "prom":
	default:
		metricsBackend = "auto"
	}
	metricsURL := env("MICROMGR_TSDB_URL", "")
	if metricsURL == "" {
		metricsURL = env("MICROMGR_VM_URL", "")
	}
	if metricsURL == "" {
		if metricsBackend == "prometheus" || metricsBackend == "prom" {
			metricsURL = "http://127.0.0.1:9090"
		} else {
			metricsURL = "http://127.0.0.1:8428"
		}
	}
	hosts := csv("MICROMGR_TLS_SAN")
	if len(hosts) == 0 {
		hosts = []string{"localhost", "127.0.0.1", "micromgr", "host.docker.internal", "host.kiri.internal"}
	}
	return Config{
		Addr:                 env("MICROMGR_ADDR", "127.0.0.1:8080"),
		AgentAddr:            env("MICROMGR_AGENT_ADDR", "0.0.0.0:8443"),
		AgentPublicAddr:      env("MICROMGR_AGENT_PUBLIC_ADDR", "127.0.0.1:8443"),
		PublicURL:            env("MICROMGR_PUBLIC_URL", "http://127.0.0.1:8080"),
		DataDir:              dataDir,
		DatabaseURL:          env("MICROMGR_DATABASE_URL", "postgres://micromgr@127.0.0.1:5432/micromgr?sslmode=disable"),
		VMURL:                strings.TrimRight(metricsURL, "/"),
		MetricsBackend:       metricsBackend,
		MetricsRetentionDays: envInt("MICROMGR_METRICS_RETENTION_DAYS", 400, 1, 3650),
		MetricsScrapeToken:   os.Getenv("MICROMGR_METRICS_SCRAPE_TOKEN"),
		AlertRetentionDays:   envInt("MICROMGR_ALERT_RETENTION_DAYS", 400, 0, 3650),
		PrometheusDataDir:    env("MICROMGR_PROMETHEUS_DATA_DIR", ""),
		BackupDir:            env("MICROMGR_BACKUP_DIR", dataDir+"/backups"),
		SetupToken:           os.Getenv("MICROMGR_SETUP_TOKEN"),
		MasterKey:            os.Getenv("MICROMGR_MASTER_KEY"),
		TLSHostnames:         hosts,
		ScrapeInterval:       durationSeconds("MICROMGR_SCRAPE_INTERVAL", 15*time.Second),
		HeartbeatTimeout:     durationSeconds("MICROMGR_HEARTBEAT_TIMEOUT", 60*time.Second),
		EvalInterval:         durationSeconds("MICROMGR_EVAL_INTERVAL", 5*time.Second),
		ProbeTick:            durationSeconds("MICROMGR_PROBE_TICK", 5*time.Second),
		ProbeAllowedCIDR:     csv("MICROMGR_PROBE_ALLOWED_CIDRS"),
		LogLevel:             env("MICROMGR_LOG_LEVEL", "info"),
		DBMaxConns:           dbMax,
		AIEnabled:            envBool("MICROMGR_AI_ENABLED", false),
	}
}
