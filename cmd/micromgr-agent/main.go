package main

import (
	"context"
	"flag"
	"log/slog"
	"os"
	"os/signal"
	"syscall"

	"github.com/mkzhou1991/micro-ops/internal/agent"
)

var version = "0.1.0-dev"

func main() {
	var opts agent.Options
	showVersion := flag.Bool("version", false, "print version and exit")
	flag.StringVar(&opts.Server, "server", envOr("MICROMGR_AGENT_SERVER", "127.0.0.1:8443"), "control plane agent gateway host:port")
	flag.StringVar(&opts.ServerName, "server-name", os.Getenv("MICROMGR_AGENT_SERVER_NAME"), "TLS server name override")
	flag.StringVar(&opts.Token, "token", os.Getenv("MICROMGR_ENROLL_TOKEN"), "one-time enrollment token (only needed for first enrollment)")
	flag.StringVar(&opts.CAFile, "ca", os.Getenv("MICROMGR_AGENT_CA"), "CA certificate PEM file")
	flag.StringVar(&opts.CAURL, "ca-url", os.Getenv("MICROMGR_AGENT_CA_URL"), "URL used to download CA certificate on first enrollment")
	flag.StringVar(&opts.CASHA256, "ca-sha256", os.Getenv("MICROMGR_AGENT_CA_SHA256"), "expected SHA-256 fingerprint of the CA DER certificate")
	flag.StringVar(&opts.DataDir, "data-dir", envOr("MICROMGR_AGENT_DATA_DIR", agent.DefaultStateDir()), "state directory (private key and certificate, 0600)")
	flag.StringVar(&opts.HelperSocket, "helper-socket", envOr("MICROMGR_HELPER_SOCKET", "/run/micromgr/helper.sock"), "helper Unix socket path")
	flag.Parse()
	if *showVersion {
		println("micromgr-agent " + version)
		return
	}
	opts.Version = version
	opts.Logger = slog.New(slog.NewJSONHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelInfo}))
	slog.SetDefault(opts.Logger)
	a, err := agent.New(opts)
	if err != nil {
		opts.Logger.Error("agent initialization failed", "error", err)
		os.Exit(1)
	}
	defer a.Close()
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := a.Run(ctx); err != nil && ctx.Err() == nil {
		opts.Logger.Error("agent exited", "error", err)
		os.Exit(1)
	}
}

func envOr(key, fallback string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return fallback
}
