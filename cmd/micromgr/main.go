package main

import (
	"context"
	"errors"
	"flag"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/mkzhou1991/micro-ops/gen/agentv1"
	"github.com/mkzhou1991/micro-ops/internal/agentproxy"
	"github.com/mkzhou1991/micro-ops/internal/api"
	"github.com/mkzhou1991/micro-ops/internal/config"
	"github.com/mkzhou1991/micro-ops/internal/pki"
	"github.com/mkzhou1991/micro-ops/internal/secure"
	"github.com/mkzhou1991/micro-ops/internal/store"
	"github.com/mkzhou1991/micro-ops/internal/vmetrics"
	"google.golang.org/grpc"
)

var version = "0.1.0-dev"

func main() {
	showVersion := flag.Bool("version", false, "print version and exit")
	flag.Parse()
	if *showVersion {
		println("micromgr " + version)
		return
	}
	cfg := config.Load()
	level := slog.LevelInfo
	if cfg.LogLevel == "debug" {
		level = slog.LevelDebug
	}
	log := slog.New(slog.NewJSONHandler(os.Stderr, &slog.HandlerOptions{Level: level}))
	slog.SetDefault(log)
	api.Version = version

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	key, err := secure.LoadOrCreateMasterKey(cfg.MasterKey, cfg.DataDir)
	if err != nil {
		log.Error("master key unavailable", "error", err)
		os.Exit(1)
	}
	authority, err := pki.LoadOrCreate(cfg.DataDir, cfg.TLSHostnames)
	if err != nil {
		log.Error("pki initialization failed", "error", err)
		os.Exit(1)
	}
	var st *store.Store
	for attempt := 1; attempt <= 30; attempt++ {
		st, err = store.Open(ctx, cfg.DatabaseURL, cfg.DBMaxConns)
		if err == nil {
			break
		}
		log.Warn("database unavailable; retrying", "attempt", attempt, "error", err)
		time.Sleep(time.Second)
	}
	if err != nil {
		log.Error("database connection failed", "error", err)
		os.Exit(1)
	}
	defer st.Close()
	if err := st.Migrate(ctx); err != nil {
		log.Error("database migration failed", "error", err)
		os.Exit(1)
	}

	vm := vmetrics.New(cfg.VMURL)
	proxy := agentproxy.New(st, authority, vm, log, cfg.ScrapeInterval, cfg.HeartbeatTimeout)
	srv := api.NewServer(cfg, st, key, authority, vm, proxy, log)
	api.SetVersion(version)

	grpcServer := grpc.NewServer(
		grpc.Creds(authority.GRPCCredentials()),
		grpc.MaxRecvMsgSize(8<<20),
		grpc.MaxSendMsgSize(8<<20),
	)
	agentv1.RegisterEnrollmentServer(grpcServer, proxy)
	agentv1.RegisterAgentProxyServer(grpcServer, proxy)
	grpcLis, err := net.Listen("tcp", cfg.AgentAddr)
	if err != nil {
		log.Error("agent gateway listen failed", "addr", cfg.AgentAddr, "error", err)
		os.Exit(1)
	}
	go func() {
		log.Info("agent gateway listening", "addr", cfg.AgentAddr, "tls", "mTLS")
		if err := grpcServer.Serve(grpcLis); err != nil && !errors.Is(err, grpc.ErrServerStopped) {
			log.Error("agent gateway stopped", "error", err)
		}
	}()

	go proxy.RunScraper(ctx)
	go proxy.RunHealthMonitor(ctx)
	srv.Start(ctx)

	httpServer := &http.Server{
		Addr:              cfg.Addr,
		Handler:           srv.Router(),
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      0,
		IdleTimeout:       120 * time.Second,
	}
	go func() {
		log.Info("control plane HTTP listening", "addr", cfg.Addr, "version", version)
		if err := httpServer.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			log.Error("http server stopped", "error", err)
			stop()
		}
	}()

	<-ctx.Done()
	log.Info("shutting down")
	shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	_ = httpServer.Shutdown(shutdownCtx)
	grpcServer.GracefulStop()
}
