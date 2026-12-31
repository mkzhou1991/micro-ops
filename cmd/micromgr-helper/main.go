package main

import (
	"context"
	"errors"
	"flag"
	"log/slog"
	"net"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"
	"time"

	"github.com/mkzhou1991/micro-ops/gen/helperv1"
	"github.com/mkzhou1991/micro-ops/internal/helper"
	"google.golang.org/grpc"
)

var version = "0.1.0-dev"

func main() {
	var socketPath, policyPath string
	showVersion := flag.Bool("version", false, "print version and exit")
	flag.StringVar(&socketPath, "socket", envOr("MICROMGR_HELPER_SOCKET", "/run/micromgr/helper.sock"), "Unix domain socket path")
	flag.StringVar(&policyPath, "policy", envOr("MICROMGR_HELPER_POLICY", "/etc/micromgr/policy.json"), "root-owned local helper policy JSON")
	flag.Parse()
	if *showVersion {
		println("micromgr-helper " + version)
		return
	}
	log := slog.New(slog.NewJSONHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelInfo}))
	slog.SetDefault(log)
	policy, err := helper.LoadPolicy(policyPath)
	if err != nil {
		log.Error("load helper policy failed", "error", err)
		os.Exit(1)
	}
	policy.PolicyPath = policyPath
	policy.SocketPath = socketPath
	if err := os.MkdirAll(filepath.Dir(socketPath), 0o750); err != nil {
		log.Error("create socket directory failed", "error", err)
		os.Exit(1)
	}
	if err := os.Remove(socketPath); err != nil && !os.IsNotExist(err) {
		log.Error("remove stale helper socket failed", "error", err)
		os.Exit(1)
	}
	lis, err := net.Listen("unix", socketPath)
	if err != nil {
		log.Error("listen helper socket failed", "socket", socketPath, "error", err)
		os.Exit(1)
	}
	defer lis.Close()
	_ = os.Chmod(socketPath, 0o660)
	server := grpc.NewServer(
		grpc.Creds(helper.NewPeerCredentials()),
		grpc.MaxRecvMsgSize(4<<20),
		grpc.MaxSendMsgSize(8<<20),
	)
	helperv1.RegisterHelperServer(server, helper.NewService(policy))
	log.Info("micromgr-helper listening", "socket", socketPath, "version", version,
		"service_manage", policy.AllowServiceManage, "cleanup", policy.AllowCleanup,
		"process_signal", policy.AllowProcessSignal, "port_acl", policy.AllowPortACL)

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	go func() {
		<-ctx.Done()
		done := make(chan struct{})
		go func() {
			server.GracefulStop()
			close(done)
		}()
		select {
		case <-done:
		case <-time.After(5 * time.Second):
			server.Stop()
		}
		_ = os.Remove(socketPath)
	}()
	if err := server.Serve(lis); err != nil && !errors.Is(err, grpc.ErrServerStopped) {
		log.Error("helper server stopped", "error", err)
		os.Exit(1)
	}
}

func envOr(key, fallback string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return fallback
}
