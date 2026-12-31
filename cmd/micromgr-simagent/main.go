package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"math"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/mkzhou1991/micro-ops/gen/agentv1"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/keepalive"
	"google.golang.org/grpc/status"
)

// micromgr-simagent is a TEST/LOAD-GENERATION-ONLY simulator. It speaks the
// same enrollment/tunnel/scrape protocol as the real agent, but returns
// synthetic metrics and read-only sample command data. It never executes host
// commands and reports write actions as helper_unavailable. It is used for
// 120/300-agent scale tests and UI fixture generation; the real agent is in
// cmd/micromgr-agent.

type simHost struct {
	Index     int
	Name      string
	HostID    string
	IP        string
	Role      string
	Key       *ecdsa.PrivateKey
	CertPEM   []byte
	KeyPEM    []byte
	CAPEM     []byte
	Server    string
	ServerTLS string
	Stop      chan struct{}
	State     atomic.Int64
	MsgSent   atomic.Int64
}

var version = "0.1.0-sim"

func main() {
	var (
		server      = flag.String("server", "127.0.0.1:8443", "control plane agent gateway")
		serverName  = flag.String("server-name", "localhost", "TLS server name")
		token       = flag.String("token", os.Getenv("MICROMGR_ENROLL_TOKEN"), "multi-use enrollment token")
		caURL       = flag.String("ca-url", "http://127.0.0.1:8080/api/v1/pki/ca", "CA download URL")
		caFile      = flag.String("ca", "", "CA certificate PEM file (overrides --ca-url)")
		caSHA       = flag.String("ca-sha256", "", "expected CA fingerprint")
		count       = flag.Int("count", 1, "number of simulated hosts")
		names       = flag.String("names", "", "comma-separated explicit hostnames (overrides prefix/count naming)")
		prefix      = flag.String("prefix", "sim-host", "hostname prefix")
		start       = flag.Int("start-index", 1, "index offset for generated hostnames")
		spikeEvery  = flag.Int("spike-every", 23, "every Nth simulated host reports high CPU/disk (> thresholds); 0 disables")
		noCommands  = flag.Bool("no-commands", false, "return helper_unavailable for all command requests (pure scrape load mode)")
		showVersion = flag.Bool("version", false, "print version and exit")
	)
	flag.Parse()
	if *showVersion {
		println("micromgr-simagent " + version)
		return
	}
	log := slog.New(slog.NewJSONHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelInfo}))
	slog.SetDefault(log)
	if *token == "" {
		log.Error("--token is required (create an enrollment token with max_uses >= count)")
		os.Exit(2)
	}
	hostNames := []string{}
	if strings.TrimSpace(*names) != "" {
		for _, n := range strings.Split(*names, ",") {
			if n = strings.TrimSpace(n); n != "" {
				hostNames = append(hostNames, n)
			}
		}
		*count = len(hostNames)
	} else {
		for i := 0; i < *count; i++ {
			hostNames = append(hostNames, fmt.Sprintf("%s-%03d", *prefix, *start+i))
		}
	}
	if *count <= 0 || *count > 1000 {
		log.Error("count must be between 1 and 1000")
		os.Exit(2)
	}
	caPEM, err := loadCA(*caFile, *caURL)
	if err != nil {
		log.Error("load CA failed", "error", err)
		os.Exit(1)
	}
	if err := verifyCAFingerprint(caPEM, *caSHA); err != nil {
		log.Error("CA verification failed", "error", err)
		os.Exit(1)
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	roles := map[string]string{
		"web-01": "Nginx 网关", "db-01": "PostgreSQL 主库", "docker-01": "Docker 应用宿主",
		"cache-01": "Redis 缓存", "nas-01": "归档备份", "edge-01": "边缘代理节点",
	}
	ipMap := map[string]string{
		"web-01": "10.0.10.211", "db-01": "10.0.10.221", "docker-01": "10.0.10.231",
		"cache-01": "10.0.10.241", "nas-01": "10.0.10.251", "edge-01": "10.0.10.200",
	}
	hosts := make([]*simHost, 0, *count)
	for i, name := range hostNames {
		ip := ipMap[name]
		if ip == "" {
			ip = fmt.Sprintf("10.20.%d.%d", (i/240)+1, (i%240)+1)
		}
		role := roles[name]
		if role == "" {
			role = "模拟工作节点"
		}
		hosts = append(hosts, &simHost{
			Index: i, Name: name, IP: ip, Role: role, Server: *server, ServerTLS: *serverName,
			CAPEM: caPEM, Stop: make(chan struct{}),
		})
	}
	log.Info("enrolling simulated hosts", "count", len(hosts))
	sem := make(chan struct{}, 16)
	var wg sync.WaitGroup
	var enrollErr atomic.Int64
	for _, h := range hosts {
		wg.Add(1)
		go func(h *simHost) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			if err := enrollHost(ctx, h, *token, []byte{}); err != nil {
				enrollErr.Add(1)
				log.Error("sim enroll failed", "name", h.Name, "error", err)
			}
		}(h)
	}
	wg.Wait()
	okHosts := make([]*simHost, 0, len(hosts))
	for _, h := range hosts {
		if h.HostID != "" {
			okHosts = append(okHosts, h)
		}
	}
	log.Info("enrollment finished", "enrolled", len(okHosts), "failed", enrollErr.Load())
	if len(okHosts) == 0 {
		os.Exit(1)
	}
	for _, h := range okHosts {
		wg.Add(1)
		go func(h *simHost) {
			defer wg.Done()
			runHost(ctx, log, h, *spikeEvery, !*noCommands)
		}(h)
	}
	wg.Wait()
	log.Info("all simulated hosts stopped")
}

func loadCA(file, url string) ([]byte, error) {
	if file != "" {
		return os.ReadFile(file)
	}
	client := &http.Client{Timeout: 15 * time.Second}
	resp, err := client.Get(url)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode/100 != 2 {
		return nil, fmt.Errorf("CA download HTTP %d", resp.StatusCode)
	}
	return io.ReadAll(io.LimitReader(resp.Body, 64*1024))
}

func verifyCAFingerprint(caPEM []byte, want string) error {
	if want == "" {
		return nil
	}
	block, _ := pem.Decode(caPEM)
	if block == nil {
		return errors.New("invalid CA PEM")
	}
	sum := sha256.Sum256(block.Bytes)
	if !strings.EqualFold(hex.EncodeToString(sum[:]), strings.TrimSpace(want)) {
		return errors.New("CA fingerprint mismatch")
	}
	return nil
}

func tlsConfig(caPEM, certPEM, keyPEM []byte, serverName string) (*tls.Config, error) {
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(caPEM) {
		return nil, errors.New("invalid CA PEM")
	}
	cfg := &tls.Config{RootCAs: pool, ServerName: serverName, MinVersion: tls.VersionTLS12}
	if len(certPEM) > 0 {
		cert, err := tls.X509KeyPair(certPEM, keyPEM)
		if err != nil {
			return nil, err
		}
		cfg.Certificates = []tls.Certificate{cert}
	}
	return cfg, nil
}

func enrollHost(ctx context.Context, h *simHost, token string, _ []byte) error {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return err
	}
	h.Key = key
	csrDER, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{
		Subject: pkix.Name{CommonName: h.Name}, DNSNames: []string{h.Name},
	}, key)
	if err != nil {
		return err
	}
	csrPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: csrDER})
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		return err
	}
	h.KeyPEM = pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	cfg, err := tlsConfig(h.CAPEM, nil, nil, h.ServerTLS)
	if err != nil {
		return err
	}
	conn, err := grpc.NewClient(h.Server, grpc.WithTransportCredentials(credentials.NewTLS(cfg)))
	if err != nil {
		return err
	}
	defer conn.Close()
	callCtx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	resp, err := agentv1.NewEnrollmentClient(conn).Enroll(callCtx, &agentv1.EnrollRequest{
		BootstrapToken: token, CsrPem: csrPEM,
		HostInfo: &agentv1.HostInfo{
			Hostname: h.Name, Os: "Ubuntu 24.04 LTS (simulated)", Kernel: "6.8.0-sim",
			Arch: "amd64", CpuModel: "Simulated Xeon", CpuCores: 8, MemBytes: 16 << 30,
			IpAddresses: []string{h.IP}, AgentVersion: version, BootId: fmt.Sprintf("sim-%d", h.Index),
			CapabilitiesJson: `{"simulated":true,"procfs":true}`,
		},
	})
	if err != nil {
		return err
	}
	h.HostID = resp.HostId
	h.CertPEM = resp.ClientCertPem
	if len(resp.CaCertPem) > 0 {
		h.CAPEM = resp.CaCertPem
	}
	return nil
}

func runHost(ctx context.Context, log *slog.Logger, h *simHost, spikeEvery int, simulateCommands bool) {
	for {
		if ctx.Err() != nil {
			return
		}
		if err := runHostTunnel(ctx, log, h, spikeEvery, simulateCommands); err != nil {
			if ctx.Err() != nil {
				return
			}
			st, ok := status.FromError(err)
			if ok && st.Code() == codes.PermissionDenied && strings.Contains(st.Message(), "host_pending") {
				log.Info("sim host waiting for approval", "name", h.Name, "host_id", h.HostID)
			} else {
				log.Debug("sim tunnel disconnected; reconnecting", "name", h.Name, "error", err)
			}
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(5 * time.Second):
		}
	}
}

func runHostTunnel(ctx context.Context, log *slog.Logger, h *simHost, spikeEvery int, simulateCommands bool) error {
	cfg, err := tlsConfig(h.CAPEM, h.CertPEM, h.KeyPEM, h.ServerTLS)
	if err != nil {
		return err
	}
	conn, err := grpc.NewClient(h.Server,
		grpc.WithTransportCredentials(credentials.NewTLS(cfg)),
		grpc.WithKeepaliveParams(keepalive.ClientParameters{Time: 30 * time.Second, Timeout: 10 * time.Second, PermitWithoutStream: true}),
		grpc.WithDefaultCallOptions(grpc.MaxCallRecvMsgSize(8<<20)),
	)
	if err != nil {
		return err
	}
	defer conn.Close()
	runCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	stream, err := agentv1.NewAgentProxyClient(conn).Tunnel(runCtx)
	if err != nil {
		return err
	}
	var sendMu sync.Mutex
	send := func(msg *agentv1.AgentMessage) error {
		sendMu.Lock()
		defer sendMu.Unlock()
		h.MsgSent.Add(1)
		return stream.Send(msg)
	}
	if err := send(&agentv1.AgentMessage{Payload: &agentv1.AgentMessage_Hello{Hello: &agentv1.Hello{
		HostId: h.HostID, AgentVersion: version, Hostname: h.Name,
	}}}); err != nil {
		return err
	}
	for {
		msg, err := stream.Recv()
		if err != nil {
			if errors.Is(err, io.EOF) {
				return errors.New("tunnel closed")
			}
			return err
		}
		switch p := msg.Payload.(type) {
		case *agentv1.ServerMessage_Welcome:
			log.Info("sim host online", "name", h.Name, "host_id", h.HostID, "scrape_interval_s", p.Welcome.ScrapeIntervalSeconds)
		case *agentv1.ServerMessage_Ping:
			_ = send(&agentv1.AgentMessage{Payload: &agentv1.AgentMessage_Pong{Pong: &agentv1.Pong{SentUnixMs: p.Ping.SentUnixMs}}})
		case *agentv1.ServerMessage_ScrapeRequest:
			req := p.ScrapeRequest
			go func() {
				start := time.Now()
				text := syntheticMetrics(h, spikeEvery)
				_ = send(&agentv1.AgentMessage{Payload: &agentv1.AgentMessage_ScrapeResponse{ScrapeResponse: &agentv1.ScrapeResponse{
					RequestId: req.RequestId, PrometheusText: text, DurationMs: time.Since(start).Milliseconds(),
					CollectedAtUnixMs: time.Now().UnixMilli(),
				}}})
			}()
		case *agentv1.ServerMessage_CommandRequest:
			req := p.CommandRequest
			go func() {
				start := time.Now()
				data, code, message := syntheticCommand(h, req.Kind, simulateCommands)
				resp := &agentv1.CommandResponse{RequestId: req.RequestId, DataJson: string(data), DurationMs: time.Since(start).Milliseconds()}
				if code != "" {
					resp.ErrorCode, resp.Error, resp.DataJson = code, message, ""
				}
				_ = send(&agentv1.AgentMessage{Payload: &agentv1.AgentMessage_CommandResponse{CommandResponse: resp}})
			}()
		case *agentv1.ServerMessage_ActionRequest:
			req := p.ActionRequest
			go func() {
				res := &agentv1.ActionResult{JobId: req.JobId, Status: "failed", ExitCode: 1, ErrorCode: "helper_unavailable", Message: "simulator does not execute host actions"}
				if req.ActionType == "diagnostics.collect" {
					raw, _ := json.Marshal(map[string]any{"summary": "simulated read-only diagnostics", "host": h.Name})
					res = &agentv1.ActionResult{JobId: req.JobId, Status: "success", ResultJson: string(raw)}
				}
				_ = send(&agentv1.AgentMessage{Payload: &agentv1.AgentMessage_ActionResult{ActionResult: res}})
			}()
		}
	}
}

func syntheticMetrics(h *simHost, spikeEvery int) string {
	t := float64(time.Now().Unix())
	phase := float64(h.Index) * 0.7
	cpu := 22 + 16*math.Sin(t/95+phase) + 8*math.Sin(t/21+phase*2)
	mem := 46 + 14*math.Sin(t/180+phase)
	disk := 38 + float64(h.Index%17)
	spike := spikeEvery > 0 && (h.Index+1)%spikeEvery == 0
	if spike {
		cpu = 94.2
		disk = 92.4
	}
	if cpu < 0.5 {
		cpu = 0.5
	}
	if cpu > 99 {
		cpu = 99
	}
	if mem < 1 {
		mem = 1
	}
	if mem > 99 {
		mem = 99
	}
	if disk > 99 {
		disk = 99
	}
	var sb strings.Builder
	sb.WriteString("# MicroOps simulated metrics (test/load fixture only)\n")
	fmt.Fprintf(&sb, "micromgr_agent_info{version=%q} 1\n", version)
	fmt.Fprintf(&sb, "micromgr_cpu_usage_percent %.3f\n", cpu)
	for _, m := range []struct {
		mode string
		v    float64
	}{{"user", cpu * 0.62}, {"system", cpu * 0.23}, {"iowait", cpu * 0.10}, {"steal", cpu * 0.02}} {
		fmt.Fprintf(&sb, "micromgr_cpu_mode_percent{mode=%q} %.3f\n", m.mode, m.v)
	}
	fmt.Fprintf(&sb, "micromgr_load1 %.2f\nmicromgr_load5 %.2f\nmicromgr_load15 %.2f\n",
		cpu*0.08, cpu*0.065, cpu*0.055)
	fmt.Fprintf(&sb, "micromgr_memory_used_percent %.3f\n", mem)
	fmt.Fprintf(&sb, "micromgr_memory_available_bytes %.0f\n", float64(16<<30)*(1-mem/100))
	fmt.Fprintf(&sb, "micromgr_swap_used_percent %.2f\n", 4+3*math.Sin(t/300+phase))
	fmt.Fprintf(&sb, "micromgr_filesystem_used_percent{device=\"/dev/sda1\",mountpoint=\"/\"} %.3f\n", disk)
	fmt.Fprintf(&sb, "micromgr_filesystem_used_percent{device=\"/dev/sdb1\",mountpoint=\"/data\"} %.3f\n", math.Max(1, disk-18))
	fmt.Fprintf(&sb, "micromgr_filesystem_inode_used_percent{device=\"/dev/sda1\",mountpoint=\"/\"} %.3f\n", float64(12+h.Index%20))
	nicRx := 180000 + 120000*math.Sin(t/40+phase)
	nicTx := 90000 + 60000*math.Sin(t/45+phase)
	if nicRx < 1024 {
		nicRx = 1024
	}
	if nicTx < 512 {
		nicTx = 512
	}
	for _, nic := range []string{"eth0", "docker0"} {
		scale := 1.0
		if nic == "docker0" {
			scale = 0.35
		}
		fmt.Fprintf(&sb, "micromgr_network_receive_bytes_per_second{nic=%q} %.2f\n", nic, nicRx*scale)
		fmt.Fprintf(&sb, "micromgr_network_transmit_bytes_per_second{nic=%q} %.2f\n", nic, nicTx*scale)
		fmt.Fprintf(&sb, "micromgr_network_receive_packets_per_second{nic=%q} %.2f\n", nic, nicRx*scale/900)
		fmt.Fprintf(&sb, "micromgr_network_transmit_packets_per_second{nic=%q} %.2f\n", nic, nicTx*scale/900)
		fmt.Fprintf(&sb, "micromgr_network_receive_errors_per_second{nic=%q} 0\n", nic)
		fmt.Fprintf(&sb, "micromgr_network_transmit_errors_per_second{nic=%q} 0\n", nic)
		fmt.Fprintf(&sb, "micromgr_network_receive_drops_per_second{nic=%q} 0\n", nic)
		fmt.Fprintf(&sb, "micromgr_network_transmit_drops_per_second{nic=%q} 0\n", nic)
	}
	fmt.Fprintf(&sb, "micromgr_tcp_connections{state=\"ESTABLISHED\"} %d\n", 12+h.Index%30)
	fmt.Fprintf(&sb, "micromgr_tcp_connections{state=\"LISTEN\"} %d\n", 4+h.Index%5)
	fmt.Fprintf(&sb, "micromgr_uptime_seconds %.0f\n", 86400*float64(h.Index%60)+t-1700000000)
	fmt.Fprintf(&sb, "micromgr_filefd_used_percent %.2f\n", 4+float64(h.Index%9))
	fmt.Fprintf(&sb, "micromgr_procs_running %d\n", 2+h.Index%25)
	return sb.String()
}

func syntheticCommand(h *simHost, kind string, enabled bool) (json.RawMessage, string, string) {
	if !enabled {
		return nil, "helper_unavailable", "simulator command emulation disabled"
	}
	switch kind {
	case "host.info":
		b, _ := json.Marshal(map[string]any{"hostname": h.Name, "os": "Ubuntu 24.04 LTS (simulated)", "kernel": "6.8.0-sim", "arch": "amd64", "cpu_cores": 8, "mem_bytes": 16 << 30, "ip_addresses": []string{h.IP}, "simulated": true})
		return b, "", ""
	case "diagnostics.collect":
		b, _ := json.Marshal(map[string]any{"summary": "simulated read-only diagnostics", "hostname": h.Name})
		return b, "", ""
	case "services.list":
		services := []map[string]any{
			{"unit": "nginx.service", "load": "loaded", "active": "active", "sub": "running", "description": "Nginx HTTP Server (simulated)"},
			{"unit": "postgresql.service", "load": "loaded", "active": "active", "sub": "running", "description": "PostgreSQL Database (simulated)"},
			{"unit": "docker.service", "load": "loaded", "active": "active", "sub": "running", "description": "Docker Engine (simulated)"},
		}
		if h.Index%5 == 0 {
			services[0]["active"] = "inactive"
		}
		b, _ := json.Marshal(map[string]any{"available": true, "services": services, "simulated": true})
		return b, "", ""
	case "containers.list":
		containers := []map[string]any{
			{"id": fmt.Sprintf("%012x", 0xa1000000+h.Index), "name": "shop-web-" + h.Name, "image": "registry.local/shop-web:1.4", "state": "running", "status": "Up 2 hours (simulated)", "ports": []any{map[string]any{"PrivatePort": 8080, "PublicPort": 8080, "Type": "tcp"}}},
			{"id": fmt.Sprintf("%012x", 0xb2000000+h.Index), "name": "order-api-" + h.Name, "image": "registry.local/order-api:1.1", "state": "running", "status": "Up 2 hours (simulated)", "ports": []any{map[string]any{"PrivatePort": 9000, "PublicPort": 9000, "Type": "tcp"}}},
		}
		b, _ := json.Marshal(map[string]any{"available": true, "containers": containers, "simulated": true})
		return b, "", ""
	case "logs.tail", "containers.logs":
		text := fmt.Sprintf("2026-12-31T09:00:01Z %s INFO simulated log: connection accepted from 10.0.10.31\n2026-12-31T09:00:02Z %s WARN simulated warning: upstream latency 180ms\n2026-12-31T09:00:03Z %s INFO simulated log: request completed 200\n", h.Name, h.Name, h.Name)
		b, _ := json.Marshal(map[string]any{"text": text, "lines": 3, "simulated": true})
		return b, "", ""
	case "processes.list":
		now := time.Now().UTC()
		procs := []map[string]any{
			{"pid": 1, "ppid": 0, "user": "root", "state": "S", "name": "systemd", "cmd_masked": "/sbin/init", "cpu_pct": 0.1, "rss_bytes": 12582912, "threads": 1, "started_at": now.Add(-72 * time.Hour).Format(time.RFC3339), "runtime_seconds": 72 * 3600, "start_ticks": 1000, "unit": "", "container": "", "ports": []int{}, "cgroup": "/init.scope", "protected": true},
			{"pid": 1201, "ppid": 1, "user": "root", "state": "S", "name": "nginx", "cmd_masked": "nginx: master process /usr/sbin/nginx", "cpu_pct": 1.2, "rss_bytes": 44 * 1024 * 1024, "threads": 2, "started_at": now.Add(-48 * time.Hour).Format(time.RFC3339), "runtime_seconds": 48 * 3600, "start_ticks": 2400000, "unit": "nginx.service", "container": "", "ports": []int{80, 443}, "cgroup": "/system.slice/nginx.service", "protected": false},
			{"pid": 1488, "ppid": 1, "user": "root", "state": "S", "name": "sshd", "cmd_masked": "/usr/sbin/sshd -D", "cpu_pct": 0.2, "rss_bytes": 12 * 1024 * 1024, "threads": 1, "started_at": now.Add(-72 * time.Hour).Format(time.RFC3339), "runtime_seconds": 72 * 3600, "start_ticks": 1300, "unit": "sshd.service", "container": "", "ports": []int{22}, "cgroup": "/system.slice/sshd.service", "protected": true},
			{"pid": 2034, "ppid": 1, "user": "www-data", "state": "S", "name": "sim-worker", "cmd_masked": "/usr/local/bin/sim-worker --token=*** --threads=4", "cpu_pct": 4.6, "rss_bytes": 96 * 1024 * 1024, "threads": 4, "started_at": now.Add(-6 * time.Hour).Format(time.RFC3339), "runtime_seconds": 6 * 3600, "start_ticks": 5100000, "unit": "", "container": "shop-web", "ports": []int{8080}, "cgroup": "/system.slice/docker.service", "protected": false},
		}
		if h.Name == "cache-01" || h.Index%4 == 0 {
			procs = append(procs, map[string]any{"pid": 3100, "ppid": 1, "user": "redis", "state": "S", "name": "redis-server", "cmd_masked": "redis-server 0.0.0.0:6379", "cpu_pct": 0.8, "rss_bytes": 32 * 1024 * 1024, "threads": 1, "started_at": now.Add(-12 * time.Hour).Format(time.RFC3339), "runtime_seconds": 12 * 3600, "start_ticks": 4300000, "unit": "redis.service", "container": "", "ports": []int{6379}, "cgroup": "/system.slice/redis.service", "protected": false})
		}
		b, _ := json.Marshal(map[string]any{"processes": procs, "sampled_at": now.Format(time.RFC3339), "process_count": len(procs), "thread_count": 12, "zombie_count": 0, "collector": "simulated", "truncated": false, "simulated": true})
		return b, "", ""
	case "threat.signals":
		b, _ := json.Marshal(map[string]any{"available": true, "sshd_failures": h.Index % 7, "collected_at": time.Now().UTC(), "simulated": true})
		return b, "", ""
	case "network.ports":
		ports := []map[string]any{}
		add := func(proto, bind string, port int, process string) {
			ports = append(ports, map[string]any{"proto": proto, "bind_addr": bind, "port": port, "pid": 1200 + port%1000, "process_name": process, "container_id": ""})
		}
		switch h.Name {
		case "web-01":
			add("tcp", "0.0.0.0", 80, "nginx")
			add("tcp", "0.0.0.0", 443, "nginx")
		case "db-01":
			add("tcp", "0.0.0.0", 5432, "postgres")
		case "docker-01":
			add("tcp", "0.0.0.0", 8080, "docker-proxy")
			add("tcp", "0.0.0.0", 9000, "docker-proxy")
			add("tcp", "0.0.0.0", 9100, "node-exporter")
		case "cache-01":
			add("tcp", "127.0.0.1", 6379, "redis-server")
		case "nas-01":
			add("tcp", "0.0.0.0", 22, "sshd")
			add("tcp", "0.0.0.0", 445, "smbd")
			add("tcp", "0.0.0.0", 8080, "sync-agent")
		case "edge-01":
			add("tcp", "0.0.0.0", 443, "caddy")
		default:
			add("tcp", "0.0.0.0", 22, "sshd")
			if h.Index%3 == 0 {
				add("tcp", "0.0.0.0", 8080, "app-server")
			}
		}
		b, _ := json.Marshal(map[string]any{"ports": ports, "simulated": true})
		return b, "", ""
	case "network.flows":
		flows := syntheticFlows(h)
		b, _ := json.Marshal(map[string]any{"flows": flows, "sampled_at": time.Now().UTC().Format(time.RFC3339), "collector": "simulated", "simulated": true})
		return b, "", ""
	}
	return nil, "helper_unavailable", "simulator does not implement command " + kind
}

func syntheticFlows(h *simHost) []map[string]any {
	now := time.Now().UTC().Format(time.RFC3339)
	type edge struct {
		srcIP   string
		srcPort int
		dstIP   string
		dstPort int
		dir     string
		proc    string
		pid     int
	}
	edges := map[string][]edge{
		"web-01": {
			{"10.0.10.211", 43812, "10.0.10.231", 8080, "out", "nginx", 1201},
			{"10.0.10.211", 51122, "10.0.10.221", 5432, "out", "php-fpm", 2012},
			{"10.0.10.211", 42190, "10.0.10.251", 873, "out", "rsync", 1802},
			{"10.0.10.31", 50889, "10.0.10.211", 22, "in", "sshd", 1488},
		},
		"docker-01": {
			{"10.0.10.231", 48210, "10.0.10.221", 5432, "out", "order-api", 3100},
			{"10.0.10.211", 43812, "10.0.10.231", 8080, "in", "docker-proxy", 2410},
			{"10.0.10.231", 40112, "198.51.100.23", 4444, "out", "order-api", 3100},
		},
		"db-01": {
			{"10.0.10.211", 51122, "10.0.10.221", 5432, "in", "postgres", 1610},
			{"10.0.10.231", 48210, "10.0.10.221", 5432, "in", "postgres", 1610},
		},
		"nas-01": {
			{"10.0.10.211", 42190, "10.0.10.251", 873, "in", "rsync", 1520},
		},
		"edge-01": {
			{"10.0.10.200", 43100, "10.0.10.211", 443, "out", "caddy", 1400},
		},
	}
	idx := h.Index % 5
	var chosen []edge
	if e, ok := edges[h.Name]; ok {
		chosen = e
	} else {
		peer := []string{"web-01", "db-01", "docker-01", "cache-01", "nas-01"}
		all := []edge{
			{h.IP, 41000 + idx*100, "10.0.10.221", 5432, "out", "app-server", 2100},
			{"10.0.10.211", 45000 + idx*50, h.IP, 22, "in", "sshd", 1488},
			{h.IP, 52000 + idx*50, "10.0.10.231", 8080, "out", "app-server", 2100},
		}
		_ = peer
		chosen = all
	}
	nowT := time.Now().Unix()
	out := make([]map[string]any, 0, len(chosen))
	for i, e := range chosen {
		packetsIn := int64(1200 + h.Index*7 + i*31)
		bytesIn := packetsIn * 640
		packetsOut := int64(1300 + h.Index*5 + i*29)
		bytesOut := packetsOut * 720
		rate := float64(42000+h.Index*250+i*7500) * (1 + 0.08*math.Sin(float64(nowT)/4+float64(i)))
		intel := e.dstIP == "198.51.100.23"
		verdict := "normal"
		if intel {
			verdict = "intel"
		} else if e.dstPort == 445 || e.dstPort == 8080 && h.Name == "nas-01" {
			verdict = "exposed"
		}
		id := fmt.Sprintf("sim-%s-%s-%d-%s-%d", h.Name, e.srcIP, e.srcPort, e.dstIP, e.dstPort)
		out = append(out, map[string]any{
			"id": id, "host_id": h.HostID, "direction": e.dir,
			"src_ip": e.srcIP, "src_port": e.srcPort, "dst_ip": e.dstIP, "dst_port": e.dstPort,
			"proto": "tcp", "state": "ESTABLISHED", "pid": e.pid, "process_name": e.proc,
			"container_id": "", "service": "", "packets_in": packetsIn, "packets_out": packetsOut,
			"bytes_in": bytesIn, "bytes_out": bytesOut, "duration_ms": int64(42000 + h.Index*1000 + i*5000),
			"rate_bps": rate, "first_seen_at": now, "last_seen_at": now,
			"intel_hit": intel, "verdict": verdict, "related_threat_id": "", "collector": "simulated",
		})
	}
	return out
}
