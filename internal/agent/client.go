package agent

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
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/mkzhou1991/micro-ops/gen/agentv1"
	"github.com/mkzhou1991/micro-ops/internal/helperclient"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/keepalive"
	"google.golang.org/grpc/status"
)

type Options struct {
	Version      string
	Server       string
	ServerName   string
	Token        string
	CAFile       string
	CAURL        string
	CASHA256     string
	DataDir      string
	HelperSocket string
	Logger       *slog.Logger
}

type Agent struct {
	opts      Options
	collector *Collector
	helper    *helperclient.Client
	log       *slog.Logger
}

func New(opts Options) (*Agent, error) {
	if opts.DataDir == "" {
		opts.DataDir = DefaultStateDir()
	}
	if opts.Version == "" {
		opts.Version = "dev"
	}
	if opts.Logger == nil {
		opts.Logger = slog.Default()
	}
	a := &Agent{opts: opts, collector: NewCollector(opts.Version), log: opts.Logger}
	if opts.HelperSocket != "" {
		if hc, err := helperclient.Dial(opts.HelperSocket); err == nil {
			a.helper = hc
		} else {
			a.log.Warn("helper socket unavailable; read-only local mode", "error", err)
		}
	}
	return a, nil
}

func (a *Agent) Close() {
	if a.helper != nil {
		_ = a.helper.Close()
	}
}

func loadOrFetchCA(opts Options) ([]byte, error) {
	if opts.CAFile != "" {
		raw, err := os.ReadFile(opts.CAFile)
		if err != nil {
			return nil, fmt.Errorf("read CA file: %w", err)
		}
		return raw, verifyCAFingerprint(raw, opts.CASHA256)
	}
	if st, err := LoadState(opts.DataDir); err == nil && st.CACertPEM != "" {
		return []byte(st.CACertPEM), verifyCAFingerprint([]byte(st.CACertPEM), opts.CASHA256)
	}
	if opts.CAURL == "" {
		return nil, errors.New("CA certificate required: pass --ca FILE, --ca-url URL or --ca-sha256 with an existing enrollment URL")
	}
	client := &http.Client{Timeout: 15 * time.Second}
	resp, err := client.Get(opts.CAURL)
	if err != nil {
		return nil, fmt.Errorf("download CA: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode/100 != 2 {
		return nil, fmt.Errorf("download CA: HTTP %d", resp.StatusCode)
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 64*1024))
	if err != nil {
		return nil, err
	}
	return raw, verifyCAFingerprint(raw, opts.CASHA256)
}

func verifyCAFingerprint(caPEM []byte, want string) error {
	if want == "" {
		return nil
	}
	block, _ := pem.Decode(caPEM)
	if block == nil {
		return errors.New("invalid CA certificate PEM")
	}
	sum := sha256.Sum256(block.Bytes)
	got := hex.EncodeToString(sum[:])
	if !strings.EqualFold(strings.TrimSpace(want), got) {
		return fmt.Errorf("CA fingerprint mismatch: got %s", got)
	}
	return nil
}

func clientTLSConfig(caPEM, certPEM, keyPEM []byte, serverName string) (*tls.Config, error) {
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(caPEM) {
		return nil, errors.New("invalid CA certificate")
	}
	cfg := &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}
	if serverName != "" {
		cfg.ServerName = serverName
	}
	if len(certPEM) > 0 {
		cert, err := tls.X509KeyPair(certPEM, keyPEM)
		if err != nil {
			return nil, fmt.Errorf("load client certificate: %w", err)
		}
		cfg.Certificates = []tls.Certificate{cert}
	}
	return cfg, nil
}

func (a *Agent) enroll(ctx context.Context) (*State, error) {
	if a.opts.Token == "" {
		return nil, errors.New("no agent state and --token not provided")
	}
	caPEM, err := loadOrFetchCA(a.opts)
	if err != nil {
		return nil, err
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	hostname, _ := os.Hostname()
	csrDER, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{
		Subject:  pkix.Name{CommonName: hostname},
		DNSNames: []string{hostname},
	}, key)
	if err != nil {
		return nil, err
	}
	csrPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: csrDER})
	info := a.collector.HostInfo()
	tlsCfg, err := clientTLSConfig(caPEM, nil, nil, a.opts.ServerName)
	if err != nil {
		return nil, err
	}
	conn, err := grpc.NewClient(a.opts.Server,
		grpc.WithTransportCredentials(credentials.NewTLS(tlsCfg)),
		grpc.WithDefaultCallOptions(grpc.MaxCallRecvMsgSize(8<<20)),
	)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	callCtx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	resp, err := agentv1.NewEnrollmentClient(conn).Enroll(callCtx, &agentv1.EnrollRequest{
		BootstrapToken: a.opts.Token,
		CsrPem:         csrPEM,
		HostInfo: &agentv1.HostInfo{
			Hostname: info.Hostname, Os: info.OS, Kernel: info.Kernel, Arch: info.Arch,
			CpuModel: info.CPUModel, CpuCores: info.CPUCores, MemBytes: info.MemBytes,
			IpAddresses: info.IPAddresses, AgentVersion: info.AgentVersion,
			BootId: info.BootID, CapabilitiesJson: info.CapabilitiesJSON,
		},
	})
	if err != nil {
		return nil, fmt.Errorf("enroll: %w", err)
	}
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		return nil, err
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	st := &State{
		Server: a.opts.Server, ServerName: a.opts.ServerName, HostID: resp.HostId,
		Hostname: hostname, CACertPEM: string(caPEM),
		ClientCertPEM: string(resp.ClientCertPem), ClientKeyPEM: string(keyPEM),
		CertNotAfter: resp.CertNotAfterUnix,
	}
	if len(resp.CaCertPem) > 0 {
		st.CACertPEM = string(resp.CaCertPem)
	}
	if err := SaveState(a.opts.DataDir, st); err != nil {
		return nil, fmt.Errorf("save agent state: %w", err)
	}
	a.log.Info("enrollment accepted; host is pending administrator approval",
		"host_id", resp.HostId, "status", resp.Status, "cert_serial", resp.CertSerial)
	return st, nil
}

// Run is the long-running agent loop. Enrollment is agent-initiated; the agent
// then holds an outbound mTLS stream over which the server pulls data.
func (a *Agent) Run(ctx context.Context) error {
	for {
		st, err := LoadState(a.opts.DataDir)
		if err != nil {
			if !os.IsNotExist(err) {
				a.log.Warn("invalid state, re-enrolling", "error", err)
			}
			st, err = a.enroll(ctx)
			if err != nil {
				a.log.Error("enroll failed", "error", err)
				if !sleepCtx(ctx, 10*time.Second) {
					return ctx.Err()
				}
				continue
			}
		}
		err = a.runOnce(ctx, st)
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if err != nil {
			stErr, ok := status.FromError(err)
			if ok && stErr.Code() == codes.PermissionDenied && strings.Contains(stErr.Message(), "host_pending") {
				a.log.Info("waiting for administrator approval; host is pending", "host_id", st.HostID)
			} else {
				a.log.Warn("agent tunnel disconnected; retrying", "error", err, "retry_in", "5s")
			}
		}
		if !sleepCtx(ctx, 5*time.Second) {
			return ctx.Err()
		}
	}
}

func sleepCtx(ctx context.Context, d time.Duration) bool {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-t.C:
		return true
	}
}

type codedErr struct {
	Code    string
	Message string
}

func (e *codedErr) Error() string { return e.Message }

func errCode(err error) string {
	if err == nil {
		return ""
	}
	var ce *codedErr
	if errors.As(err, &ce) {
		return ce.Code
	}
	var re *helperclient.RemoteError
	if errors.As(err, &re) {
		if re.Code != "" {
			return re.Code
		}
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return "timeout"
	}
	return "agent_error"
}

func (a *Agent) runOnce(ctx context.Context, st *State) error {
	tlsCfg, err := clientTLSConfig([]byte(st.CACertPEM), []byte(st.ClientCertPEM), []byte(st.ClientKeyPEM), firstNonEmpty(a.opts.ServerName, st.ServerName))
	if err != nil {
		return err
	}
	conn, err := grpc.NewClient(st.Server,
		grpc.WithTransportCredentials(credentials.NewTLS(tlsCfg)),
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
		return stream.Send(msg)
	}
	if err := send(&agentv1.AgentMessage{Payload: &agentv1.AgentMessage_Hello{Hello: &agentv1.Hello{
		HostId: st.HostID, AgentVersion: a.opts.Version, Hostname: st.Hostname,
	}}}); err != nil {
		return err
	}
	a.log.Info("agent tunnel connected", "host_id", st.HostID, "server", st.Server)

	jobCancels := sync.Map{}
	for {
		msg, err := stream.Recv()
		if err != nil {
			if err == io.EOF {
				return errors.New("tunnel closed by server")
			}
			return err
		}
		switch p := msg.Payload.(type) {
		case *agentv1.ServerMessage_Welcome:
			a.log.Info("agent welcome", "host_id", p.Welcome.HostId, "scrape_interval_s", p.Welcome.ScrapeIntervalSeconds)
		case *agentv1.ServerMessage_Ping:
			_ = send(&agentv1.AgentMessage{Payload: &agentv1.AgentMessage_Pong{Pong: &agentv1.Pong{SentUnixMs: p.Ping.SentUnixMs}}})
		case *agentv1.ServerMessage_ScrapeRequest:
			req := p.ScrapeRequest
			go func() {
				start := time.Now()
				text, collectErr := a.collector.Collect()
				resp := &agentv1.ScrapeResponse{
					RequestId: req.RequestId, PrometheusText: text,
					DurationMs: time.Since(start).Milliseconds(), CollectedAtUnixMs: time.Now().UnixMilli(),
				}
				if collectErr != nil {
					resp.Error = collectErr.Error()
				}
				_ = send(&agentv1.AgentMessage{Payload: &agentv1.AgentMessage_ScrapeResponse{ScrapeResponse: resp}})
			}()
		case *agentv1.ServerMessage_CommandRequest:
			req := p.CommandRequest
			go func() {
				start := time.Now()
				data, cerr := a.handleCommand(runCtx, req.GetKind(), json.RawMessage(req.GetArgsJson()))
				resp := &agentv1.CommandResponse{
					RequestId: req.RequestId, DataJson: string(data), DurationMs: time.Since(start).Milliseconds(),
				}
				if cerr != nil {
					resp.ErrorCode, resp.Error = errCode(cerr), cerr.Error()
					resp.DataJson = ""
				}
				_ = send(&agentv1.AgentMessage{Payload: &agentv1.AgentMessage_CommandResponse{CommandResponse: resp}})
			}()
		case *agentv1.ServerMessage_ActionRequest:
			req := p.ActionRequest
			actx, acancel := context.WithCancel(runCtx)
			if req.DeadlineUnixMs > 0 {
				actx, acancel = context.WithDeadline(runCtx, time.UnixMilli(req.DeadlineUnixMs))
			}
			jobCancels.Store(req.JobId, acancel)
			go func() {
				defer func() {
					jobCancels.Delete(req.JobId)
					acancel()
				}()
				res := a.handleAction(actx, req, send)
				_ = send(&agentv1.AgentMessage{Payload: &agentv1.AgentMessage_ActionResult{ActionResult: res}})
			}()
		case *agentv1.ServerMessage_ActionCancel:
			if cancelFn, ok := jobCancels.Load(p.ActionCancel.JobId); ok {
				cancelFn.(context.CancelFunc)()
			}
		case *agentv1.ServerMessage_TerminalOpen, *agentv1.ServerMessage_TerminalData, *agentv1.ServerMessage_TerminalResize, *agentv1.ServerMessage_TerminalClose:
			a.handleTerminalMessage(msg, send)
		}
	}
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if v != "" {
			return v
		}
	}
	return ""
}

func (a *Agent) handleCommand(ctx context.Context, kind string, args json.RawMessage) (json.RawMessage, error) {
	switch kind {
	case "host.info":
		raw, _ := json.Marshal(a.collector.HostInfo())
		return raw, nil
	case "diagnostics.collect":
		return json.Marshal(map[string]any{"summary": "read-only diagnostics collected", "host_info": a.collector.HostInfo()})
	}
	if a.helper == nil {
		return nil, &codedErr{Code: "helper_unavailable", Message: "helper is not running on this host"}
	}
	var payload any = map[string]any{}
	if len(args) > 0 {
		payload = args
	}
	return a.helper.Call(ctx, kind, payload, "")
}

func (a *Agent) handleAction(ctx context.Context, req *agentv1.ActionRequest, send func(*agentv1.AgentMessage) error) *agentv1.ActionResult {
	start := time.Now()
	_ = send(&agentv1.AgentMessage{Payload: &agentv1.AgentMessage_ActionEvent{ActionEvent: &agentv1.ActionEvent{
		JobId: req.JobId, Status: "running", Message: "agent accepted action", TsUnixMs: time.Now().UnixMilli(),
	}}})
	var params any
	if err := json.Unmarshal([]byte(req.ParamsJson), &params); err != nil {
		return &agentv1.ActionResult{JobId: req.JobId, Status: "failed", ErrorCode: "validation_failed", Message: "invalid params"}
	}
	var data json.RawMessage
	var err error
	switch req.ActionType {
	case "diagnostics.collect":
		data, _ = json.Marshal(map[string]any{
			"summary": "只读诊断完成", "host": a.collector.HostInfo(), "reason": req.Reason,
			"duration_ms": time.Since(start).Milliseconds(),
		})
	case "process.signal":
		if a.helper == nil {
			err = &codedErr{Code: "helper_unavailable", Message: "helper is not running on this host"}
			break
		}
		data, err = a.helper.Call(ctx, "process.signal", map[string]any{"params": params, "reason": req.Reason}, req.JobId)
	default:
		if a.helper == nil {
			err = &codedErr{Code: "helper_unavailable", Message: "helper is not running on this host"}
			break
		}
		data, err = a.helper.Call(ctx, req.ActionType, map[string]any{"params": params, "reason": req.Reason}, req.JobId)
	}
	res := &agentv1.ActionResult{JobId: req.JobId, Status: "success", ExitCode: 0, ResultJson: string(data)}
	if err != nil {
		res.Status, res.ErrorCode, res.Message, res.ExitCode = "failed", errCode(err), err.Error(), 1
	}
	return res
}

func (a *Agent) handleTerminalMessage(msg *agentv1.ServerMessage, send func(*agentv1.AgentMessage) error) {
	// Web SSH is implemented in a later milestone; the control plane never
	// exposes this path unless terminal capability is enabled on the host.
	var id string
	switch p := msg.Payload.(type) {
	case *agentv1.ServerMessage_TerminalOpen:
		id = p.TerminalOpen.TerminalId
	case *agentv1.ServerMessage_TerminalData:
		id = p.TerminalData.TerminalId
	case *agentv1.ServerMessage_TerminalResize:
		id = p.TerminalResize.TerminalId
	case *agentv1.ServerMessage_TerminalClose:
		id = p.TerminalClose.TerminalId
	}
	_ = send(&agentv1.AgentMessage{Payload: &agentv1.AgentMessage_TerminalClosed{TerminalClosed: &agentv1.TerminalClosed{
		TerminalId: id, Error: "terminal_not_supported_in_this_build",
	}}})
}
