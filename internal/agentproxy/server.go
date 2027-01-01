package agentproxy

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"sync"
	"sync/atomic"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/mkzhou1991/micro-ops/gen/agentv1"
	"github.com/mkzhou1991/micro-ops/internal/audit"
	"github.com/mkzhou1991/micro-ops/internal/ids"
	"github.com/mkzhou1991/micro-ops/internal/pki"
	"github.com/mkzhou1991/micro-ops/internal/store"
	"github.com/mkzhou1991/micro-ops/internal/vmetrics"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

var (
	ErrHostOffline = errors.New("host_offline")
	ErrHostPending = errors.New("host_pending")
)

type RemoteError struct {
	Code    string
	Message string
}

func (e *RemoteError) Error() string {
	if e.Message == "" {
		return e.Code
	}
	return e.Code + ": " + e.Message
}

type session struct {
	hostID   string
	hostName string
	send     chan *agentv1.ServerMessage
	lastRecv time.Time
	cancel   context.CancelFunc
	done     chan struct{}
}

type Server struct {
	agentv1.UnimplementedEnrollmentServer
	agentv1.UnimplementedAgentProxyServer

	Store            *store.Store
	PKI              *pki.Authority
	VM               *vmetrics.Client
	Log              *slog.Logger
	ScrapeInterval   time.Duration
	HeartbeatTimeout time.Duration

	mu             sync.Mutex
	sessions       map[string]*session
	lastScrapeAt   map[string]time.Time
	inFlight       map[string]bool
	pendingScrape  map[string]chan *agentv1.ScrapeResponse
	pendingCmd     map[string]chan *agentv1.CommandResponse
	actionWaiters  map[string]chan *agentv1.ActionResult
	terminalSubs   map[string]func(*agentv1.AgentMessage)
	onActionEvent  func(hostID string, ev *agentv1.ActionEvent)
	onActionResult func(hostID string, res *agentv1.ActionResult)
	onHostStatus   func(hostID, status string)

	scrapeCount         atomic.Int64
	scrapeFailureCount  atomic.Int64
	scrapeDurationNanos atomic.Int64
	samplesAccepted     atomic.Int64
	samplesRejected     atomic.Int64
	importFailureCount  atomic.Int64
}

// IngestStats is a snapshot of cumulative scrape/ingest counters exposed by
// the control-plane /metrics endpoint and self-monitoring page.
type IngestStats struct {
	ScrapesTotal          int64
	ScrapesFailed         int64
	ImportFailures        int64
	SamplesAccepted       int64
	SamplesRejected       int64
	ScrapeDurationSeconds float64
}

func (s *Server) IngestStats() IngestStats {
	if s == nil {
		return IngestStats{}
	}
	return IngestStats{
		ScrapesTotal:          s.scrapeCount.Load(),
		ScrapesFailed:         s.scrapeFailureCount.Load(),
		ImportFailures:        s.importFailureCount.Load(),
		SamplesAccepted:       s.samplesAccepted.Load(),
		SamplesRejected:       s.samplesRejected.Load(),
		ScrapeDurationSeconds: float64(s.scrapeDurationNanos.Load()) / float64(time.Second),
	}
}

func New(st *store.Store, authority *pki.Authority, vm *vmetrics.Client, log *slog.Logger, scrapeInterval, heartbeatTimeout time.Duration) *Server {
	if scrapeInterval <= 0 {
		scrapeInterval = 15 * time.Second
	}
	if heartbeatTimeout <= 0 {
		heartbeatTimeout = 60 * time.Second
	}
	return &Server{
		Store: st, PKI: authority, VM: vm, Log: log,
		ScrapeInterval: scrapeInterval, HeartbeatTimeout: heartbeatTimeout,
		sessions:      map[string]*session{},
		lastScrapeAt:  map[string]time.Time{},
		inFlight:      map[string]bool{},
		pendingScrape: map[string]chan *agentv1.ScrapeResponse{},
		pendingCmd:    map[string]chan *agentv1.CommandResponse{},
		actionWaiters: map[string]chan *agentv1.ActionResult{},
		terminalSubs:  map[string]func(*agentv1.AgentMessage){},
	}
}

func (s *Server) SetActionHandlers(onEvent func(string, *agentv1.ActionEvent), onResult func(string, *agentv1.ActionResult)) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.onActionEvent, s.onActionResult = onEvent, onResult
}

func (s *Server) SetHostStatusHandler(fn func(hostID, status string)) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.onHostStatus = fn
}

func (s *Server) Enroll(ctx context.Context, req *agentv1.EnrollRequest) (*agentv1.EnrollResponse, error) {
	if req == nil || req.BootstrapToken == "" || len(req.CsrPem) == 0 {
		return nil, status.Error(codes.InvalidArgument, "bootstrap_token and csr_pem are required")
	}
	info := req.GetHostInfo()
	if info == nil {
		info = &agentv1.HostInfo{}
	}
	hostName := info.Hostname
	if hostName == "" {
		hostName = "unnamed-host"
	}
	if len(hostName) > 128 {
		hostName = hostName[:128]
	}
	tokenHash := sha256Hex(req.BootstrapToken)
	hostID := ids.New("h")
	certPEM, serial, fingerprint, notAfter, err := s.PKI.SignCSR(req.CsrPem, hostID, 90*24*time.Hour)
	if err != nil {
		return nil, status.Errorf(codes.InvalidArgument, "invalid CSR: %v", err)
	}
	ipsJSON, _ := json.Marshal(info.IpAddresses)
	hostInfoJSON, _ := json.Marshal(map[string]any{
		"hostname": hostName, "os": info.Os, "kernel": info.Kernel, "arch": info.Arch,
		"cpu_model": info.CpuModel, "cpu_cores": info.CpuCores, "mem_bytes": info.MemBytes,
		"ip_addresses": info.IpAddresses, "agent_version": info.AgentVersion,
		"boot_id": info.BootId, "capabilities_json": info.CapabilitiesJson,
	})
	err = s.Store.InTx(ctx, func(tx pgx.Tx) error {
		var tokenID, groupID, env string
		var expiresAt time.Time
		var maxUses, usedCount int
		var revokedAt *time.Time
		err := tx.QueryRow(ctx, `SELECT id, COALESCE(group_id,''), env, expires_at, max_uses, used_count, revoked_at
			FROM config.enrollment_tokens WHERE token_hash=$1 FOR UPDATE`, tokenHash).
			Scan(&tokenID, &groupID, &env, &expiresAt, &maxUses, &usedCount, &revokedAt)
		if errors.Is(err, pgx.ErrNoRows) {
			return status.Error(codes.Unauthenticated, "invalid enrollment token")
		}
		if err != nil {
			return err
		}
		if revokedAt != nil || !time.Now().Before(expiresAt) || usedCount >= maxUses {
			return status.Error(codes.PermissionDenied, "enrollment token expired, revoked or exhausted")
		}
		if env == "" {
			env = "prod"
		}
		var groupArg any
		if groupID != "" {
			groupArg = groupID
		}
		if _, err := tx.Exec(ctx, `INSERT INTO config.hosts
			(id, name, display_name, group_id, env, os, kernel, arch, cpu_cores, mem_bytes, ip_list,
			 agent_version, status, host_info, cert_serial, cert_fingerprint, note)
			VALUES ($1,$2,$2,$3,$4,$5,$6,$7,$8,$9,$10::jsonb,$11,'pending',$12::jsonb,$13,$14,'')`,
			hostID, hostName, groupArg, env, info.Os, info.Kernel, info.Arch,
			info.CpuCores, info.MemBytes, string(ipsJSON), info.AgentVersion, string(hostInfoJSON), serial, fingerprint); err != nil {
			return err
		}
		caps := []struct {
			name    string
			enabled bool
		}{
			{"metrics.read", true}, {"logs.read", true}, {"service.read", true},
			{"container.read", true}, {"service.manage", false}, {"container.manage", false},
			{"disk.cleanup", false}, {"terminal", false}, {"port.acl", false},
			{"disk.analyze", false}, {"backup.source", false},
		}
		for _, c := range caps {
			if _, err := tx.Exec(ctx, `INSERT INTO config.host_capabilities(host_id, capability, enabled) VALUES ($1,$2,$3)`, hostID, c.name, c.enabled); err != nil {
				return err
			}
		}
		if _, err := tx.Exec(ctx, `INSERT INTO config.agent_certs(id, host_id, serial, fingerprint, not_before, not_after)
			VALUES ($1,$2,$3,$4,$5,$6)`, ids.New("cert"), hostID, serial, fingerprint, time.Now().Add(-5*time.Minute), notAfter); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `UPDATE config.enrollment_tokens SET used_count=used_count+1 WHERE id=$1`, tokenID); err != nil {
			return err
		}
		return audit.Insert(ctx, tx, audit.Event{
			ActorID: hostID, ActorName: hostName, ActorType: "agent", Action: "HOST_ENROLLED",
			TargetType: "host", TargetID: hostID, HostID: hostID,
			Params: map[string]any{"hostname": hostName, "os": info.Os, "arch": info.Arch, "cert_fingerprint": fingerprint},
			Result: "success",
		})
	})
	if err != nil {
		return nil, err
	}
	return &agentv1.EnrollResponse{
		HostId: hostID, ClientCertPem: certPEM, CaCertPem: s.PKI.CACertPEM,
		Status: "pending", CertSerial: serial, CertNotAfterUnix: notAfter.Unix(),
		ServerTime: time.Now().UTC().Format(time.RFC3339),
	}, nil
}

func sha256Hex(v string) string {
	sum := sha256.Sum256([]byte(v))
	return hex.EncodeToString(sum[:])
}

func serialHex(serial []byte) string {
	return fmt.Sprintf("%032x", serial)
}

func (s *Server) authenticate(ctx context.Context) (hostID, statusStr, hostName, serial string, err error) {
	cert, err := pki.PeerCert(ctx)
	if err != nil {
		return "", "", "", "", status.Errorf(codes.Unauthenticated, "client certificate required: %v", err)
	}
	serial = serialHex(cert.SerialNumber.Bytes())
	err = s.Store.Pool.QueryRow(ctx, `SELECT c.host_id, h.status, h.name
		FROM config.agent_certs c JOIN config.hosts h ON h.id=c.host_id
		WHERE c.serial=$1 AND c.revoked_at IS NULL AND c.not_after > now()`, serial).Scan(&hostID, &statusStr, &hostName)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", "", "", "", status.Error(codes.Unauthenticated, "unknown or expired client certificate")
	}
	if err != nil {
		return "", "", "", "", status.Errorf(codes.Internal, "certificate lookup failed")
	}
	return hostID, statusStr, hostName, serial, nil
}

func (s *Server) Tunnel(stream agentv1.AgentProxy_TunnelServer) error {
	ctx := stream.Context()
	hostID, hostStatus, hostName, _, err := s.authenticate(ctx)
	if err != nil {
		return err
	}
	if hostStatus == "pending" {
		return status.Error(codes.PermissionDenied, "host_pending")
	}
	if hostStatus == "rejected" || hostStatus == "revoked" {
		return status.Error(codes.PermissionDenied, "host_not_approved")
	}
	first, err := stream.Recv()
	if err != nil {
		return err
	}
	if first.GetHello() == nil {
		return status.Error(codes.InvalidArgument, "first message must be hello")
	}
	runCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	sess := &session{
		hostID: hostID, hostName: hostName, send: make(chan *agentv1.ServerMessage, 128),
		lastRecv: time.Now(), cancel: cancel, done: make(chan struct{}),
	}
	s.register(sess)
	defer s.unregister(sess)

	s.markHostOnline(ctx, hostID, hostName, first.GetHello().GetAgentVersion())
	sess.send <- &agentv1.ServerMessage{Payload: &agentv1.ServerMessage_Welcome{Welcome: &agentv1.Welcome{
		HostId: hostID, Status: "accepted", ScrapeIntervalSeconds: int32(s.ScrapeInterval / time.Second),
		ServerTime: time.Now().UTC().Format(time.RFC3339),
	}}}

	go s.writeLoop(runCtx, sess, stream)
	go s.keepaliveLoop(runCtx, sess)

	for {
		msg, err := stream.Recv()
		if err != nil {
			if errors.Is(err, io.EOF) || errors.Is(err, context.Canceled) {
				break
			}
			s.Log.Debug("agent tunnel closed", "host_id", hostID, "error", err)
			break
		}
		s.mu.Lock()
		sess.lastRecv = time.Now()
		s.mu.Unlock()
		s.handleMessage(hostID, msg)
	}
	return nil
}

func (s *Server) writeLoop(ctx context.Context, sess *session, stream agentv1.AgentProxy_TunnelServer) {
	defer sess.cancel()
	for {
		select {
		case <-ctx.Done():
			return
		case msg := <-sess.send:
			if err := stream.Send(msg); err != nil {
				sess.cancel()
				return
			}
		}
	}
}

func (s *Server) keepaliveLoop(ctx context.Context, sess *session) {
	ticker := time.NewTicker(10 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			s.mu.Lock()
			last := sess.lastRecv
			s.mu.Unlock()
			if time.Since(last) > s.HeartbeatTimeout {
				s.Log.Warn("agent heartbeat timeout", "host_id", sess.hostID)
				sess.cancel()
				return
			}
			select {
			case sess.send <- &agentv1.ServerMessage{Payload: &agentv1.ServerMessage_Ping{Ping: &agentv1.Ping{SentUnixMs: time.Now().UnixMilli()}}}:
			default:
			}
		}
	}
}

func (s *Server) register(sess *session) {
	s.mu.Lock()
	old := s.sessions[sess.hostID]
	s.sessions[sess.hostID] = sess
	s.mu.Unlock()
	if old != nil {
		old.cancel()
	}
}

func (s *Server) unregister(sess *session) {
	s.mu.Lock()
	if cur, ok := s.sessions[sess.hostID]; ok && cur == sess {
		delete(s.sessions, sess.hostID)
	}
	s.mu.Unlock()
	// Offline state is derived from the last successful scrape/heartbeat by
	// RunHealthMonitor (ADR-020). A disconnect therefore does not immediately
	// flip the dashboard status; if a newer connection replaced this one, the
	// host remains online.
	close(sess.done)
}

func (s *Server) markHostOnline(ctx context.Context, hostID, hostName, agentVersion string) {
	// Tunnel connection only proves the agent is connected. Per ADR-020 the
	// host becomes online on the first successful scrape; a previously online
	// host stays online until the heartbeat timeout after its last success.
	_, err := s.Store.Pool.Exec(ctx, `UPDATE config.hosts
		SET last_heartbeat_at=now(), updated_at=now(),
		    agent_version=CASE WHEN $2 <> '' THEN $2 ELSE agent_version END
		WHERE id=$1 AND status IN ('online','offline')`, hostID, agentVersion)
	if err != nil {
		s.Log.Warn("mark host online failed", "host_id", hostID, "error", err)
	}
}

func responseError(code, msg string) error {
	if code == "" && msg == "" {
		return nil
	}
	if code == "" {
		code = "remote_error"
	}
	return &RemoteError{Code: code, Message: msg}
}

func (s *Server) handleMessage(hostID string, msg *agentv1.AgentMessage) {
	switch p := msg.Payload.(type) {
	case *agentv1.AgentMessage_Pong:
		// lastRecv already refreshed
	case *agentv1.AgentMessage_ScrapeResponse:
		s.mu.Lock()
		ch := s.pendingScrape[p.ScrapeResponse.RequestId]
		s.mu.Unlock()
		if ch != nil {
			select {
			case ch <- p.ScrapeResponse:
			default:
			}
		}
	case *agentv1.AgentMessage_CommandResponse:
		s.mu.Lock()
		ch := s.pendingCmd[p.CommandResponse.RequestId]
		s.mu.Unlock()
		if ch != nil {
			select {
			case ch <- p.CommandResponse:
			default:
			}
		}
	case *agentv1.AgentMessage_ActionResult:
		s.mu.Lock()
		waiter := s.actionWaiters[p.ActionResult.JobId]
		cb := s.onActionResult
		s.mu.Unlock()
		if waiter != nil {
			select {
			case waiter <- p.ActionResult:
			default:
			}
		}
		if cb != nil {
			cb(hostID, p.ActionResult)
		}
	case *agentv1.AgentMessage_ActionEvent:
		s.mu.Lock()
		cb := s.onActionEvent
		s.mu.Unlock()
		if cb != nil {
			cb(hostID, p.ActionEvent)
		}
	case *agentv1.AgentMessage_TerminalData:
		s.dispatchTerminal(p.TerminalData.TerminalId, msg)
	case *agentv1.AgentMessage_TerminalClosed:
		s.dispatchTerminal(p.TerminalClosed.TerminalId, msg)
	}
}

func (s *Server) dispatchTerminal(terminalID string, msg *agentv1.AgentMessage) {
	s.mu.Lock()
	cb := s.terminalSubs[terminalID]
	s.mu.Unlock()
	if cb != nil {
		cb(msg)
	}
}

// RegisterTerminal subscribes a browser terminal session to frames coming
// from the agent tunnel for terminalID.
func (s *Server) RegisterTerminal(terminalID string, cb func(*agentv1.AgentMessage)) {
	s.mu.Lock()
	s.terminalSubs[terminalID] = cb
	s.mu.Unlock()
}

func (s *Server) UnregisterTerminal(terminalID string) {
	s.mu.Lock()
	delete(s.terminalSubs, terminalID)
	s.mu.Unlock()
}

func (s *Server) enqueue(hostID string, msg *agentv1.ServerMessage) error {
	s.mu.Lock()
	sess := s.sessions[hostID]
	s.mu.Unlock()
	if sess == nil {
		return ErrHostOffline
	}
	select {
	case sess.send <- msg:
		return nil
	case <-sess.done:
		return ErrHostOffline
	default:
		return fmt.Errorf("agent send queue full")
	}
}

func (s *Server) Scrape(ctx context.Context, hostID string, timeout time.Duration) (*agentv1.ScrapeResponse, error) {
	if timeout <= 0 {
		timeout = 8 * time.Second
	}
	reqID := ids.New("scr")
	ch := make(chan *agentv1.ScrapeResponse, 1)
	s.mu.Lock()
	s.pendingScrape[reqID] = ch
	s.mu.Unlock()
	defer func() {
		s.mu.Lock()
		delete(s.pendingScrape, reqID)
		s.mu.Unlock()
	}()
	if err := s.enqueue(hostID, &agentv1.ServerMessage{Payload: &agentv1.ServerMessage_ScrapeRequest{
		ScrapeRequest: &agentv1.ScrapeRequest{RequestId: reqID, DeadlineUnixMs: time.Now().Add(timeout).UnixMilli()},
	}}); err != nil {
		return nil, err
	}
	select {
	case res := <-ch:
		return res, nil
	case <-time.After(timeout):
		return nil, context.DeadlineExceeded
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

func (s *Server) Command(ctx context.Context, hostID, kind string, args any, timeout time.Duration) (json.RawMessage, error) {
	if timeout <= 0 {
		timeout = 10 * time.Second
	}
	argsJSON, err := json.Marshal(args)
	if err != nil {
		return nil, err
	}
	reqID := ids.New("cmd")
	ch := make(chan *agentv1.CommandResponse, 1)
	s.mu.Lock()
	s.pendingCmd[reqID] = ch
	s.mu.Unlock()
	defer func() {
		s.mu.Lock()
		delete(s.pendingCmd, reqID)
		s.mu.Unlock()
	}()
	if err := s.enqueue(hostID, &agentv1.ServerMessage{Payload: &agentv1.ServerMessage_CommandRequest{
		CommandRequest: &agentv1.CommandRequest{RequestId: reqID, Kind: kind, ArgsJson: string(argsJSON), DeadlineUnixMs: time.Now().Add(timeout).UnixMilli()},
	}}); err != nil {
		return nil, err
	}
	select {
	case res := <-ch:
		if err := responseError(res.ErrorCode, res.Error); err != nil {
			return nil, err
		}
		if res.DataJson == "" {
			return json.RawMessage("null"), nil
		}
		return json.RawMessage(res.DataJson), nil
	case <-time.After(timeout):
		return nil, context.DeadlineExceeded
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

func (s *Server) RegisterActionWaiter(jobID string) <-chan *agentv1.ActionResult {
	ch := make(chan *agentv1.ActionResult, 1)
	s.mu.Lock()
	s.actionWaiters[jobID] = ch
	s.mu.Unlock()
	return ch
}

func (s *Server) UnregisterActionWaiter(jobID string) {
	s.mu.Lock()
	delete(s.actionWaiters, jobID)
	s.mu.Unlock()
}

func (s *Server) SendAction(ctx context.Context, hostID, jobID, actionType string, params any, reason string, timeout time.Duration) error {
	if timeout <= 0 {
		timeout = 30 * time.Second
	}
	paramsJSON, err := json.Marshal(params)
	if err != nil {
		return err
	}
	return s.enqueue(hostID, &agentv1.ServerMessage{Payload: &agentv1.ServerMessage_ActionRequest{
		ActionRequest: &agentv1.ActionRequest{
			JobId: jobID, ActionType: actionType, ParamsJson: string(paramsJSON), Reason: reason,
			DeadlineUnixMs: time.Now().Add(timeout).UnixMilli(),
		},
	}})
}

func (s *Server) SendActionCancel(hostID, jobID string) error {
	return s.enqueue(hostID, &agentv1.ServerMessage{Payload: &agentv1.ServerMessage_ActionCancel{
		ActionCancel: &agentv1.ActionCancel{JobId: jobID},
	}})
}

func (s *Server) SendTerminal(hostID string, msg *agentv1.ServerMessage) error {
	return s.enqueue(hostID, msg)
}

func (s *Server) Online(hostID string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.sessions[hostID] != nil
}

// Disconnect immediately drops the tunnel for a host (used after revocation).
func (s *Server) Disconnect(hostID string) {
	s.mu.Lock()
	sess := s.sessions[hostID]
	s.mu.Unlock()
	if sess != nil {
		sess.cancel()
	}
}

func pgCode(err error) string {
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) {
		return pgErr.Code
	}
	return ""
}
