package terminal

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/jackc/pgx/v5"
	"github.com/mkzhou1991/micro-ops/gen/agentv1"
	"github.com/mkzhou1991/micro-ops/internal/agentproxy"
	"github.com/mkzhou1991/micro-ops/internal/api"
	"github.com/mkzhou1991/micro-ops/internal/audit"
	"github.com/mkzhou1991/micro-ops/internal/auth"
	"github.com/mkzhou1991/micro-ops/internal/ids"
	"github.com/mkzhou1991/micro-ops/internal/secure"
)

const (
	maxActivePerUser   = 2
	maxActiveGlobal    = 4
	maxSessionDuration = 30 * time.Minute
	idleTimeout        = 30 * time.Minute
	wsWatchInterval    = 5 * time.Second
	defaultListLimit   = 100
	maxListLimit       = 200
)

var errTerminalLimit = errors.New("terminal session limit reached")

// Service owns the in-memory active terminal sessions for one API server.
type Service struct {
	s      *api.Server
	mu     sync.Mutex
	active map[string]*activeSession
}

// Register wires the terminal routes into the API server. The caller (main)
// only needs to invoke terminal.Register(srv) before building srv.Router().
func Register(s *api.Server) {
	if s == nil {
		return
	}
	svc := newService(s)
	s.AddFeature(svc.routes, nil)
	// Reconcile sessions left "active" by a previous process. This runs in the
	// background so wiring/startup is never blocked on the database.
	go svc.reconcileStale()
}

func newService(s *api.Server) *Service {
	return &Service{s: s, active: map[string]*activeSession{}}
}

func (svc *Service) routes(r chi.Router) {
	s := svc.s
	r.Post("/hosts/{id}/terminal", s.Require(auth.PermTerminalUse, svc.handleCreate))
	r.Get("/terminal/sessions", s.Require(auth.PermTerminalUse, svc.handleList))
	r.Get("/audit/terminal-sessions", s.Require(auth.PermAuditRead, svc.handleList))
	r.Get("/terminal/{id}/ws", s.Require(auth.PermTerminalUse, svc.handleWS))
	r.Post("/terminal/{id}/kill", s.Require(auth.PermTerminalUse, svc.handleKill))
	r.Get("/terminal/{id}/recording", s.Require(auth.PermAuditRead, svc.handleRecording))
	r.Get("/audit/terminal-sessions/{id}/recording", s.Require(auth.PermAuditRead, svc.handleRecording))
}

func (svc *Service) logError(msg string, args ...any) {
	if svc.s != nil && svc.s.Log != nil {
		svc.s.Log.Error(msg, args...)
	}
}

func (svc *Service) logWarn(msg string, args ...any) {
	if svc.s != nil && svc.s.Log != nil {
		svc.s.Log.Warn(msg, args...)
	}
}

func writePrincipalError(w http.ResponseWriter, r *http.Request, err error) {
	switch {
	case errors.Is(err, errInteractiveOnly):
		api.WriteError(w, r, http.StatusForbidden, "auth.forbidden", "API Token 不允许使用交互式终端")
	case errors.Is(err, errTerminalForbidden):
		api.WriteError(w, r, http.StatusForbidden, "auth.forbidden", "当前账号没有终端访问权限")
	default:
		api.WriteError(w, r, http.StatusUnauthorized, "auth.required", "请先登录")
	}
}

func (svc *Service) getActive(id string) *activeSession {
	svc.mu.Lock()
	defer svc.mu.Unlock()
	return svc.active[id]
}

func (svc *Service) reserveSession(as *activeSession) error {
	svc.mu.Lock()
	defer svc.mu.Unlock()
	if _, exists := svc.active[as.id]; exists {
		return errors.New("duplicate session id")
	}
	userCount := 0
	for _, other := range svc.active {
		if other.userID == as.userID {
			userCount++
		}
	}
	if userCount >= maxActivePerUser || len(svc.active) >= maxActiveGlobal {
		return errTerminalLimit
	}
	svc.active[as.id] = as
	return nil
}

func (svc *Service) releaseSession(as *activeSession) {
	svc.mu.Lock()
	if cur := svc.active[as.id]; cur == as {
		delete(svc.active, as.id)
	}
	svc.mu.Unlock()
}

// reconcileStale closes sessions that were active when the previous server
// process stopped, writing TERMINAL_CLOSED failure audit events for them.
func (svc *Service) reconcileStale() {
	s := svc.s
	if s == nil || s.Store == nil || s.Store.Pool == nil {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	err := s.Store.InTx(ctx, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT id, host_id, COALESCE(user_id,''), started_at, bytes
			FROM config.terminal_sessions WHERE status='active' FOR UPDATE`)
		if err != nil {
			return err
		}
		type staleRow struct {
			id, hostID, userID string
			startedAt          time.Time
			bytes              int
		}
		var stale []staleRow
		for rows.Next() {
			var st staleRow
			if err := rows.Scan(&st.id, &st.hostID, &st.userID, &st.startedAt, &st.bytes); err != nil {
				rows.Close()
				return err
			}
			stale = append(stale, st)
		}
		if err := rows.Err(); err != nil {
			rows.Close()
			return err
		}
		rows.Close()
		now := time.Now().UTC()
		for _, st := range stale {
			if _, err := tx.Exec(ctx, `UPDATE config.terminal_sessions
				SET ended_at=$2, status='failed',
				    error=CASE WHEN error='' THEN 'server_restart' ELSE error END
				WHERE id=$1`, st.id, now); err != nil {
				return err
			}
			dur := now.Sub(st.startedAt).Milliseconds()
			if dur < 0 {
				dur = 0
			}
			ev := audit.Event{
				ActorType: "system", Action: "TERMINAL_CLOSED", TargetType: "terminal_session",
				TargetID: st.id, HostID: st.hostID, Result: "failure", ResultCode: "server_restart",
				DurationMS: dur,
				Params: map[string]any{
					"session_id": st.id, "host_id": st.hostID, "user_id": st.userID,
					"status": "failed", "error": "server_restart", "bytes": st.bytes,
					"duration_ms": dur, "closed_by": "server_restart",
				},
			}
			if err := audit.Insert(ctx, tx, ev); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		svc.logWarn("terminal stale session reconcile failed", "error", err)
	}
}

type auditActor struct {
	ID, Name, Type, SourceIP, RequestID string
}

func actorFromPrincipal(p *auth.Principal) auditActor {
	if p == nil {
		return auditActor{}
	}
	a := auditActor{ID: p.UserID, Name: p.Username, Type: p.AuthType, SourceIP: p.SourceIP, RequestID: p.RequestID}
	if a.Type == "" {
		a.Type = "user"
	}
	if a.Type == "token" {
		a.Name = "token:" + p.Username
	}
	return a
}

type finalizeTrigger struct {
	reason     string // value stored in closed_by and sent as TerminalClose reason
	err        string // error text recorded for the session
	failStatus bool   // mark the session status as failed
	failReason string
}

type finalResult struct {
	Status        string
	Error         string
	Bytes         int
	DurationMS    int64
	RecordingOK   bool
	Truncated     bool
	RecordingPath string
}

// activeSession is one live terminal session. deliveryMu serialises browser
// frame delivery (and pending-frame buffering); mu protects the fields below.
// Lock order is always deliveryMu -> mu.
type activeSession struct {
	svc        *Service
	id         string
	hostID     string
	hostName   string
	userID     string
	username   string
	osUser     string
	reason     string
	startedAt  time.Time
	cols, rows int
	ctx        context.Context
	cancel     context.CancelFunc
	rec        *RecordingBuffer
	agentCh    chan *agentv1.AgentMessage

	deliveryMu   sync.Mutex
	mu           sync.Mutex
	ws           *wsSink
	pending      [][]byte
	pendingBytes int
	lastClientAt time.Time
	lastAgentAt  time.Time
	ioBytes      int64
	killed       bool
	killReason   string
	failStatus   bool
	failReason   string
	closeErr     string
	closedBy     string
	closeActor   auditActor
	finalized    bool
	gate         *finalizeGate
}

func newActiveSession(svc *Service, id, hostID, hostName string, p *auth.Principal, osUser, reason string, cols, rows int, startedAt time.Time) *activeSession {
	ctx, cancel := context.WithCancel(context.Background())
	username, userID := "", ""
	if p != nil {
		username, userID = p.Username, p.UserID
	}
	return &activeSession{
		svc: svc, id: id, hostID: hostID, hostName: hostName,
		userID: userID, username: username, osUser: osUser, reason: reason,
		startedAt: startedAt, cols: cols, rows: rows,
		ctx: ctx, cancel: cancel, rec: newRecordingBuffer(MaxRecordingBytes),
		agentCh:      make(chan *agentv1.AgentMessage, wsQueueSize),
		gate:         newFinalizeGate(),
		closeActor:   actorFromPrincipal(p),
		lastClientAt: startedAt, lastAgentAt: startedAt,
	}
}

// onAgentMessage is invoked synchronously from the agent tunnel read loop, so
// it must never block: frames are handed to the per-session pump goroutine.
func (as *activeSession) onAgentMessage(msg *agentv1.AgentMessage) {
	select {
	case as.agentCh <- msg:
	case <-as.ctx.Done():
	default:
		// Slow consumer: end the session asynchronously rather than stalling
		// the shared agent tunnel.
		go as.svc.finalize(as, finalizeTrigger{reason: "agent_backpressure", err: "agent_backpressure"})
	}
}

func (as *activeSession) appendErrLocked(msg string) {
	msg = strings.TrimSpace(msg)
	if msg == "" {
		return
	}
	if as.closeErr == "" {
		as.closeErr = msg
		return
	}
	for _, part := range strings.Split(as.closeErr, "; ") {
		if part == msg {
			return
		}
	}
	as.closeErr = as.closeErr + "; " + msg
}

func (as *activeSession) touchClient() {
	as.mu.Lock()
	as.lastClientAt = time.Now()
	as.mu.Unlock()
}

func (as *activeSession) touchAgent() {
	as.mu.Lock()
	as.lastAgentAt = time.Now()
	as.mu.Unlock()
}

func (as *activeSession) setSize(cols, rows int) {
	as.mu.Lock()
	as.cols, as.rows = cols, rows
	as.mu.Unlock()
}

func (as *activeSession) addIOBytes(n int) {
	if n <= 0 {
		return
	}
	as.mu.Lock()
	as.ioBytes += int64(n)
	as.mu.Unlock()
}

// markKilled flags the session as killed and records the acting principal.
// It returns true only for the first kill so the caller writes TERMINAL_KILLED
// exactly once.
func (as *activeSession) markKilled(p *auth.Principal) bool {
	as.mu.Lock()
	defer as.mu.Unlock()
	if as.killed {
		return false
	}
	as.killed = true
	as.killReason = "killed_by_admin"
	if p != nil {
		as.closeActor = actorFromPrincipal(p)
	}
	return true
}

func (svc *Service) sendToAgent(as *activeSession, msg *agentv1.ServerMessage) error {
	if svc.s.Proxy == nil {
		return agentproxy.ErrHostOffline
	}
	err := svc.s.Proxy.SendTerminal(as.hostID, msg)
	if err == nil {
		as.touchAgent()
	}
	return err
}

// queueOrSendOutput writes an encoded data frame to the browser, or buffers
// it briefly while the WebSocket has not connected yet.
func (as *activeSession) queueOrSendOutput(frame []byte, rawLen int) error {
	if len(frame) == 0 {
		return nil
	}
	as.deliveryMu.Lock()
	defer as.deliveryMu.Unlock()
	as.mu.Lock()
	if as.finalized {
		as.mu.Unlock()
		return nil
	}
	ws := as.ws
	if ws == nil {
		if as.pendingBytes+rawLen <= maxPendingBytes && len(as.pending) < maxPendingCount {
			as.pending = append(as.pending, frame)
			as.pendingBytes += rawLen
		}
		as.mu.Unlock()
		return nil
	}
	as.mu.Unlock()
	return ws.writeFrame(frame)
}

// sendToClient writes a control frame (pong/error/closed) through the same
// delivery lock so frame ordering is preserved.
func (as *activeSession) sendToClient(frame []byte) error {
	if len(frame) == 0 {
		return nil
	}
	as.deliveryMu.Lock()
	defer as.deliveryMu.Unlock()
	as.mu.Lock()
	ws := as.ws
	as.mu.Unlock()
	if ws == nil {
		return io.ErrClosedPipe
	}
	return ws.writeFrame(frame)
}

func (as *activeSession) deliverOutput(data []byte) {
	frame := encodeDataFrame(data)
	if len(frame) == 0 {
		return
	}
	if err := as.queueOrSendOutput(frame, len(data)); err != nil {
		as.svc.finalize(as, finalizeTrigger{reason: "ws_write_failed", err: "client_disconnected"})
	}
}

// attachWS binds the upgraded WebSocket to the session and flushes any output
// buffered before the browser connected. It returns (true, err) when the sink
// was attached (even if flushing failed) and (false, nil) when the session is
// already finalized or has another WebSocket attached.
func (as *activeSession) attachWS(sink *wsSink) (bool, error) {
	as.deliveryMu.Lock()
	defer as.deliveryMu.Unlock()
	as.mu.Lock()
	if as.finalized || as.ws != nil {
		as.mu.Unlock()
		return false, nil
	}
	as.ws = sink
	as.lastClientAt = time.Now()
	pending := as.pending
	as.pending = nil
	as.pendingBytes = 0
	as.mu.Unlock()
	if err := sink.writeFrame(encodeReadyFrame()); err != nil {
		return true, err
	}
	for _, frame := range pending {
		if err := sink.writeFrame(frame); err != nil {
			return true, err
		}
	}
	return true, nil
}

func joinErrors(parts ...string) string {
	var out []string
	seen := map[string]bool{}
	for _, p := range parts {
		p = strings.TrimSpace(p)
		if p == "" || seen[p] {
			continue
		}
		seen[p] = true
		out = append(out, p)
	}
	return strings.Join(out, "; ")
}

func clampBytesToInt(v int64) int {
	const maxInt = int64(^uint(0) >> 1)
	if v < 0 {
		return 0
	}
	if v > maxInt {
		return int(maxInt)
	}
	return int(v)
}

// finalizeGate guarantees that a session is finalized exactly once. The first
// caller wins begin(); concurrent callers block in wait() and observe the same
// result without repeating cleanup, DB writes, recording or audit events.
type finalizeGate struct {
	mu      sync.Mutex
	started bool
	done    chan struct{}
	result  finalResult
}

func newFinalizeGate() *finalizeGate {
	return &finalizeGate{done: make(chan struct{})}
}

func (g *finalizeGate) begin() bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.started {
		return false
	}
	g.started = true
	return true
}

func (g *finalizeGate) wait() finalResult {
	<-g.done
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.result
}

func (g *finalizeGate) complete(res finalResult) {
	g.mu.Lock()
	g.result = res
	g.mu.Unlock()
	close(g.done)
}

func (g *finalizeGate) finalized() bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.started
}

// finalize tears a session down exactly once. All callers (kill, agent close,
// browser close, watchdog, send failure) converge here; concurrent callers
// wait for the first finalizer and receive the same result.
func (svc *Service) finalize(as *activeSession, trig finalizeTrigger) finalResult {
	if !as.gate.begin() {
		return as.gate.wait()
	}
	as.mu.Lock()
	as.finalized = true
	if trig.failStatus {
		as.failStatus = true
		if trig.failReason != "" {
			as.failReason = trig.failReason
		}
	}
	if trig.reason != "" && as.closedBy == "" {
		as.closedBy = trig.reason
	}
	if trig.err != "" {
		as.appendErrLocked(trig.err)
	}
	status := "closed"
	if as.killed {
		status = "killed"
	} else if as.failStatus {
		status = "failed"
	}
	if status == "killed" {
		// A killed session always reports the kill trigger, even when another
		// trigger (agent close, timeout) raced with the kill switch.
		as.closedBy = "killed_by_admin"
	}
	baseErr := as.closeErr
	if status == "killed" && baseErr == "" {
		baseErr = "killed_by_admin"
	}
	closedBy := as.closedBy
	actor := as.closeActor
	startedAt := as.startedAt
	ioBytes := as.ioBytes
	failReason := as.failReason
	as.mu.Unlock()

	as.cancel()

	// Detach the browser socket, tell it the session closed, then close it.
	as.deliveryMu.Lock()
	as.mu.Lock()
	ws := as.ws
	as.ws = nil
	as.mu.Unlock()
	if ws != nil {
		_ = ws.writeFrame(encodeClosedFrame(baseErr))
	}
	as.deliveryMu.Unlock()
	if ws != nil {
		ws.close()
	}

	// Release the agent subscription and the helper-side PTY.
	if svc.s.Proxy != nil {
		reason := closedBy
		if reason == "" {
			reason = "closed"
		}
		_ = svc.s.Proxy.SendTerminal(as.hostID, &agentv1.ServerMessage{
			Payload: &agentv1.ServerMessage_TerminalClose{TerminalClose: &agentv1.TerminalClose{
				TerminalId: as.id, Reason: reason,
			}},
		})
		svc.s.Proxy.UnregisterTerminal(as.id)
	}
	svc.releaseSession(as)

	endedAt := time.Now().UTC()
	durationMS := endedAt.Sub(startedAt).Milliseconds()
	if durationMS < 0 {
		durationMS = 0
	}

	// Recording: always persisted (even for a session that never had a
	// WebSocket or received any output).
	plain, truncated := as.rec.snapshot(endedAt)
	recOK := false
	relPath := ""
	errorText := baseErr
	ciphertext, encErr := secure.Encrypt(svc.s.Key, plain, recordingAAD(as.id))
	if encErr == nil {
		relPath, encErr = writeRecordingFile(svc.s.Cfg.DataDir, as.id, ciphertext)
	}
	if encErr != nil {
		recOK = false
		relPath = ""
		errorText = joinErrors(errorText, "recording_failed")
		svc.logError("terminal recording write failed", "session_id", as.id, "host_id", as.hostID, "error", encErr)
	} else {
		recOK = true
	}
	byteCount := clampBytesToInt(ioBytes)

	auditResult := "success"
	auditCode := ""
	if !recOK {
		auditResult, auditCode = "failure", "recording_failed"
	} else if status == "failed" {
		auditResult = "failure"
		auditCode = failReason
		if auditCode == "" {
			auditCode = "session_failed"
		}
	} else if closedBy == "agent_offline" {
		auditResult, auditCode = "failure", "agent_offline"
	}

	persistCtx, cancelPersist := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancelPersist()
	persistErr := svc.s.Store.InTx(persistCtx, func(tx pgx.Tx) error {
		if _, err := tx.Exec(persistCtx, `UPDATE config.terminal_sessions
			SET ended_at=$2, status=$3, bytes=$4, recording_path=$5, encrypted=$6, error=$7
			WHERE id=$1`, as.id, endedAt, status, byteCount, relPath, recOK, errorText); err != nil {
			return err
		}
		ev := audit.Event{
			ActorID: actor.ID, ActorName: actor.Name, ActorType: actor.Type,
			SourceIP: actor.SourceIP, RequestID: actor.RequestID,
			Action: "TERMINAL_CLOSED", TargetType: "terminal_session", TargetID: as.id,
			HostID: as.hostID, Result: auditResult, ResultCode: auditCode, DurationMS: durationMS,
			Params: map[string]any{
				"session_id": as.id, "host_id": as.hostID, "host_name": as.hostName,
				"os_user": as.osUser, "status": status, "bytes": byteCount,
				"duration_ms": durationMS, "error": errorText, "closed_by": closedBy,
				"recording_available": recOK, "recording_truncated": truncated,
			},
		}
		if ev.ActorType == "" {
			ev.ActorType = "system"
		}
		return audit.Insert(persistCtx, tx, ev)
	})
	if persistErr != nil {
		svc.logError("terminal finalize persist failed", "session_id", as.id, "host_id", as.hostID, "error", persistErr)
	}

	res := finalResult{
		Status: status, Error: errorText, Bytes: byteCount, DurationMS: durationMS,
		RecordingOK: recOK, Truncated: truncated, RecordingPath: relPath,
	}
	as.gate.complete(res)
	return res
}

func (svc *Service) pumpSession(as *activeSession) {
	for {
		select {
		case <-as.ctx.Done():
			return
		case msg := <-as.agentCh:
			if msg == nil {
				continue
			}
			switch p := msg.Payload.(type) {
			case *agentv1.AgentMessage_TerminalData:
				if p.TerminalData == nil {
					continue
				}
				data := p.TerminalData.GetData()
				if len(data) == 0 {
					continue
				}
				as.touchAgent()
				as.rec.Record(time.Now(), "out", data)
				as.addIOBytes(len(data))
				as.deliverOutput(data)
			case *agentv1.AgentMessage_TerminalClosed:
				errMsg := ""
				if p.TerminalClosed != nil {
					errMsg = strings.TrimSpace(p.TerminalClosed.GetError())
				}
				svc.finalize(as, finalizeTrigger{reason: "agent_closed", err: errMsg})
				return
			}
		}
	}
}

// watchSession enforces the absolute 30-minute lifetime, the 30-minute idle
// timeout and agent-offline detection even when no WebSocket I/O happens.
func (svc *Service) watchSession(as *activeSession) {
	ticker := time.NewTicker(wsWatchInterval)
	defer ticker.Stop()
	for {
		select {
		case <-as.ctx.Done():
			return
		case <-ticker.C:
			if reason := svc.timeoutReason(as); reason != "" {
				svc.finalize(as, finalizeTrigger{reason: reason, err: reason})
				return
			}
			if svc.s.Proxy == nil || !svc.s.Proxy.Online(as.hostID) {
				svc.finalize(as, finalizeTrigger{reason: "agent_offline", err: "agent_offline"})
				return
			}
		}
	}
}

func (svc *Service) timeoutReason(as *activeSession) string {
	now := time.Now()
	as.mu.Lock()
	defer as.mu.Unlock()
	if now.Sub(as.startedAt) >= maxSessionDuration {
		return "session_timeout"
	}
	if as.ws != nil && now.Sub(as.lastClientAt) >= idleTimeout {
		return "idle_timeout"
	}
	return ""
}

// ---- HTTP handlers ----

func (svc *Service) handleCreate(w http.ResponseWriter, r *http.Request) {
	s := svc.s
	ctx := r.Context()
	p, _ := auth.FromContext(ctx)
	if err := checkTerminalPrincipal(p); err != nil {
		writePrincipalError(w, r, err)
		return
	}
	hostID := chi.URLParam(r, "id")
	var req createTerminalRequest
	if err := api.DecodeJSON(r, &req); err != nil {
		api.WriteError(w, r, http.StatusUnprocessableEntity, "validation_failed", "请求格式错误")
		return
	}
	if err := validateCreateRequest(&req); err != nil {
		api.WriteError(w, r, http.StatusUnprocessableEntity, "validation_failed", err.Error())
		return
	}

	var hostName, hostStatus, hostGroup string
	err := s.Store.Pool.QueryRow(ctx, `SELECT h.name, h.status, COALESCE(h.group_id,'')
		FROM config.hosts h WHERE h.id=$1`, hostID).Scan(&hostName, &hostStatus, &hostGroup)
	if errors.Is(err, pgx.ErrNoRows) || (err == nil && !hostInScope(p, hostGroup)) {
		api.WriteError(w, r, http.StatusNotFound, "not_found", "主机不存在或不在当前账号范围内")
		return
	}
	if err != nil {
		svc.logError("terminal host lookup failed", "host_id", hostID, "error", err)
		api.WriteError(w, r, http.StatusInternalServerError, "internal_error", "主机信息查询失败")
		return
	}
	if hostStatus != "online" {
		if hostStatus == "offline" {
			api.WriteError(w, r, http.StatusConflict, "host_offline", "目标主机当前离线，无法建立 Web SSH 会话")
		} else {
			api.WriteError(w, r, http.StatusConflict, "host_not_approved", "目标主机未批准或已吊销，无法建立终端会话")
		}
		return
	}
	var terminalEnabled bool
	if err := s.Store.Pool.QueryRow(ctx, `SELECT COALESCE((SELECT enabled FROM config.host_capabilities
		WHERE host_id=$1 AND capability='terminal'), false)`, hostID).Scan(&terminalEnabled); err != nil {
		svc.logError("terminal capability lookup failed", "host_id", hostID, "error", err)
		api.WriteError(w, r, http.StatusInternalServerError, "internal_error", "主机能力查询失败")
		return
	}
	if !terminalEnabled {
		api.WriteError(w, r, http.StatusForbidden, "capability_disabled", "目标主机未开启 terminal 能力")
		return
	}

	sessionID := ids.New("term")
	startedAt := time.Now().UTC()
	as := newActiveSession(svc, sessionID, hostID, hostName, p, req.OSUser, req.Reason, req.Cols, req.Rows, startedAt)
	if err := svc.reserveSession(as); err != nil {
		as.cancel()
		if errors.Is(err, errTerminalLimit) {
			api.WriteError(w, r, http.StatusTooManyRequests, "terminal_limit", "终端会话数已达上限（单用户最多 2 个，全局最多 4 个）")
			return
		}
		svc.logError("terminal reservation failed", "session_id", sessionID, "error", err)
		api.WriteError(w, r, http.StatusInternalServerError, "internal_error", "终端会话创建失败")
		return
	}

	err = s.Store.InTx(ctx, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `INSERT INTO config.terminal_sessions
			(id, host_id, user_id, os_user, reason, started_at, status, bytes, recording_path, encrypted, error)
			VALUES ($1,$2,$3,$4,$5,$6,'active',0,'',true,'')`,
			sessionID, hostID, p.UserID, req.OSUser, req.Reason, startedAt); err != nil {
			return err
		}
		ev := audit.FromPrincipal(p, "TERMINAL_OPEN", "terminal_session", sessionID, hostID)
		ev.Params = map[string]any{
			"session_id": sessionID, "host_id": hostID, "host_name": hostName,
			"os_user": req.OSUser, "reason": req.Reason, "cols": req.Cols, "rows": req.Rows,
			"client_ip": p.SourceIP,
		}
		return audit.Insert(ctx, tx, ev)
	})
	if err != nil {
		svc.releaseSession(as)
		as.cancel()
		svc.logError("terminal session create failed", "session_id", sessionID, "host_id", hostID, "error", err)
		api.WriteError(w, r, http.StatusInternalServerError, "internal_error", "终端会话创建失败")
		return
	}

	if s.Proxy != nil {
		s.Proxy.RegisterTerminal(sessionID, as.onAgentMessage)
	}
	go svc.pumpSession(as)

	openMsg := &agentv1.ServerMessage{Payload: &agentv1.ServerMessage_TerminalOpen{
		TerminalOpen: &agentv1.TerminalOpen{
			TerminalId: sessionID, User: req.OSUser, Cols: int32(req.Cols), Rows: int32(req.Rows),
		},
	}}
	sendErr := svc.sendToAgent(as, openMsg)
	if sendErr != nil {
		offline := errors.Is(sendErr, agentproxy.ErrHostOffline) || s.Proxy == nil
		code, msg, failReason := "agent_unavailable", "Agent 暂不可用，终端会话创建失败", "agent_unavailable"
		statusCode := http.StatusServiceUnavailable
		if offline {
			code, msg, failReason = "host_offline", "目标主机 Agent 当前不在线，终端会话创建失败", "host_offline"
			statusCode = http.StatusConflict
		}
		svc.finalize(as, finalizeTrigger{
			reason: "send_failed", err: failReason, failStatus: true, failReason: failReason,
		})
		api.WriteError(w, r, statusCode, code, msg)
		return
	}
	go svc.watchSession(as)

	wsURL := "/api/v1/terminal/" + sessionID + "/ws"
	api.WriteJSON(w, http.StatusCreated, map[string]any{
		"session_id": sessionID,
		"id":         sessionID,
		"ws_url":     wsURL,
		"host_id":    hostID,
		"host_name":  hostName,
		"os_user":    req.OSUser,
		"status":     "active",
		"started_at": startedAt,
		"expires_at": startedAt.Add(maxSessionDuration),
	})
}

type sessionListRow struct {
	ID, HostID, HostName, UserID, Username, OSUser, Reason, Status string
	StartedAt                                                      time.Time
	EndedAt                                                        *time.Time
	Bytes                                                          int
	RecordingPath                                                  string
	Encrypted                                                      bool
	Error                                                          string
}

func parseListLimit(raw string) int {
	if raw == "" {
		return defaultListLimit
	}
	n, err := strconv.Atoi(raw)
	if err != nil || n < 1 {
		return defaultListLimit
	}
	if n > maxListLimit {
		return maxListLimit
	}
	return n
}

// handleList serves both GET /terminal/sessions and the audit alias
// GET /audit/terminal-sessions. Admins see all sessions; everyone else only
// their own. recording_path is never returned.
func (svc *Service) handleList(w http.ResponseWriter, r *http.Request) {
	s := svc.s
	p, ok := auth.FromContext(r.Context())
	if !ok || p == nil {
		api.WriteError(w, r, http.StatusUnauthorized, "auth.required", "请先登录")
		return
	}
	limit := parseListLimit(r.URL.Query().Get("limit"))
	query := `SELECT t.id, t.host_id, COALESCE(h.name,''), t.user_id, COALESCE(u.username,''),
		t.os_user, t.reason, t.started_at, t.ended_at, t.status, t.bytes,
		t.recording_path, t.encrypted, t.error
		FROM config.terminal_sessions t
		LEFT JOIN config.hosts h ON h.id=t.host_id
		LEFT JOIN config.users u ON u.id=t.user_id`
	args := []any{}
	if p.Role != "admin" {
		query += ` WHERE t.user_id=$1`
		args = append(args, p.UserID)
	}
	query += fmt.Sprintf(` ORDER BY t.started_at DESC, t.id DESC LIMIT $%d`, len(args)+1)
	args = append(args, limit)
	rows, err := s.Store.Pool.Query(r.Context(), query, args...)
	if err != nil {
		svc.logError("terminal session list failed", "error", err)
		api.WriteError(w, r, http.StatusInternalServerError, "internal_error", "终端会话列表查询失败")
		return
	}
	defer rows.Close()
	items := make([]map[string]any, 0, limit)
	for rows.Next() {
		var row sessionListRow
		if err := rows.Scan(&row.ID, &row.HostID, &row.HostName, &row.UserID, &row.Username,
			&row.OSUser, &row.Reason, &row.StartedAt, &row.EndedAt, &row.Status, &row.Bytes,
			&row.RecordingPath, &row.Encrypted, &row.Error); err != nil {
			svc.logError("terminal session list scan failed", "error", err)
			api.WriteError(w, r, http.StatusInternalServerError, "internal_error", "终端会话列表查询失败")
			return
		}
		items = append(items, map[string]any{
			"id": row.ID, "session_id": row.ID, "host_id": row.HostID, "host_name": row.HostName,
			"user_id": row.UserID, "username": row.Username, "actor_name": row.Username,
			"os_user": row.OSUser,
			"reason":  row.Reason, "started_at": row.StartedAt, "ended_at": row.EndedAt,
			"status": row.Status, "bytes": row.Bytes,
			"recording_available": row.RecordingPath != "" && row.Encrypted,
			"encrypted":           row.Encrypted, "error": row.Error,
		})
	}
	if err := rows.Err(); err != nil {
		svc.logError("terminal session list rows failed", "error", err)
		api.WriteError(w, r, http.StatusInternalServerError, "internal_error", "终端会话列表查询失败")
		return
	}
	api.WriteJSON(w, http.StatusOK, map[string]any{"items": items})
}

func (svc *Service) auditKill(r *http.Request, p *auth.Principal, id, hostID, hostName, osUser, sessionReason, ownerID string) {
	ev := audit.FromPrincipal(p, "TERMINAL_KILLED", "terminal_session", id, hostID)
	ev.Params = map[string]any{
		"session_id": id, "host_id": hostID, "host_name": hostName,
		"os_user": osUser, "owner_user_id": ownerID, "reason": sessionReason,
		"kill_reason": "killed_by_admin", "actor_role": p.Role,
	}
	if err := audit.Log(r.Context(), svc.s.Store.Pool, ev); err != nil {
		svc.logError("terminal kill audit failed", "session_id", id, "error", err)
	}
}

func (svc *Service) handleKill(w http.ResponseWriter, r *http.Request) {
	s := svc.s
	p, ok := auth.FromContext(r.Context())
	if !ok {
		api.WriteError(w, r, http.StatusUnauthorized, "auth.required", "请先登录")
		return
	}
	if err := checkTerminalPrincipal(p); err != nil {
		writePrincipalError(w, r, err)
		return
	}
	id := chi.URLParam(r, "id")
	if !terminalSessionIDRE.MatchString(id) {
		api.WriteError(w, r, http.StatusNotFound, "not_found", "终端会话不存在")
		return
	}

	if as := svc.getActive(id); as != nil {
		if p.Role != "admin" && as.userID != p.UserID {
			api.WriteError(w, r, http.StatusForbidden, "auth.forbidden", "无权终止该终端会话")
			return
		}
		as.mu.Lock()
		alreadyFinalized := as.finalized
		as.mu.Unlock()
		if alreadyFinalized {
			api.WriteJSON(w, http.StatusOK, map[string]any{"ok": true, "already_ended": true})
			return
		}
		if first := as.markKilled(p); first {
			svc.auditKill(r, p, as.id, as.hostID, as.hostName, as.osUser, as.reason, as.userID)
		}
		svc.finalize(as, finalizeTrigger{reason: "killed_by_admin"})
		api.WriteJSON(w, http.StatusOK, map[string]any{"ok": true})
		return
	}

	// Not active in this process: inspect the database row for ownership and
	// lifecycle state.
	var ownerID, hostID, status string
	err := s.Store.Pool.QueryRow(r.Context(), `SELECT user_id, host_id, status
		FROM config.terminal_sessions WHERE id=$1`, id).Scan(&ownerID, &hostID, &status)
	if errors.Is(err, pgx.ErrNoRows) {
		api.WriteError(w, r, http.StatusNotFound, "not_found", "终端会话不存在")
		return
	}
	if err != nil {
		svc.logError("terminal kill lookup failed", "session_id", id, "error", err)
		api.WriteError(w, r, http.StatusInternalServerError, "internal_error", "终端会话查询失败")
		return
	}
	if p.Role != "admin" && ownerID != p.UserID {
		api.WriteError(w, r, http.StatusForbidden, "auth.forbidden", "无权终止该终端会话")
		return
	}
	if status != "active" {
		api.WriteJSON(w, http.StatusOK, map[string]any{"ok": true, "already_ended": true})
		return
	}

	endedEarly := false
	err = s.Store.InTx(r.Context(), func(tx pgx.Tx) error {
		var hostName, osUser, sessionReason string
		var startedAt time.Time
		var bytes int
		qerr := tx.QueryRow(r.Context(), `SELECT os_user, reason, started_at, bytes
			FROM config.terminal_sessions WHERE id=$1 AND status='active' FOR UPDATE`, id).
			Scan(&osUser, &sessionReason, &startedAt, &bytes)
		if errors.Is(qerr, pgx.ErrNoRows) {
			endedEarly = true
			return nil
		}
		if qerr != nil {
			return qerr
		}
		_ = tx.QueryRow(r.Context(), `SELECT COALESCE(name,'') FROM config.hosts WHERE id=$1`, hostID).Scan(&hostName)
		now := time.Now().UTC()
		if _, uerr := tx.Exec(r.Context(), `UPDATE config.terminal_sessions
			SET ended_at=$2, status='killed',
			    error=CASE WHEN error='' THEN 'killed_by_admin' ELSE error END
			WHERE id=$1`, id, now); uerr != nil {
			return uerr
		}
		dur := now.Sub(startedAt).Milliseconds()
		if dur < 0 {
			dur = 0
		}
		killEv := audit.FromPrincipal(p, "TERMINAL_KILLED", "terminal_session", id, hostID)
		killEv.Params = map[string]any{
			"session_id": id, "host_id": hostID, "host_name": hostName, "os_user": osUser,
			"owner_user_id": ownerID, "reason": sessionReason,
			"kill_reason": "killed_by_admin", "actor_role": p.Role,
		}
		if err := audit.Insert(r.Context(), tx, killEv); err != nil {
			return err
		}
		closeEv := audit.FromPrincipal(p, "TERMINAL_CLOSED", "terminal_session", id, hostID)
		closeEv.DurationMS = dur
		closeEv.Params = map[string]any{
			"session_id": id, "host_id": hostID, "host_name": hostName, "os_user": osUser,
			"status": "killed", "bytes": bytes, "duration_ms": dur,
			"error": "killed_by_admin", "closed_by": "killed_by_admin",
			"recording_available": false,
		}
		return audit.Insert(r.Context(), tx, closeEv)
	})
	if err != nil {
		svc.logError("terminal kill failed", "session_id", id, "error", err)
		api.WriteError(w, r, http.StatusInternalServerError, "internal_error", "终止终端会话失败")
		return
	}
	if endedEarly {
		api.WriteJSON(w, http.StatusOK, map[string]any{"ok": true, "already_ended": true})
		return
	}
	api.WriteJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (svc *Service) handleRecording(w http.ResponseWriter, r *http.Request) {
	s := svc.s
	p, ok := auth.FromContext(r.Context())
	if !ok || p == nil {
		api.WriteError(w, r, http.StatusUnauthorized, "auth.required", "请先登录")
		return
	}
	if p.AuthType == "token" {
		api.WriteError(w, r, http.StatusForbidden, "auth.forbidden", "API Token 不能下载终端录像，请使用交互式登录")
		return
	}
	id := chi.URLParam(r, "id")
	if !terminalSessionIDRE.MatchString(id) {
		api.WriteError(w, r, http.StatusNotFound, "not_found", "终端会话不存在")
		return
	}
	var ownerID, hostID, osUser, recPath string
	var encrypted bool
	err := s.Store.Pool.QueryRow(r.Context(), `SELECT user_id, host_id, os_user, recording_path, encrypted
		FROM config.terminal_sessions WHERE id=$1`, id).Scan(&ownerID, &hostID, &osUser, &recPath, &encrypted)
	if errors.Is(err, pgx.ErrNoRows) {
		api.WriteError(w, r, http.StatusNotFound, "not_found", "终端会话不存在")
		return
	}
	if err != nil {
		svc.logError("terminal recording lookup failed", "session_id", id, "error", err)
		api.WriteError(w, r, http.StatusInternalServerError, "internal_error", "终端会话查询失败")
		return
	}
	if p.Role != "admin" && ownerID != p.UserID {
		api.WriteError(w, r, http.StatusForbidden, "auth.forbidden", "无权查看该终端录像")
		return
	}

	auditEv := audit.FromPrincipal(p, "TERMINAL_RECORDING_VIEWED", "terminal_session", id, hostID)
	auditParams := map[string]any{
		"session_id": id, "host_id": hostID, "os_user": osUser, "owner_user_id": ownerID,
	}
	auditEv.Params = auditParams
	fail := func(status int, code, msg, auditCode string) {
		auditEv.Result, auditEv.ResultCode = "failure", auditCode
		if aerr := audit.Log(r.Context(), s.Store.Pool, auditEv); aerr != nil {
			svc.logError("terminal recording-view audit failed", "session_id", id, "error", aerr)
			api.WriteError(w, r, http.StatusInternalServerError, "internal_error", "审计记录失败")
			return
		}
		api.WriteError(w, r, status, code, msg)
	}
	if recPath == "" || !encrypted {
		fail(http.StatusNotFound, "recording_unavailable", "该终端会话没有可用录像", "recording_unavailable")
		return
	}
	path, perr := resolveRecordingPath(s.Cfg.DataDir, recPath, id)
	if perr != nil {
		svc.logError("terminal recording path invalid", "session_id", id, "error", perr)
		fail(http.StatusNotFound, "recording_unavailable", "该终端会话没有可用录像", "recording_invalid_path")
		return
	}
	rec, derr := DecryptRecording(func() ([]byte, error) {
		f, oerr := os.Open(path)
		if oerr != nil {
			return nil, oerr
		}
		defer f.Close()
		// Encrypted base64 of at most ~8MiB of plaintext fits comfortably in
		// 32MiB; the limit also protects memory from a corrupted file.
		return io.ReadAll(io.LimitReader(f, 32<<20))
	}, s.Key, id)
	if derr != nil {
		svc.logError("terminal recording decrypt failed", "session_id", id, "error", derr)
		fail(http.StatusInternalServerError, "recording_unreadable", "终端录像读取或解密失败", "recording_unreadable")
		return
	}
	auditParams["event_count"] = len(rec.Events)
	auditParams["truncated"] = rec.Truncated
	if aerr := audit.Log(r.Context(), s.Store.Pool, auditEv); aerr != nil {
		svc.logError("terminal recording-view audit failed", "session_id", id, "error", aerr)
		api.WriteError(w, r, http.StatusInternalServerError, "internal_error", "审计记录失败")
		return
	}
	api.WriteJSON(w, http.StatusOK, map[string]any{
		"session_id": id, "events": rec.Events, "truncated": rec.Truncated,
	})
}
