package agent

import (
	"context"
	"errors"
	"io"
	"sync"
	"testing"
	"time"

	"github.com/mkzhou1991/micro-ops/gen/agentv1"
	"github.com/mkzhou1991/micro-ops/gen/helperv1"
	"github.com/mkzhou1991/micro-ops/internal/helperclient"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
)

type fakeTermClientStream struct {
	ctx       context.Context
	mu        sync.Mutex
	sent      []*helperv1.TerminalFrame
	closed    bool
	sendErr   error
	recvCh    chan *helperv1.TerminalFrame
	recvErr   error
	recvChOne bool
}

var _ helperv1.Helper_TerminalClient = (*fakeTermClientStream)(nil)

func (f *fakeTermClientStream) Send(fr *helperv1.TerminalFrame) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.sendErr != nil {
		return f.sendErr
	}
	f.sent = append(f.sent, fr)
	return nil
}

func (f *fakeTermClientStream) Recv() (*helperv1.TerminalFrame, error) {
	if f.recvCh == nil {
		if f.ctx != nil {
			select {
			case <-f.ctx.Done():
				return nil, f.ctx.Err()
			default:
			}
		}
		return nil, f.recvErr
	}
	select {
	case fr, ok := <-f.recvCh:
		if !ok {
			if f.recvErr != nil {
				return nil, f.recvErr
			}
			return nil, io.EOF
		}
		return fr, nil
	case <-f.ctx.Done():
		return nil, f.ctx.Err()
	}
}

func (f *fakeTermClientStream) CloseSend() error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.closed = true
	return nil
}

func (f *fakeTermClientStream) Header() (metadata.MD, error) { return nil, nil }
func (f *fakeTermClientStream) Trailer() metadata.MD         { return nil }
func (f *fakeTermClientStream) Context() context.Context     { return f.ctx }
func (f *fakeTermClientStream) SendMsg(any) error            { return nil }
func (f *fakeTermClientStream) RecvMsg(any) error            { return nil }

func (f *fakeTermClientStream) frames() []*helperv1.TerminalFrame {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := make([]*helperv1.TerminalFrame, len(f.sent))
	copy(out, f.sent)
	return out
}

func (f *fakeTermClientStream) isClosed() bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.closed
}

type sentRecorder struct {
	mu   sync.Mutex
	msgs []*agentv1.AgentMessage
}

func (r *sentRecorder) send(msg *agentv1.AgentMessage) error {
	r.mu.Lock()
	r.msgs = append(r.msgs, msg)
	r.mu.Unlock()
	return nil
}

func (r *sentRecorder) all() []*agentv1.AgentMessage {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := make([]*agentv1.AgentMessage, len(r.msgs))
	copy(out, r.msgs)
	return out
}

func waitFor(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(2 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for %s", what)
}

func installFakeTerminal(a *Agent, id string, stream helperv1.Helper_TerminalClient, cancel context.CancelFunc) *agentTerminal {
	if cancel == nil {
		_, cancel = context.WithCancel(context.Background())
	}
	at := &agentTerminal{id: id, cancel: cancel, stream: stream}
	a.termMu.Lock()
	if a.terminals == nil {
		a.terminals = map[string]*agentTerminal{}
	}
	a.terminals[id] = at
	a.termMu.Unlock()
	return at
}

func openServerMsg(id, user string, cols, rows int32) *agentv1.ServerMessage {
	return &agentv1.ServerMessage{Payload: &agentv1.ServerMessage_TerminalOpen{
		TerminalOpen: &agentv1.TerminalOpen{TerminalId: id, User: user, Cols: cols, Rows: rows},
	}}
}

func TestTerminalErrString(t *testing.T) {
	cases := []struct {
		err  error
		want string
	}{
		{nil, ""},
		{&helperclient.RemoteError{Code: "helper_unavailable", Message: "not connected"}, "helper_unavailable"},
		{io.EOF, "helper_closed"},
		{status.Error(codes.PermissionDenied, "terminal_user_not_allowed"), "terminal_user_not_allowed"},
		{status.Error(codes.PermissionDenied, "terminal_disabled"), "terminal_disabled"},
		{errors.New("plain failure"), "helper_error"},
	}
	for _, tc := range cases {
		if got := terminalErrString(tc.err); got != tc.want {
			t.Errorf("terminalErrString(%v) = %q, want %q", tc.err, got, tc.want)
		}
	}
}

func TestAgentTerminalOpenWithoutHelper(t *testing.T) {
	a := &Agent{terminals: map[string]*agentTerminal{}}
	rec := &sentRecorder{}
	a.handleTerminalMessage(context.Background(), openServerMsg("term_none", "ops", 80, 24), rec.send)
	msgs := rec.all()
	if len(msgs) != 1 {
		t.Fatalf("sent %d messages, want 1", len(msgs))
	}
	closed := msgs[0].GetTerminalClosed()
	if closed == nil || closed.GetTerminalId() != "term_none" || closed.GetError() != "helper_unavailable" {
		t.Fatalf("unexpected TerminalClosed: %+v", closed)
	}
	if len(a.terminals) != 0 {
		t.Fatal("terminal registered without helper")
	}
}

func TestAgentTerminalRejectsUnknownMessageSafely(t *testing.T) {
	a := &Agent{terminals: map[string]*agentTerminal{}}
	rec := &sentRecorder{}
	// Empty message and data/resize/close for unknown ids must be ignored.
	a.handleTerminalMessage(context.Background(), &agentv1.ServerMessage{}, rec.send)
	a.handleTerminalMessage(context.Background(), &agentv1.ServerMessage{Payload: &agentv1.ServerMessage_TerminalData{
		TerminalData: &agentv1.TerminalData{TerminalId: "term_missing", Data: []byte("ls")},
	}}, rec.send)
	a.handleTerminalMessage(context.Background(), &agentv1.ServerMessage{Payload: &agentv1.ServerMessage_TerminalResize{
		TerminalResize: &agentv1.TerminalResize{TerminalId: "term_missing", Cols: 100, Rows: 30},
	}}, rec.send)
	a.handleTerminalMessage(context.Background(), &agentv1.ServerMessage{Payload: &agentv1.ServerMessage_TerminalClose{
		TerminalClose: &agentv1.TerminalClose{TerminalId: "term_missing", Reason: "killed_by_admin"},
	}}, rec.send)
	if len(rec.all()) != 0 {
		t.Fatal("unknown terminal message produced output")
	}
}

func TestAgentTerminalBridgeFlow(t *testing.T) {
	a := &Agent{terminals: map[string]*agentTerminal{}}
	streamCtx, streamCancel := context.WithCancel(context.Background())
	defer streamCancel()
	stream := &fakeTermClientStream{ctx: streamCtx, recvCh: make(chan *helperv1.TerminalFrame, 8)}
	at := installFakeTerminal(a, "term_bridge", stream, streamCancel)

	rec := &sentRecorder{}
	loopDone := make(chan struct{})
	go func() {
		a.terminalRecvLoop(at, rec.send)
		close(loopDone)
	}()

	// Agent -> helper data.
	a.handleTerminalMessage(context.Background(), &agentv1.ServerMessage{Payload: &agentv1.ServerMessage_TerminalData{
		TerminalData: &agentv1.TerminalData{TerminalId: "term_bridge", Data: []byte("whoami\r")},
	}}, rec.send)
	waitFor(t, "data frame sent to helper", func() bool { return len(stream.frames()) >= 1 })
	if got := stream.frames()[0].GetData(); string(got) != "whoami\r" {
		t.Fatalf("helper data frame = %q", got)
	}

	// Agent -> helper resize.
	a.handleTerminalMessage(context.Background(), &agentv1.ServerMessage{Payload: &agentv1.ServerMessage_TerminalResize{
		TerminalResize: &agentv1.TerminalResize{TerminalId: "term_bridge", Cols: 132, Rows: 43},
	}}, rec.send)
	waitFor(t, "resize frame sent to helper", func() bool { return len(stream.frames()) >= 2 })
	if rs := stream.frames()[1].GetResize(); rs == nil || rs.GetCols() != 132 || rs.GetRows() != 43 {
		t.Fatalf("helper resize frame = %+v", rs)
	}

	// Helper -> agent output.
	stream.recvCh <- &helperv1.TerminalFrame{Kind: &helperv1.TerminalFrame_Data{Data: []byte("root\r\n")}}
	waitFor(t, "TerminalData sent to server", func() bool {
		for _, m := range rec.all() {
			if td := m.GetTerminalData(); td != nil {
				return td.GetTerminalId() == "term_bridge" && string(td.GetData()) == "root\r\n"
			}
		}
		return false
	})

	// Empty data frames from the helper are ignored.
	stream.recvCh <- &helperv1.TerminalFrame{Kind: &helperv1.TerminalFrame_Data{Data: nil}}

	// Server TerminalClose: forward a close frame to the helper, cancel the
	// stream, and do not report a spurious TerminalClosed back to the server.
	a.handleTerminalMessage(context.Background(), &agentv1.ServerMessage{Payload: &agentv1.ServerMessage_TerminalClose{
		TerminalClose: &agentv1.TerminalClose{TerminalId: "term_bridge", Reason: "killed_by_admin"},
	}}, rec.send)
	select {
	case <-loopDone:
	case <-time.After(2 * time.Second):
		t.Fatal("recv loop did not exit after TerminalClose")
	}
	frames := stream.frames()
	last := frames[len(frames)-1]
	if cl := last.GetClose(); cl == nil || cl.GetReason() != "killed_by_admin" {
		t.Fatalf("last helper frame = %+v, want close(killed_by_admin)", last)
	}
	if !stream.isClosed() {
		t.Fatal("helper stream was not closed on TerminalClose")
	}
	if a.lookupTerminal("term_bridge") != nil {
		t.Fatal("terminal still registered after close")
	}
	for _, m := range rec.all() {
		if tc := m.GetTerminalClosed(); tc != nil {
			t.Fatalf("intentional close produced TerminalClosed: %+v", tc)
		}
	}
}

func TestAgentTerminalRecvErrorSendsClosed(t *testing.T) {
	a := &Agent{terminals: map[string]*agentTerminal{}}
	stream := &fakeTermClientStream{
		ctx:     context.Background(),
		recvCh:  make(chan *helperv1.TerminalFrame),
		recvErr: status.Error(codes.PermissionDenied, "terminal_user_not_allowed"),
	}
	at := installFakeTerminal(a, "term_err", stream, nil)
	_ = at
	rec := &sentRecorder{}
	done := make(chan struct{})
	go func() {
		a.terminalRecvLoop(at, rec.send)
		close(done)
	}()
	close(stream.recvCh)
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("recv loop did not exit on error")
	}
	msgs := rec.all()
	if len(msgs) != 1 {
		t.Fatalf("sent %d messages, want 1", len(msgs))
	}
	closed := msgs[0].GetTerminalClosed()
	if closed == nil || closed.GetTerminalId() != "term_err" || closed.GetError() != "terminal_user_not_allowed" {
		t.Fatalf("unexpected TerminalClosed: %+v", closed)
	}
	if a.lookupTerminal("term_err") != nil {
		t.Fatal("terminal still registered after recv error")
	}
}

func TestAgentTerminalHelperCloseFrameSendsClosed(t *testing.T) {
	a := &Agent{terminals: map[string]*agentTerminal{}}
	stream := &fakeTermClientStream{ctx: context.Background(), recvCh: make(chan *helperv1.TerminalFrame, 1)}
	at := installFakeTerminal(a, "term_helper_closed", stream, nil)
	rec := &sentRecorder{}
	done := make(chan struct{})
	go func() {
		a.terminalRecvLoop(at, rec.send)
		close(done)
	}()
	stream.recvCh <- &helperv1.TerminalFrame{Kind: &helperv1.TerminalFrame_Close{Close: &helperv1.TerminalClose{Reason: "eof"}}}
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("recv loop did not exit on helper close frame")
	}
	msgs := rec.all()
	if len(msgs) != 1 || msgs[0].GetTerminalClosed() == nil {
		t.Fatalf("helper close frame did not produce TerminalClosed: %+v", msgs)
	}
	if got := msgs[0].GetTerminalClosed().GetTerminalId(); got != "term_helper_closed" {
		t.Fatalf("closed terminal id = %q", got)
	}
}

func TestAgentCloseAllTerminals(t *testing.T) {
	a := &Agent{terminals: map[string]*agentTerminal{}}
	ctx1, cancel1 := context.WithCancel(context.Background())
	ctx2, cancel2 := context.WithCancel(context.Background())
	installFakeTerminal(a, "term_one", &fakeTermClientStream{ctx: ctx1}, cancel1)
	installFakeTerminal(a, "term_two", &fakeTermClientStream{ctx: ctx2}, cancel2)
	defer cancel1()
	defer cancel2()
	a.closeAllTerminals()
	if len(a.terminals) != 0 {
		t.Fatalf("terminals left after closeAll: %d", len(a.terminals))
	}
	select {
	case <-ctx1.Done():
	default:
		t.Fatal("terminal one context not canceled")
	}
	select {
	case <-ctx2.Done():
	default:
		t.Fatal("terminal two context not canceled")
	}
	// Calling Close on an Agent with no helper and no terminals is safe.
	a.Close()
}
