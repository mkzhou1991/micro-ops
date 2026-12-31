package agent

import (
	"context"
	"errors"
	"io"
	"strings"
	"sync"
	"sync/atomic"

	"github.com/mkzhou1991/micro-ops/gen/agentv1"
	"github.com/mkzhou1991/micro-ops/gen/helperv1"
	"github.com/mkzhou1991/micro-ops/internal/helperclient"
	"google.golang.org/grpc/status"
)

// agentTerminal is one interactive terminal bridged from the control plane to
// a helper Terminal bidi stream.
type agentTerminal struct {
	id     string
	cancel context.CancelFunc
	stream helperv1.Helper_TerminalClient

	sendMu sync.Mutex
	closed bool

	// intentional is set when the agent itself closes the helper stream
	// (server TerminalClose, replacement or tunnel shutdown) so the receive
	// loop does not report a spurious TerminalClosed back to the server.
	intentional atomic.Bool
}

func (at *agentTerminal) sendFrame(fr *helperv1.TerminalFrame) error {
	at.sendMu.Lock()
	defer at.sendMu.Unlock()
	if at.closed {
		return io.ErrClosedPipe
	}
	return at.stream.Send(fr)
}

func (at *agentTerminal) close(reason string, sendCloseFrame bool) {
	at.sendMu.Lock()
	if at.closed {
		at.sendMu.Unlock()
		return
	}
	at.intentional.Store(true)
	at.closed = true
	if sendCloseFrame {
		_ = at.stream.Send(&helperv1.TerminalFrame{Kind: &helperv1.TerminalFrame_Close{
			Close: &helperv1.TerminalClose{Reason: reason},
		}})
	}
	at.sendMu.Unlock()
	at.cancel()
	_ = at.stream.CloseSend()
}

func terminalErrString(err error) string {
	if err == nil {
		return ""
	}
	var re *helperclient.RemoteError
	if errors.As(err, &re) && re.Code != "" {
		return re.Code
	}
	if errors.Is(err, io.EOF) {
		return "helper_closed"
	}
	if st, ok := status.FromError(err); ok {
		if msg := strings.TrimSpace(st.Message()); msg != "" {
			return msg
		}
		return st.Code().String()
	}
	return "helper_error"
}

// handleTerminalMessage dispatches terminal frames received from the control
// plane. It is called from the tunnel receive loop and must not block on the
// helper for data/resize/close; only opening a stream performs a short helper
// round trip.
func (a *Agent) handleTerminalMessage(ctx context.Context, msg *agentv1.ServerMessage, send func(*agentv1.AgentMessage) error) {
	switch p := msg.Payload.(type) {
	case *agentv1.ServerMessage_TerminalOpen:
		a.openTerminal(ctx, p.TerminalOpen, send)
	case *agentv1.ServerMessage_TerminalData:
		if p.TerminalData == nil {
			return
		}
		a.writeTerminalData(p.TerminalData.GetTerminalId(), p.TerminalData.GetData())
	case *agentv1.ServerMessage_TerminalResize:
		if p.TerminalResize == nil {
			return
		}
		a.resizeTerminal(p.TerminalResize.GetTerminalId(), p.TerminalResize.GetCols(), p.TerminalResize.GetRows())
	case *agentv1.ServerMessage_TerminalClose:
		if p.TerminalClose == nil {
			return
		}
		a.closeTerminal(p.TerminalClose.GetTerminalId(), p.TerminalClose.GetReason())
	}
}

func (a *Agent) openTerminal(ctx context.Context, open *agentv1.TerminalOpen, send func(*agentv1.AgentMessage) error) {
	if open == nil || open.GetTerminalId() == "" {
		return
	}
	id := open.GetTerminalId()
	sendClosed := func(errMsg string) {
		_ = send(&agentv1.AgentMessage{Payload: &agentv1.AgentMessage_TerminalClosed{
			TerminalClosed: &agentv1.TerminalClosed{TerminalId: id, Error: errMsg},
		}})
	}
	if a.helper == nil {
		sendClosed("helper_unavailable")
		return
	}

	termCtx, cancel := context.WithCancel(ctx)
	stream, err := a.helper.Terminal(termCtx)
	if err != nil {
		cancel()
		sendClosed(terminalErrString(err))
		return
	}
	first := &helperv1.TerminalFrame{Kind: &helperv1.TerminalFrame_Open{
		Open: &helperv1.TerminalOpen{
			User:   open.GetUser(),
			Cols:   open.GetCols(),
			Rows:   open.GetRows(),
			Reason: "remote-terminal",
		},
	}}
	if err := stream.Send(first); err != nil {
		cancel()
		_ = stream.CloseSend()
		sendClosed(terminalErrString(err))
		return
	}

	at := &agentTerminal{id: id, cancel: cancel, stream: stream}
	a.termMu.Lock()
	if a.terminals == nil {
		a.terminals = map[string]*agentTerminal{}
	}
	old := a.terminals[id]
	a.terminals[id] = at
	a.termMu.Unlock()
	if old != nil {
		old.close("replaced", true)
	}
	go a.terminalRecvLoop(at, send)
}

func (a *Agent) terminalRecvLoop(at *agentTerminal, send func(*agentv1.AgentMessage) error) {
	for {
		frame, err := at.stream.Recv()
		if err != nil {
			a.removeTerminal(at)
			if !at.intentional.Load() {
				errMsg := terminalErrString(err)
				if errMsg == "" {
					errMsg = "helper_stream_closed"
				}
				_ = send(&agentv1.AgentMessage{Payload: &agentv1.AgentMessage_TerminalClosed{
					TerminalClosed: &agentv1.TerminalClosed{TerminalId: at.id, Error: errMsg},
				}})
			}
			return
		}
		if frame == nil {
			continue
		}
		if data := frame.GetData(); len(data) > 0 {
			if serr := send(&agentv1.AgentMessage{Payload: &agentv1.AgentMessage_TerminalData{
				TerminalData: &agentv1.TerminalData{TerminalId: at.id, Data: data},
			}}); serr != nil {
				// The tunnel is gone; release the helper stream.
				a.removeTerminal(at)
				at.close("tunnel_closed", false)
				return
			}
			continue
		}
		if frame.GetClose() != nil {
			a.removeTerminal(at)
			if !at.intentional.Load() {
				_ = send(&agentv1.AgentMessage{Payload: &agentv1.AgentMessage_TerminalClosed{
					TerminalClosed: &agentv1.TerminalClosed{TerminalId: at.id},
				}})
			}
			return
		}
	}
}

func (a *Agent) lookupTerminal(id string) *agentTerminal {
	a.termMu.Lock()
	defer a.termMu.Unlock()
	return a.terminals[id]
}

func (a *Agent) removeTerminal(at *agentTerminal) {
	a.termMu.Lock()
	if cur := a.terminals[at.id]; cur == at {
		delete(a.terminals, at.id)
	}
	a.termMu.Unlock()
}

func (a *Agent) writeTerminalData(id string, data []byte) {
	if id == "" || len(data) == 0 {
		return
	}
	at := a.lookupTerminal(id)
	if at == nil {
		return
	}
	_ = at.sendFrame(&helperv1.TerminalFrame{Kind: &helperv1.TerminalFrame_Data{Data: data}})
}

func (a *Agent) resizeTerminal(id string, cols, rows int32) {
	if id == "" {
		return
	}
	at := a.lookupTerminal(id)
	if at == nil {
		return
	}
	_ = at.sendFrame(&helperv1.TerminalFrame{Kind: &helperv1.TerminalFrame_Resize{
		Resize: &helperv1.TerminalResize{Cols: cols, Rows: rows},
	}})
}

func (a *Agent) closeTerminal(id, reason string) {
	if id == "" {
		return
	}
	a.termMu.Lock()
	at := a.terminals[id]
	if at != nil {
		delete(a.terminals, id)
	}
	a.termMu.Unlock()
	if at != nil {
		at.close(reason, true)
	}
}

// closeAllTerminals releases every helper stream, e.g. when the tunnel is
// reconnecting or the agent is shutting down.
func (a *Agent) closeAllTerminals() {
	a.termMu.Lock()
	terms := make([]*agentTerminal, 0, len(a.terminals))
	for id, at := range a.terminals {
		terms = append(terms, at)
		delete(a.terminals, id)
	}
	a.termMu.Unlock()
	for _, at := range terms {
		at.close("agent_shutdown", false)
	}
}
