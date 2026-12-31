package terminal

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"sync"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/gorilla/websocket"
	"github.com/jackc/pgx/v5"
	"github.com/mkzhou1991/micro-ops/gen/agentv1"
	"github.com/mkzhou1991/micro-ops/internal/agentproxy"
	"github.com/mkzhou1991/micro-ops/internal/api"
	"github.com/mkzhou1991/micro-ops/internal/auth"
)

var wsUpgrader = websocket.Upgrader{
	ReadBufferSize:  4096,
	WriteBufferSize: 4096,
	CheckOrigin: func(r *http.Request) bool {
		return originAllowed(r.Header.Get("Origin"), r.Host)
	},
}

// wsSink serialises writes to one browser WebSocket connection. Gorilla allows
// only one concurrent writer, so every text frame and the close frame go
// through mu with a 10 second write deadline.
type wsSink struct {
	conn *websocket.Conn
	mu   sync.Mutex
}

func (w *wsSink) writeFrame(payload []byte) error {
	if w == nil || w.conn == nil || len(payload) == 0 {
		return nil
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	_ = w.conn.SetWriteDeadline(time.Now().Add(wsWriteTimeout))
	return w.conn.WriteMessage(websocket.TextMessage, payload)
}

func (w *wsSink) close() {
	if w == nil || w.conn == nil {
		return
	}
	w.mu.Lock()
	_ = w.conn.WriteControl(websocket.CloseMessage,
		websocket.FormatCloseMessage(websocket.CloseNormalClosure, ""),
		time.Now().Add(time.Second))
	w.mu.Unlock()
	_ = w.conn.Close()
}

func (svc *Service) lookupSessionOwner(ctx context.Context, id string) (string, bool, error) {
	var ownerID string
	err := svc.s.Store.Pool.QueryRow(ctx, `SELECT user_id FROM config.terminal_sessions WHERE id=$1`, id).Scan(&ownerID)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return "", false, nil
		}
		return "", false, err
	}
	return ownerID, true, nil
}

// handleWS upgrades an authenticated session owner to a WebSocket and bridges
// JSON text frames to the agent tunnel. Admins cannot attach to another user's
// terminal; they use the kill switch instead.
func (svc *Service) handleWS(w http.ResponseWriter, r *http.Request) {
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
	as := svc.getActive(id)
	if as == nil {
		ownerID, found, err := svc.lookupSessionOwner(r.Context(), id)
		if err != nil {
			svc.logError("terminal websocket lookup failed", "session_id", id, "error", err)
			api.WriteError(w, r, http.StatusInternalServerError, "internal_error", "终端会话查询失败")
			return
		}
		if !found {
			api.WriteError(w, r, http.StatusNotFound, "not_found", "终端会话不存在")
			return
		}
		if ownerID != p.UserID {
			api.WriteError(w, r, http.StatusForbidden, "auth.forbidden", "无权连接该终端会话")
			return
		}
		api.WriteError(w, r, http.StatusConflict, "session_not_active", "终端会话已结束")
		return
	}
	if as.userID != p.UserID {
		api.WriteError(w, r, http.StatusForbidden, "auth.forbidden", "仅会话创建者可以连接该终端")
		return
	}
	if !originAllowed(r.Header.Get("Origin"), r.Host) {
		api.WriteError(w, r, http.StatusForbidden, "origin_forbidden", "WebSocket 来源校验失败")
		return
	}
	as.mu.Lock()
	ended := as.finalized
	as.mu.Unlock()
	if ended {
		api.WriteError(w, r, http.StatusConflict, "session_not_active", "终端会话已结束")
		return
	}
	if s.Proxy == nil || !s.Proxy.Online(as.hostID) {
		svc.finalize(as, finalizeTrigger{reason: "agent_offline", err: "agent_offline"})
		api.WriteError(w, r, http.StatusConflict, "host_offline", "目标主机 Agent 当前不在线")
		return
	}

	conn, err := wsUpgrader.Upgrade(w, r, nil)
	if err != nil {
		// Upgrade already wrote an HTTP error response when possible.
		svc.logWarn("terminal websocket upgrade failed", "session_id", id, "error", err)
		return
	}
	sink := &wsSink{conn: conn}
	attached, aerr := as.attachWS(sink)
	if !attached {
		_ = sink.writeFrame(encodeErrorFrame("session_not_active"))
		_ = sink.writeFrame(encodeClosedFrame(""))
		sink.close()
		return
	}
	if aerr != nil {
		svc.finalize(as, finalizeTrigger{reason: "ws_write_failed", err: "client_disconnected"})
		return
	}
	svc.wsReadLoop(as, sink)
}

func (svc *Service) wsReadLoop(as *activeSession, sink *wsSink) {
	conn := sink.conn
	conn.SetReadLimit(wsReadLimit)
	trig := finalizeTrigger{reason: "client_closed"}

loop:
	for {
		_ = conn.SetReadDeadline(time.Now().Add(idleTimeout))
		mt, raw, err := conn.ReadMessage()
		if err != nil {
			var ne net.Error
			switch {
			case errors.As(err, &ne) && ne.Timeout():
				trig = finalizeTrigger{reason: "idle_timeout", err: "idle_timeout"}
			case websocket.IsCloseError(err, websocket.CloseNormalClosure, websocket.CloseGoingAway, websocket.CloseNoStatusReceived):
				trig = finalizeTrigger{reason: "client_closed"}
			case errors.Is(err, io.EOF):
				trig = finalizeTrigger{reason: "client_closed"}
			default:
				trig = finalizeTrigger{reason: "client_closed"}
			}
			break loop
		}
		as.touchClient()
		if mt != websocket.TextMessage {
			if werr := as.sendToClient(encodeErrorFrame("binary_not_supported")); werr != nil {
				trig = finalizeTrigger{reason: "ws_write_failed", err: "client_disconnected"}
				break loop
			}
			continue
		}
		msg, perr := parseClientMessage(raw)
		if perr != nil {
			if werr := as.sendToClient(encodeErrorFrame("invalid_message")); werr != nil {
				trig = finalizeTrigger{reason: "ws_write_failed", err: "client_disconnected"}
				break loop
			}
			continue
		}
		switch msg.Type {
		case "input":
			if msg.Data == "" {
				continue
			}
			as.rec.Record(time.Now(), "in", []byte(msg.Data))
			as.addIOBytes(len(msg.Data))
			serr := svc.sendToAgent(as, &agentv1.ServerMessage{
				Payload: &agentv1.ServerMessage_TerminalData{TerminalData: &agentv1.TerminalData{
					TerminalId: as.id, Data: []byte(msg.Data),
				}},
			})
			if serr != nil {
				reason := "agent_unavailable"
				if errors.Is(serr, agentproxy.ErrHostOffline) {
					reason = "agent_offline"
				}
				_ = as.sendToClient(encodeErrorFrame(reason))
				trig = finalizeTrigger{reason: reason, err: reason}
				break loop
			}
		case "resize":
			if !validResize(msg.Cols, msg.Rows) {
				if werr := as.sendToClient(encodeErrorFrame("invalid_resize")); werr != nil {
					trig = finalizeTrigger{reason: "ws_write_failed", err: "client_disconnected"}
					break loop
				}
				continue
			}
			as.setSize(msg.Cols, msg.Rows)
			serr := svc.sendToAgent(as, &agentv1.ServerMessage{
				Payload: &agentv1.ServerMessage_TerminalResize{TerminalResize: &agentv1.TerminalResize{
					TerminalId: as.id, Cols: int32(msg.Cols), Rows: int32(msg.Rows),
				}},
			})
			if serr != nil {
				reason := "agent_unavailable"
				if errors.Is(serr, agentproxy.ErrHostOffline) {
					reason = "agent_offline"
				}
				trig = finalizeTrigger{reason: reason, err: reason}
				break loop
			}
		case "ping":
			if werr := as.sendToClient(encodePongFrame()); werr != nil {
				trig = finalizeTrigger{reason: "ws_write_failed", err: "client_disconnected"}
				break loop
			}
		case "close":
			_ = as.sendToClient(encodeClosedFrame(""))
			trig = finalizeTrigger{reason: "client_closed"}
			break loop
		default:
			if werr := as.sendToClient(encodeErrorFrame("unknown_message_type")); werr != nil {
				trig = finalizeTrigger{reason: "ws_write_failed", err: "client_disconnected"}
				break loop
			}
		}
	}
	svc.finalize(as, trig)
}
