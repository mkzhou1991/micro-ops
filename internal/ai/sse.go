package ai

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
	"sync"
	"time"
)

const heartbeatInterval = 15 * time.Second

// encodeSSE renders one Server-Sent Event using the wire format shared with
// the browser: "event: <name>\ndata: <json>\n\n".
func encodeSSE(event string, payload any) ([]byte, error) {
	if event == "" || strings.ContainsAny(event, "\r\n:") {
		return nil, errors.New("invalid SSE event name")
	}
	data, err := json.Marshal(payload)
	if err != nil {
		return nil, err
	}
	var buf bytes.Buffer
	buf.WriteString("event: ")
	buf.WriteString(event)
	buf.WriteString("\ndata: ")
	buf.Write(data)
	buf.WriteString("\n\n")
	return buf.Bytes(), nil
}

// SSEEvent is one decoded SSE frame (used by tests and offline evals).
type SSEEvent struct {
	Event string
	Data  string
}

// decodeSSE parses encoded SSE frames, ignoring comment heartbeats. It is a
// small strict parser for our own event stream.
func decodeSSE(raw []byte) ([]SSEEvent, error) {
	var out []SSEEvent
	sc := bufio.NewScanner(bytes.NewReader(raw))
	sc.Buffer(make([]byte, 0, 64*1024), 4*1024*1024)
	var event string
	var dataLines []string
	flush := func() {
		if event == "" && len(dataLines) == 0 {
			return
		}
		ev := event
		if ev == "" {
			ev = "message"
		}
		out = append(out, SSEEvent{Event: ev, Data: strings.Join(dataLines, "\n")})
		event = ""
		dataLines = nil
	}
	for sc.Scan() {
		line := strings.TrimSuffix(sc.Text(), "\r")
		if line == "" {
			flush()
			continue
		}
		if strings.HasPrefix(line, ":") {
			continue
		}
		if strings.HasPrefix(line, "event:") {
			event = strings.TrimSpace(strings.TrimPrefix(line, "event:"))
			continue
		}
		if strings.HasPrefix(line, "data:") {
			v := strings.TrimPrefix(line, "data:")
			v = strings.TrimPrefix(v, " ")
			dataLines = append(dataLines, v)
		}
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	flush()
	return out, nil
}

type sseWriter struct {
	mu      sync.Mutex
	w       http.ResponseWriter
	flusher http.Flusher
	cancel  context.CancelFunc
	broken  bool
	last    time.Time
}

func newSSEWriter(w http.ResponseWriter, cancel context.CancelFunc) *sseWriter {
	flusher, _ := w.(http.Flusher)
	return &sseWriter{w: w, flusher: flusher, cancel: cancel, last: time.Now()}
}

func (s *sseWriter) emit(event string, payload any) error {
	frame, err := encodeSSE(event, payload)
	if err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.broken {
		return context.Canceled
	}
	if _, err := s.w.Write(frame); err != nil {
		s.broken = true
		if s.cancel != nil {
			s.cancel()
		}
		return err
	}
	if s.flusher != nil {
		s.flusher.Flush()
	}
	s.last = time.Now()
	return nil
}

// beat writes a comment heartbeat only when the stream has been idle for about
// one heartbeat interval (i.e. while waiting on a model or a tool).
func (s *sseWriter) beat() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.broken {
		return context.Canceled
	}
	if time.Since(s.last) < heartbeatInterval-2*time.Second {
		return nil
	}
	if _, err := s.w.Write([]byte(": heartbeat\n\n")); err != nil {
		s.broken = true
		if s.cancel != nil {
			s.cancel()
		}
		return err
	}
	if s.flusher != nil {
		s.flusher.Flush()
	}
	s.last = time.Now()
	return nil
}

// startHeartbeat runs the comment heartbeat until the returned stop is called.
// stop waits for the goroutine to exit so handlers never leak it.
func (s *sseWriter) startHeartbeat(ctx context.Context) func() {
	done := make(chan struct{})
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		ticker := time.NewTicker(heartbeatInterval)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-done:
				return
			case <-ticker.C:
				if err := s.beat(); err != nil {
					return
				}
			}
		}
	}()
	var once sync.Once
	return func() {
		once.Do(func() {
			close(done)
			wg.Wait()
		})
	}
}

// writeSSEJSON writes one event frame to an arbitrary writer (used by tests).
func writeSSEJSON(w io.Writer, event string, payload any) error {
	frame, err := encodeSSE(event, payload)
	if err != nil {
		return err
	}
	_, err = w.Write(frame)
	return err
}
