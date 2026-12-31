package terminal

import (
	"bufio"
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/mkzhou1991/micro-ops/internal/secure"
)

// MaxRecordingBytes bounds the JSONL transcript kept in memory per session.
// Once an event would exceed the limit the buffer stops appending and records
// a truncation marker that survives encryption.
const MaxRecordingBytes = 8 << 20

func recordingAAD(sessionID string) string {
	return "config.terminal_sessions.recording:" + sessionID
}

// RecordingEvent is one JSONL line of a session recording.
type RecordingEvent struct {
	TS         time.Time `json:"ts"`
	Dir        string    `json:"dir"`
	DataBase64 string    `json:"data_base64"`
	Truncated  bool      `json:"truncated,omitempty"`
}

// Recording is the decrypted view of a session transcript.
type Recording struct {
	Events    []RecordingEvent `json:"events"`
	Truncated bool             `json:"truncated"`
}

// RecordingBuffer accumulates input/output events as JSONL in memory. All
// methods are safe for concurrent use.
type RecordingBuffer struct {
	mu        sync.Mutex
	buf       bytes.Buffer
	limit     int
	truncated bool
}

func newRecordingBuffer(limit int) *RecordingBuffer {
	if limit <= 0 {
		limit = MaxRecordingBytes
	}
	return &RecordingBuffer{limit: limit}
}

// Record appends one event. Empty payloads and unknown directions are ignored.
// When the next JSONL line would exceed the buffer limit, the buffer is marked
// truncated and the event (and all following events) are dropped.
func (r *RecordingBuffer) Record(ts time.Time, dir string, data []byte) {
	if r == nil || len(data) == 0 {
		return
	}
	if dir != "in" && dir != "out" {
		return
	}
	ev := RecordingEvent{TS: ts.UTC(), Dir: dir, DataBase64: base64.StdEncoding.EncodeToString(data)}
	line, err := json.Marshal(ev)
	if err != nil {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.truncated {
		return
	}
	if r.buf.Len()+len(line)+1 > r.limit {
		r.truncated = true
		return
	}
	r.buf.Write(line)
	r.buf.WriteByte('\n')
}

// Truncated reports whether events were dropped due to the size limit.
func (r *RecordingBuffer) Truncated() bool {
	if r == nil {
		return false
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.truncated
}

// Size returns the number of JSONL bytes currently buffered.
func (r *RecordingBuffer) Size() int {
	if r == nil {
		return 0
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.buf.Len()
}

// snapshot returns the JSONL transcript. If events were dropped, a trailing
// meta line carrying truncated=true is appended so the marker survives
// encryption and decryption.
func (r *RecordingBuffer) snapshot(now time.Time) ([]byte, bool) {
	if r == nil {
		return nil, false
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	out := make([]byte, 0, r.buf.Len()+80)
	out = append(out, r.buf.Bytes()...)
	if !r.truncated {
		return out, false
	}
	marker, _ := json.Marshal(RecordingEvent{TS: now.UTC(), Dir: "meta", Truncated: true})
	out = append(out, marker...)
	out = append(out, '\n')
	return out, true
}

// encrypted serializes and encrypts the transcript with the master key and
// the session-specific AAD required by the database schema.
func (r *RecordingBuffer) encrypted(now time.Time, key []byte, sessionID string) (ciphertext string, truncated bool, err error) {
	plain, truncated := r.snapshot(now)
	ct, err := secure.Encrypt(key, plain, recordingAAD(sessionID))
	if err != nil {
		return "", truncated, err
	}
	return ct, truncated, nil
}

// DecryptRecording reads ciphertext through readFile, decrypts it and parses
// the JSONL transcript. It is used by the download endpoint and by tests.
func DecryptRecording(readFile func() ([]byte, error), key []byte, sessionID string) (Recording, error) {
	if readFile == nil {
		return Recording{}, errors.New("readFile is required")
	}
	raw, err := readFile()
	if err != nil {
		return Recording{}, err
	}
	plain, err := secure.Decrypt(key, strings.TrimSpace(string(raw)), recordingAAD(sessionID))
	if err != nil {
		return Recording{}, err
	}
	return parseRecording(plain)
}

func parseRecording(plain []byte) (Recording, error) {
	rec := Recording{Events: []RecordingEvent{}}
	br := bufio.NewReader(bytes.NewReader(plain))
	for {
		line, err := br.ReadBytes('\n')
		trimmed := bytes.TrimSpace(line)
		if len(trimmed) > 0 {
			var ev RecordingEvent
			if jerr := json.Unmarshal(trimmed, &ev); jerr != nil {
				return Recording{}, errors.New("corrupt recording")
			}
			if ev.Dir == "meta" {
				if ev.Truncated {
					rec.Truncated = true
				}
			} else {
				if _, derr := base64.StdEncoding.DecodeString(ev.DataBase64); derr != nil {
					return Recording{}, errors.New("corrupt recording")
				}
				rec.Events = append(rec.Events, ev)
			}
		}
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return Recording{}, err
		}
	}
	return rec, nil
}

// writeRecordingFile encrypts-at-rest ciphertext into <dataDir>/recordings and
// returns the relative path stored in the database. Directories are 0700 and
// files 0600; the write is atomic via a same-directory temp file + rename.
func writeRecordingFile(dataDir, sessionID, ciphertext string) (string, error) {
	if strings.TrimSpace(dataDir) == "" {
		return "", errors.New("data dir not configured")
	}
	if !terminalSessionIDRE.MatchString(sessionID) {
		return "", errors.New("invalid session id")
	}
	dir := filepath.Join(dataDir, "recordings")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", err
	}
	_ = os.Chmod(dir, 0o700)
	final := filepath.Join(dir, sessionID+".enc")
	tmp, err := os.CreateTemp(dir, sessionID+".*.tmp")
	if err != nil {
		return "", err
	}
	tmpName := tmp.Name()
	cleanup := func() { _ = os.Remove(tmpName) }
	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		cleanup()
		return "", err
	}
	if _, err := tmp.WriteString(ciphertext); err != nil {
		_ = tmp.Close()
		cleanup()
		return "", err
	}
	if err := tmp.Close(); err != nil {
		cleanup()
		return "", err
	}
	if err := os.Rename(tmpName, final); err != nil {
		cleanup()
		return "", err
	}
	return "recordings/" + sessionID + ".enc", nil
}

// resolveRecordingPath validates a stored recording_path and joins it under
// the data dir. Only relative paths whose basename is <sessionID>.enc are
// accepted, so a corrupted DB value can never escape the recordings dir.
func resolveRecordingPath(dataDir, stored, sessionID string) (string, error) {
	if stored == "" {
		return "", errors.New("recording unavailable")
	}
	if filepath.IsAbs(stored) || strings.HasPrefix(stored, "/") || strings.HasPrefix(stored, "\\") {
		return "", errors.New("invalid recording path")
	}
	clean := filepath.Clean(stored)
	if clean == "." || clean == ".." || strings.HasPrefix(clean, ".."+string(filepath.Separator)) {
		return "", errors.New("invalid recording path")
	}
	if filepath.Base(clean) != sessionID+".enc" {
		return "", errors.New("invalid recording path")
	}
	return filepath.Join(dataDir, clean), nil
}
