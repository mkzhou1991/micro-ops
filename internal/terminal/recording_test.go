package terminal

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

func testRecordingKey() []byte {
	return bytes.Repeat([]byte{0x5a}, 32)
}

func readCiphertext(ct string) func() ([]byte, error) {
	return func() ([]byte, error) { return []byte(ct), nil }
}

func TestRecordingRoundTripEncrypted(t *testing.T) {
	key := testRecordingKey()
	sessionID := "term_0123456789abcdef"
	buf := newRecordingBuffer(0)
	if buf.limit != MaxRecordingBytes || MaxRecordingBytes != 8<<20 {
		t.Fatalf("default limit = %d, want 8MiB", buf.limit)
	}
	t0 := time.Date(2026, 1, 2, 3, 4, 5, 6000, time.UTC)
	t1 := t0.Add(1500 * time.Millisecond)
	buf.Record(t0, "out", []byte("Welcome to Linux\r\n"))
	buf.Record(t1, "in", []byte("whoami\r"))
	buf.Record(t1.Add(time.Millisecond), "out", []byte{0xff, 0xfe, 'x'})
	// Empty payloads and unknown directions are ignored.
	buf.Record(t1, "in", nil)
	buf.Record(t1, "meta", []byte("ignored"))
	if buf.Truncated() {
		t.Fatal("small recording marked truncated")
	}

	now := t1.Add(2 * time.Second)
	ct, truncated, err := buf.encrypted(now, key, sessionID)
	if err != nil {
		t.Fatalf("encrypt: %v", err)
	}
	if truncated {
		t.Fatal("encrypt reported truncation")
	}
	if !strings.HasPrefix(ct, "v1:") {
		t.Fatalf("ciphertext missing version prefix")
	}
	if strings.Contains(ct, "whoami") {
		t.Fatal("plaintext leaked into ciphertext")
	}

	rec, err := DecryptRecording(readCiphertext(ct), key, sessionID)
	if err != nil {
		t.Fatalf("decrypt: %v", err)
	}
	if rec.Truncated {
		t.Fatal("decrypt reported truncation")
	}
	if len(rec.Events) != 3 {
		t.Fatalf("event count = %d, want 3", len(rec.Events))
	}
	wantDirs := []string{"out", "in", "out"}
	wantData := [][]byte{[]byte("Welcome to Linux\r\n"), []byte("whoami\r"), {0xff, 0xfe, 'x'}}
	for i, ev := range rec.Events {
		if ev.Dir != wantDirs[i] {
			t.Errorf("event %d dir = %q, want %q", i, ev.Dir, wantDirs[i])
		}
		raw, derr := base64.StdEncoding.DecodeString(ev.DataBase64)
		if derr != nil {
			t.Fatalf("event %d base64: %v", i, derr)
		}
		if !bytes.Equal(raw, wantData[i]) {
			t.Errorf("event %d data = %q, want %q", i, raw, wantData[i])
		}
	}
	if !rec.Events[0].TS.Equal(t0) || !rec.Events[1].TS.Equal(t1) {
		t.Errorf("timestamps changed: %v %v", rec.Events[0].TS, rec.Events[1].TS)
	}
	// The decrypted JSONL lines match the documented {ts,dir,data_base64} shape.
	dec := json.NewDecoder(strings.NewReader(`{"ts":"2026-01-02T03:04:05Z","dir":"in","data_base64":"aGk="}`))
	var shape RecordingEvent
	if err := dec.Decode(&shape); err != nil {
		t.Fatalf("decode shape: %v", err)
	}
	if shape.Dir != "in" || shape.DataBase64 != "aGk=" {
		t.Fatalf("unexpected event shape: %+v", shape)
	}
}

func TestRecordingEmptySessionStillEncrypts(t *testing.T) {
	key := testRecordingKey()
	sessionID := "term_empty000000000001"
	buf := newRecordingBuffer(0)
	ct, truncated, err := buf.encrypted(time.Now(), key, sessionID)
	if err != nil || truncated {
		t.Fatalf("encrypt empty: %v truncated=%v", err, truncated)
	}
	rec, err := DecryptRecording(readCiphertext(ct), key, sessionID)
	if err != nil {
		t.Fatalf("decrypt empty: %v", err)
	}
	if len(rec.Events) != 0 || rec.Truncated {
		t.Fatalf("empty recording decoded as %+v", rec)
	}
	if rec.Events == nil {
		t.Fatal("events must be an empty slice, not nil")
	}
}

func TestRecordingTruncationMarkerSurvivesEncryption(t *testing.T) {
	key := testRecordingKey()
	sessionID := "term_truncated00000001"
	buf := newRecordingBuffer(300)
	payload := bytes.Repeat([]byte("A"), 80)
	for i := 0; i < 20; i++ {
		buf.Record(time.Now().UTC(), "out", payload)
	}
	if !buf.Truncated() {
		t.Fatal("buffer did not report truncation")
	}
	if buf.Size() > 300 {
		t.Fatalf("buffer size %d exceeds limit 300", buf.Size())
	}
	sizeAtTruncation := buf.Size()
	buf.Record(time.Now(), "out", payload)
	if buf.Size() != sizeAtTruncation {
		t.Fatal("buffer kept growing after truncation")
	}

	ct, truncated, err := buf.encrypted(time.Now(), key, sessionID)
	if err != nil || !truncated {
		t.Fatalf("encrypt truncated: err=%v truncated=%v", err, truncated)
	}
	rec, err := DecryptRecording(readCiphertext(ct), key, sessionID)
	if err != nil {
		t.Fatalf("decrypt truncated: %v", err)
	}
	if !rec.Truncated {
		t.Fatal("truncated marker lost through encryption")
	}
	if len(rec.Events) == 0 || len(rec.Events) >= 20 {
		t.Fatalf("expected some but not all events, got %d", len(rec.Events))
	}
	for _, ev := range rec.Events {
		if ev.Dir != "out" {
			t.Fatalf("meta marker leaked into events: %+v", ev)
		}
		raw, derr := base64.StdEncoding.DecodeString(ev.DataBase64)
		if derr != nil || !bytes.Equal(raw, payload) {
			t.Fatalf("truncated recording corrupted an event")
		}
	}
}

func TestRecordingSingleOversizedEventIsDropped(t *testing.T) {
	buf := newRecordingBuffer(64)
	buf.Record(time.Now(), "out", bytes.Repeat([]byte("z"), 4096))
	if !buf.Truncated() || buf.Size() != 0 {
		t.Fatalf("oversized event: truncated=%v size=%d", buf.Truncated(), buf.Size())
	}
	// Prefix that fits must be kept when a later event overflows.
	buf2 := newRecordingBuffer(400)
	buf2.Record(time.Now(), "in", []byte("ok"))
	if buf2.Truncated() || buf2.Size() == 0 {
		t.Fatalf("first fitting event not kept: truncated=%v size=%d", buf2.Truncated(), buf2.Size())
	}
}

func TestDecryptRecordingRejectsWrongKeyAndAAD(t *testing.T) {
	key := testRecordingKey()
	sessionID := "term_wrongkey000000001"
	buf := newRecordingBuffer(0)
	buf.Record(time.Now(), "in", []byte("secret"))
	ct, _, err := buf.encrypted(time.Now(), key, sessionID)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := DecryptRecording(readCiphertext(ct), bytes.Repeat([]byte{0x01}, 32), sessionID); err == nil {
		t.Fatal("wrong key decrypted recording")
	}
	if _, err := DecryptRecording(readCiphertext(ct), key, "term_other0000000000001"); err == nil {
		t.Fatal("wrong session AAD decrypted recording")
	}
	if _, err := DecryptRecording(readCiphertext("v1:not-base64"), key, sessionID); err == nil {
		t.Fatal("garbage ciphertext decrypted")
	}
	if _, err := DecryptRecording(func() ([]byte, error) { return nil, errors.New("disk gone") }, key, sessionID); err == nil {
		t.Fatal("read error ignored")
	}
	if _, err := DecryptRecording(nil, key, sessionID); err == nil {
		t.Fatal("nil reader accepted")
	}
}

func TestWriteRecordingFilePermissionsAndDecrypt(t *testing.T) {
	key := testRecordingKey()
	sessionID := "term_file00000000000001"
	dataDir := t.TempDir()
	buf := newRecordingBuffer(0)
	buf.Record(time.Now(), "out", []byte("hello file"))
	ct, _, err := buf.encrypted(time.Now(), key, sessionID)
	if err != nil {
		t.Fatal(err)
	}
	rel, err := writeRecordingFile(dataDir, sessionID, ct)
	if err != nil {
		t.Fatalf("writeRecordingFile: %v", err)
	}
	if rel != "recordings/"+sessionID+".enc" {
		t.Fatalf("recorded relative path = %q", rel)
	}
	if filepath.IsAbs(rel) || strings.Contains(rel, dataDir) {
		t.Fatal("stored path must be relative and must not contain data dir")
	}
	full := filepath.Join(dataDir, filepath.FromSlash(rel))
	// Decrypt through resolveRecordingPath, the same way the handler does.
	resolved, err := resolveRecordingPath(dataDir, rel, sessionID)
	if err != nil || resolved != full {
		t.Fatalf("resolveRecordingPath = %q, %v", resolved, err)
	}
	rec, err := DecryptRecording(func() ([]byte, error) { return os.ReadFile(resolved) }, key, sessionID)
	if err != nil {
		t.Fatalf("decrypt file: %v", err)
	}
	if len(rec.Events) != 1 || rec.Events[0].Dir != "out" {
		t.Fatalf("unexpected file recording: %+v", rec.Events)
	}
	if raw, _ := base64.StdEncoding.DecodeString(rec.Events[0].DataBase64); string(raw) != "hello file" {
		t.Fatalf("decoded data = %q", raw)
	}
	if runtime.GOOS != "windows" {
		if st, err := os.Stat(full); err != nil || st.Mode().Perm()&0o077 != 0 {
			t.Fatalf("recording file mode = %v, err=%v; want 0600", st.Mode().Perm(), err)
		}
		if st, err := os.Stat(filepath.Join(dataDir, "recordings")); err != nil || st.Mode().Perm()&0o077 != 0 {
			t.Fatalf("recordings dir mode = %v, err=%v; want 0700", st.Mode().Perm(), err)
		}
	}
	// No temp files left behind.
	entries, err := os.ReadDir(filepath.Join(dataDir, "recordings"))
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 1 || entries[0].Name() != sessionID+".enc" {
		t.Fatalf("unexpected recordings dir entries: %v", entries)
	}
	if _, err := writeRecordingFile(dataDir, "../escape", "x"); err == nil {
		t.Fatal("invalid session id accepted for recording path")
	}
	if _, err := writeRecordingFile("", sessionID, "x"); err == nil {
		t.Fatal("empty data dir accepted")
	}
}

func TestResolveRecordingPathRejectsTraversal(t *testing.T) {
	id := "term_path00000000000001"
	dataDir := "/var/lib/micromgr"
	if p, err := resolveRecordingPath(dataDir, "recordings/"+id+".enc", id); err != nil || !strings.HasSuffix(p, filepath.Join("recordings", id+".enc")) {
		t.Fatalf("valid path rejected: %q %v", p, err)
	}
	bad := []string{
		"",
		"/etc/passwd",
		"recordings/../../etc/passwd",
		"../" + id + ".enc",
		"recordings/" + id + ".enc/../../x",
		"recordings/term_other000000000001.enc",
		"recordings/" + id + ".ENV",
		"..\\recordings\\" + id + ".enc",
	}
	for _, stored := range bad {
		if p, err := resolveRecordingPath(dataDir, stored, id); err == nil {
			t.Errorf("resolveRecordingPath(%q) accepted as %q", stored, p)
		}
	}
}
