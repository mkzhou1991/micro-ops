package backup

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestSanitizeMessage(t *testing.T) {
	raw := "failed: postgres://micromgr:s3cr3t-pass@db.internal:5432/micromgr?sslmode=disable " +
		"password=topsecret-token\nPGPASSWORD=env-secret http://user:vmsecret@vm:8428/path"
	got := SanitizeMessage(raw, "another-secret-value")
	for _, secret := range []string{"s3cr3t-pass", "topsecret-token", "env-secret", "vmsecret", "another-secret-value"} {
		if strings.Contains(got, secret) {
			t.Fatalf("SanitizeMessage leaked %q in %q", secret, got)
		}
	}
	if strings.ContainsAny(got, "\r\n\t") {
		t.Fatalf("SanitizeMessage kept control characters: %q", got)
	}
	if !strings.Contains(got, "***") {
		t.Fatalf("SanitizeMessage did not redact: %q", got)
	}

	known := SanitizeMessage("failure includes super-secret-value here", "super-secret-value")
	if strings.Contains(known, "super-secret-value") || !strings.Contains(known, "***") {
		t.Fatalf("known secret not redacted: %q", known)
	}
	encodedSecret := "p@ss word"
	encoded := SanitizeMessage("token "+url.QueryEscape(encodedSecret)+" rejected", encodedSecret)
	if strings.Contains(encoded, url.QueryEscape(encodedSecret)) {
		t.Fatalf("URL-encoded secret not redacted: %q", encoded)
	}

	long := SanitizeMessage(strings.Repeat("x", 1000))
	if runes := []rune(long); len(runes) > 401 || !strings.HasSuffix(long, "…") {
		t.Fatalf("long message not truncated safely: len=%d", len(runes))
	}
	if SanitizeMessage("   ") != "" {
		t.Fatal("blank message should stay empty")
	}
}

func TestReplaceDatabaseURLAndPasswordHelpers(t *testing.T) {
	raw := "postgres://micromgr:p%40ss%3Aword@db.internal:5433/micromgr?sslmode=require&connect_timeout=5"
	if pw := databasePassword(raw); pw != "p@ss:word" {
		t.Fatalf("databasePassword = %q", pw)
	}
	replaced, err := replaceDatabaseURL(raw, "postgres")
	if err != nil {
		t.Fatalf("replaceDatabaseURL: %v", err)
	}
	u, err := url.Parse(replaced)
	if err != nil {
		t.Fatalf("parse replaced URL: %v", err)
	}
	if u.Scheme != "postgres" || u.Path != "/postgres" || u.Host != "db.internal:5433" {
		t.Fatalf("unexpected replaced URL: %s", replaced)
	}
	pw, ok := u.User.Password()
	if !ok || u.User.Username() != "micromgr" || pw != "p@ss:word" {
		t.Fatalf("credentials lost in replaced URL: %s", replaced)
	}
	q := u.Query()
	if q.Get("sslmode") != "require" || q.Get("connect_timeout") != "5" {
		t.Fatalf("query parameters lost: %v", q)
	}
	display := databaseDisplay(raw)
	if !strings.Contains(display, "db.internal:5433/micromgr") {
		t.Fatalf("databaseDisplay = %q", display)
	}
	if strings.Contains(display, "p@ss") || strings.Contains(display, "micromgr:p") {
		t.Fatalf("databaseDisplay leaked credentials: %q", display)
	}

	dsn := "host=127.0.0.1 port=5432 user=micromgr password=kw-secret dbname=micromgr sslmode=disable"
	kwURL, err := replaceDatabaseURL(dsn, "postgres")
	if err != nil {
		t.Fatalf("replaceDatabaseURL keyword DSN: %v", err)
	}
	ku, err := url.Parse(kwURL)
	if err != nil {
		t.Fatalf("parse keyword DSN URL: %v", err)
	}
	if ku.Path != "/postgres" || ku.Host != "127.0.0.1:5432" {
		t.Fatalf("unexpected keyword DSN URL: %s", kwURL)
	}
	kpw, _ := ku.User.Password()
	if ku.User.Username() != "micromgr" || kpw != "kw-secret" || ku.Query().Get("sslmode") != "disable" {
		t.Fatalf("unexpected keyword DSN credentials/options: %s", kwURL)
	}
	if _, err := replaceDatabaseURL("not a valid dsn at all", "postgres"); err == nil {
		t.Fatal("invalid DSN accepted")
	}
}

func TestResolveToolUnavailableAndOverride(t *testing.T) {
	t.Setenv("MICROMGR_PG_DUMP", "microops-definitely-missing-pg_dump-binary")
	if _, err := resolveTool("MICROMGR_PG_DUMP", "pg_dump"); err == nil {
		t.Fatal("missing pg_dump override resolved")
	} else {
		var toolErr *ToolUnavailableError
		if !errors.As(err, &toolErr) || toolErr.Code() != "pg_dump_unavailable" {
			t.Fatalf("pg_dump error = %v", err)
		}
	}
	t.Setenv("MICROMGR_PG_RESTORE", "microops-definitely-missing-pg_restore-binary")
	if _, err := resolveTool("MICROMGR_PG_RESTORE", "pg_restore"); err == nil {
		t.Fatal("missing pg_restore override resolved")
	} else {
		var toolErr *ToolUnavailableError
		if !errors.As(err, &toolErr) || toolErr.Code() != "pg_restore_unavailable" {
			t.Fatalf("pg_restore error = %v", err)
		}
	}
	exe, err := os.Executable()
	if err != nil {
		t.Skipf("os.Executable unavailable: %v", err)
	}
	t.Setenv("MICROMGR_PG_DUMP", exe)
	bin, err := resolveTool("MICROMGR_PG_DUMP", "pg_dump")
	if err != nil {
		t.Fatalf("resolveTool(existing executable) = %v", err)
	}
	if bin == "" {
		t.Fatal("resolveTool returned empty path")
	}
	// Default lookup in an empty PATH fails without an external dependency.
	t.Setenv("MICROMGR_PG_DUMP", "")
	t.Setenv("PATH", t.TempDir())
	if _, err := resolveTool("MICROMGR_PG_DUMP", "pg_dump"); err == nil {
		t.Fatal("resolveTool found pg_dump in an empty PATH")
	}
}

func TestRandomTempDBName(t *testing.T) {
	seen := make(map[string]bool)
	for i := 0; i < 64; i++ {
		name, err := randomTempDBName()
		if err != nil {
			t.Fatalf("randomTempDBName: %v", err)
		}
		if !tempDBNameRE.MatchString(name) {
			t.Fatalf("name %q does not match temp database pattern", name)
		}
		if len(name) != len(tempDBPrefix)+tempDBLen {
			t.Fatalf("name %q has unexpected length %d", name, len(name))
		}
		if seen[name] {
			t.Fatalf("duplicate temp database name %q", name)
		}
		seen[name] = true
	}
	for _, bad := range []string{
		"micromgr_restore_ABC123", "micromgr_restore_short", "micromgr_restore_abcdefghijklm",
		"micromgr_restore_abcd;drop table", "users", tempDBPrefix + "abcd_efghijk",
	} {
		if tempDBNameRE.MatchString(bad) {
			t.Fatalf("temp database pattern accepted unsafe name %q", bad)
		}
	}
}

func TestDecodeMasterKey(t *testing.T) {
	key := bytes.Repeat([]byte{0x2a}, 32)
	raw := []byte(base64.StdEncoding.EncodeToString(key) + "\n")
	got, err := decodeMasterKey(raw)
	if err != nil {
		t.Fatalf("decodeMasterKey: %v", err)
	}
	if !bytes.Equal(got, key) {
		t.Fatal("decoded master key differs")
	}
	for _, bad := range [][]byte{
		nil,
		[]byte("   \n"),
		[]byte("not base64 !!!"),
		[]byte(base64.StdEncoding.EncodeToString([]byte("too-short"))),
		[]byte(base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{1}, 33))),
	} {
		if _, err := decodeMasterKey(bad); err == nil {
			t.Fatalf("decodeMasterKey accepted invalid input %q", string(bad))
		}
	}
}

func TestExportVMNativeStreamsAndIgnoresProxy(t *testing.T) {
	payload := []byte("native-vm-export-payload-\x00\x01\x02")
	queryCh := make(chan url.Values, 1)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet || r.URL.Path != "/api/v1/export/native" {
			http.Error(w, "unexpected request", http.StatusNotFound)
			return
		}
		queryCh <- r.URL.Query()
		w.Header().Set("Content-Type", "application/octet-stream")
		_, _ = w.Write(payload)
	}))
	defer srv.Close()
	t.Setenv("HTTP_PROXY", "http://127.0.0.1:1")
	t.Setenv("HTTPS_PROXY", "http://127.0.0.1:1")
	t.Setenv("NO_PROXY", "")

	dest := filepath.Join(t.TempDir(), "export.native")
	n, err := exportVMNative(context.Background(), srv.URL, dest)
	if err != nil {
		t.Fatalf("exportVMNative: %v", err)
	}
	if n != int64(len(payload)) {
		t.Fatalf("exportVMNative bytes = %d, want %d", n, len(payload))
	}
	got, err := os.ReadFile(dest)
	if err != nil {
		t.Fatalf("read export: %v", err)
	}
	if !bytes.Equal(got, payload) {
		t.Fatal("exported bytes differ from VictoriaMetrics response")
	}
	q := <-queryCh
	if q.Get("match[]") != `{__name__!=""}` || q.Get("start") != "0" {
		t.Fatalf("unexpected export query: %v", q)
	}

	failSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "backend overloaded", http.StatusServiceUnavailable)
	}))
	defer failSrv.Close()
	failDest := filepath.Join(t.TempDir(), "export.native")
	_, err = exportVMNative(context.Background(), failSrv.URL, failDest)
	var vmErr *VMUnavailableError
	if !errors.As(err, &vmErr) {
		t.Fatalf("exportVMNative(503) error = %v, want VMUnavailableError", err)
	}
	if _, statErr := os.Stat(failDest); !os.IsNotExist(statErr) {
		t.Fatal("failed export left a destination file")
	}
	if _, err := exportVMNative(context.Background(), "", failDest); !errors.As(err, &vmErr) {
		t.Fatalf("exportVMNative(empty URL) error = %v", err)
	}
}

func TestImportVMNative(t *testing.T) {
	payload := []byte("native-vm-import-payload")
	bodyCh := make(chan []byte, 1)
	var gotPath, gotMethod, gotContentType string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		gotPath, gotMethod, gotContentType = r.URL.Path, r.Method, r.Header.Get("Content-Type")
		bodyCh <- body
		w.WriteHeader(http.StatusNoContent)
	}))
	defer srv.Close()
	t.Setenv("HTTP_PROXY", "http://127.0.0.1:1")
	src := filepath.Join(t.TempDir(), "export.native")
	if err := os.WriteFile(src, payload, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := importVMNative(context.Background(), srv.URL, src); err != nil {
		t.Fatalf("importVMNative: %v", err)
	}
	if gotMethod != http.MethodPost || gotPath != "/api/v1/import/native" {
		t.Fatalf("unexpected import request %s %s", gotMethod, gotPath)
	}
	if gotContentType != "application/octet-stream" {
		t.Fatalf("import content type = %q", gotContentType)
	}
	if body := <-bodyCh; !bytes.Equal(body, payload) {
		t.Fatalf("imported bytes differ: %q", string(body))
	}

	failSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "import rejected", http.StatusInternalServerError)
	}))
	defer failSrv.Close()
	if err := importVMNative(context.Background(), failSrv.URL, src); err == nil {
		t.Fatal("importVMNative accepted HTTP 500")
	}
	empty := filepath.Join(t.TempDir(), "empty.native")
	if err := os.WriteFile(empty, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := importVMNative(context.Background(), srv.URL, empty); err == nil {
		t.Fatal("importVMNative accepted an empty export file")
	}
}

func TestSelectAnchorFile(t *testing.T) {
	dir := t.TempDir()
	older := filepath.Join(dir, "a.json")
	newer := filepath.Join(dir, "b.json")
	if err := os.WriteFile(older, []byte(`{"anchor":"old"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(newer, []byte(`{"anchor":"new"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	t0 := time.Now().Add(-2 * time.Hour)
	t1 := time.Now().Add(-1 * time.Hour)
	if err := os.Chtimes(older, t0, t0); err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes(newer, t1, t1); err != nil {
		t.Fatal(err)
	}
	got, err := selectAnchorFile(dir)
	if err != nil {
		t.Fatalf("selectAnchorFile: %v", err)
	}
	if got != newer {
		t.Fatalf("selectAnchorFile = %q, want %q", got, newer)
	}
	missing, err := selectAnchorFile(filepath.Join(dir, "does-not-exist"))
	if err != nil || missing != "" {
		t.Fatalf("missing anchors dir: got %q, err %v", missing, err)
	}
	emptyDir := t.TempDir()
	if got, err := selectAnchorFile(emptyDir); err != nil || got != "" {
		t.Fatalf("empty anchors dir: got %q, err %v", got, err)
	}
}
