package backup

import (
	"archive/tar"
	"compress/gzip"
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestExportAndExtractPrometheusSnapshot(t *testing.T) {
	dataDir := t.TempDir()
	snapName := "20270101T000000Z-abcdef"
	snapDir := filepath.Join(dataDir, "snapshots", snapName)
	if err := os.MkdirAll(filepath.Join(snapDir, "01BLOCK"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(snapDir, "01BLOCK", "chunks"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(snapDir, "meta.json"), []byte(`{"stats":"test"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(snapDir, "01BLOCK", "chunks", "000001"), []byte("chunk-bytes"), 0o600); err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.Path != "/api/v1/admin/tsdb/snapshot" {
			http.Error(w, "unexpected", http.StatusNotFound)
			return
		}
		_, _ = w.Write([]byte(`{"status":"success","data":{"name":"` + snapName + `"}}`))
	}))
	defer srv.Close()
	archive := filepath.Join(t.TempDir(), "export.native")
	name, size, err := exportPrometheusSnapshot(context.Background(), srv.URL, dataDir, archive)
	if err != nil {
		t.Fatal(err)
	}
	if name != snapName || size <= 0 {
		t.Fatalf("name=%q size=%d", name, size)
	}
	fi, err := os.Stat(archive)
	if err != nil || fi.Size() != size || (runtime.GOOS != "windows" && fi.Mode().Perm() != 0o600) {
		t.Fatalf("archive stat=%v err=%v", fi, err)
	}
	dest := filepath.Join(t.TempDir(), "prom-restored")
	if err := extractPrometheusSnapshot(archive, dest); err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile(filepath.Join(dest, "01BLOCK", "chunks", "000001"))
	if err != nil || string(got) != "chunk-bytes" {
		t.Fatalf("extracted chunk = %q err=%v", got, err)
	}
	if m, err := os.ReadFile(filepath.Join(dest, "meta.json")); err != nil || string(m) != `{"stats":"test"}` {
		t.Fatalf("extracted meta = %q err=%v", m, err)
	}
	// Never overwrite an existing non-empty Prometheus data directory.
	if err := extractPrometheusSnapshot(archive, dest); err == nil || !strings.Contains(err.Error(), "非空") {
		t.Fatalf("expected non-empty refusal, got %v", err)
	}
}

func TestExportPrometheusSnapshotErrors(t *testing.T) {
	if _, _, err := exportPrometheusSnapshot(context.Background(), "http://127.0.0.1:1", "", filepath.Join(t.TempDir(), "x")); err == nil || !strings.Contains(err.Error(), "MICROMGR_PROMETHEUS_DATA_DIR") {
		t.Fatalf("missing data dir error = %v", err)
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/v1/admin/tsdb/snapshot":
			if r.Header.Get("X-Test-Mode") == "bad-name" {
				_, _ = w.Write([]byte(`{"status":"success","data":{"name":"../../evil"}}`))
				return
			}
			http.Error(w, "admin api disabled", http.StatusForbidden)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	if _, _, err := exportPrometheusSnapshot(context.Background(), srv.URL, t.TempDir(), filepath.Join(t.TempDir(), "x")); err == nil || !strings.Contains(err.Error(), "HTTP 403") {
		t.Fatalf("HTTP error = %v", err)
	}
	// Malicious snapshot names must be rejected before touching the filesystem.
	req, _ := http.NewRequest(http.MethodPost, srv.URL+"/api/v1/admin/tsdb/snapshot", nil)
	req.Header.Set("X-Test-Mode", "bad-name")
	// Directly verify the regex guard used by the exporter.
	if promSnapshotNameRE.MatchString("../../evil") || promSnapshotNameRE.MatchString("a/b") {
		t.Fatal("snapshot name guard too permissive")
	}
	_ = req
}

func TestExtractPrometheusSnapshotRejectsTraversal(t *testing.T) {
	archive := filepath.Join(t.TempDir(), "evil.tar.gz")
	f, err := os.Create(archive)
	if err != nil {
		t.Fatal(err)
	}
	gz := gzip.NewWriter(f)
	tw := tar.NewWriter(gz)
	body := []byte("evil")
	if err := tw.WriteHeader(&tar.Header{Name: "../escape.txt", Mode: 0o600, Size: int64(len(body))}); err != nil {
		t.Fatal(err)
	}
	if _, err := tw.Write(body); err != nil {
		t.Fatal(err)
	}
	_ = tw.Close()
	_ = gz.Close()
	_ = f.Close()
	root := t.TempDir()
	dest := filepath.Join(root, "restore")
	if err := extractPrometheusSnapshot(archive, dest); err == nil {
		t.Fatal("traversal archive must be rejected")
	}
	if _, err := os.Stat(filepath.Join(root, "escape.txt")); !os.IsNotExist(err) {
		t.Fatal("traversal wrote outside destination")
	}
}

func TestNormalizeMetricsBackend(t *testing.T) {
	for in, want := range map[string]string{
		"": "victoriametrics", "auto": "victoriametrics", "vm": "victoriametrics",
		"victoriametrics": "victoriametrics", "prometheus": "prometheus", "prom": "prometheus",
	} {
		if got := normalizeMetricsBackend(in); got != want {
			t.Errorf("normalizeMetricsBackend(%q) = %q, want %q", in, got, want)
		}
	}
}
