package backup

import (
	"bytes"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestInstallRestoredDataPermissionsAndNoOverwrite(t *testing.T) {
	files := map[string][]byte{
		"pki/ca.crt":          []byte("ca-cert-content"),
		"pki/ca.key":          []byte("ca-key-content"),
		"keys/master.key":     []byte("master-key-content"),
		"anchors/latest.json": []byte(`{"day":"2026-12-31"}`),
	}
	extractDir := writeFilesTo(t, files)
	dataDir := filepath.Join(t.TempDir(), "new-data")

	written, err := installRestoredData(extractDir, dataDir)
	if err != nil {
		t.Fatalf("installRestoredData: %v", err)
	}
	if len(written) != len(files) {
		t.Fatalf("written files = %v, want %d entries", written, len(files))
	}
	for rel, want := range files {
		full := filepath.Join(dataDir, filepath.FromSlash(rel))
		got, readErr := os.ReadFile(full)
		if readErr != nil {
			t.Fatalf("read installed %s: %v", rel, readErr)
		}
		if !bytes.Equal(got, want) {
			t.Fatalf("installed content mismatch for %s", rel)
		}
		if runtime.GOOS != "windows" {
			fi, statErr := os.Stat(full)
			if statErr != nil {
				t.Fatalf("stat installed %s: %v", rel, statErr)
			}
			if perm := fi.Mode().Perm(); perm != 0o600 {
				t.Fatalf("installed %s perm = %o, want 600", rel, perm)
			}
		}
	}

	// Identical files may be re-installed.
	if _, err := installRestoredData(extractDir, dataDir); err != nil {
		t.Fatalf("installRestoredData identical re-install: %v", err)
	}

	// Preflight must reject a differing key before writing any missing files.
	if err := os.WriteFile(filepath.Join(dataDir, "keys", "master.key"), []byte("different-key"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(filepath.Join(dataDir, "pki", "ca.crt")); err != nil {
		t.Fatal(err)
	}
	_, err = installRestoredData(extractDir, dataDir)
	if err == nil || !strings.Contains(err.Error(), "拒绝覆盖已有不同的密钥/证书文件") {
		t.Fatalf("conflicting install error = %v", err)
	}
	if _, statErr := os.Stat(filepath.Join(dataDir, "pki", "ca.crt")); !os.IsNotExist(statErr) {
		t.Fatal("conflicting install wrote files before rejecting the conflict")
	}
	got, readErr := os.ReadFile(filepath.Join(dataDir, "keys", "master.key"))
	if readErr != nil || string(got) != "different-key" {
		t.Fatal("conflicting install overwrote existing master key")
	}
}

func TestVerifyVMExportFile(t *testing.T) {
	files := sampleArchiveFiles()
	manifest := makeTestManifest(files)
	dir := writeFilesTo(t, files)

	size, err := verifyVMExportFile(dir, manifest)
	if err != nil {
		t.Fatalf("verifyVMExportFile: %v", err)
	}
	if size != int64(len(files["vm/export.native"])) {
		t.Fatalf("verifyVMExportFile size = %d", size)
	}

	vmPath := filepath.Join(dir, "vm", "export.native")
	if err := os.WriteFile(vmPath, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := verifyVMExportFile(dir, manifest); err == nil || !strings.Contains(err.Error(), "为空") {
		t.Fatalf("empty vm export error = %v", err)
	}

	// Same length, different bytes -> checksum mismatch.
	altered := append([]byte(nil), files["vm/export.native"]...)
	altered[0] ^= 0xff
	if err := os.WriteFile(vmPath, altered, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := verifyVMExportFile(dir, manifest); err == nil || !strings.Contains(err.Error(), "校验和") {
		t.Fatalf("tampered vm export error = %v", err)
	}

	// Size differs from manifest.vm.export_bytes.
	if err := os.WriteFile(vmPath, []byte("short"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := verifyVMExportFile(dir, manifest); err == nil {
		t.Fatal("size-mismatched vm export accepted")
	}
	missingManifest := &Manifest{Format: ManifestFormat, Version: ManifestVersion}
	if _, err := verifyVMExportFile(dir, missingManifest); err == nil {
		t.Fatal("vm export without manifest entry accepted")
	}
}

func TestCodedErrorTextIsSanitized(t *testing.T) {
	ce := codedError(500, "backup_failed", "PostgreSQL 备份失败",
		"connection failed for postgres://user:secretpw@db:5432/x", nil)
	text := ce.ErrorText()
	if strings.Contains(text, "secretpw") {
		t.Fatalf("ErrorText leaked password: %q", text)
	}
	if !strings.Contains(text, "PostgreSQL 备份失败") {
		t.Fatalf("ErrorText missing message: %q", text)
	}
	if ce.Error() != "PostgreSQL 备份失败" {
		t.Fatalf("Error() = %q", ce.Error())
	}
}
