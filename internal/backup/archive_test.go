package backup

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"testing"
	"time"
)

func sampleArchiveFiles() map[string][]byte {
	return map[string][]byte{
		"db/micromgr.dump":    []byte("PGDMP-test-dump-\x00\x01\x02"),
		"vm/export.native":    []byte("native-vm-export-bytes"),
		"pki/ca.crt":          []byte("-----BEGIN CERTIFICATE-----\nTEST\n-----END CERTIFICATE-----\n"),
		"pki/ca.key":          []byte("-----BEGIN EC PRIVATE KEY-----\nTEST\n-----END EC PRIVATE KEY-----\n"),
		"keys/master.key":     []byte("dGVzdC1tYXN0ZXIta2V5LTAxMjM0NTY3ODkwMTIz\n"),
		"anchors/latest.json": []byte(`{"day":"2026-12-31"}`),
		"config/app.json":     []byte(`{"app_version":"test"}`),
	}
}

func makeTestManifest(files map[string][]byte) *Manifest {
	m := &Manifest{
		Format:     ManifestFormat,
		Version:    ManifestVersion,
		CreatedAt:  time.Now().UTC().Truncate(time.Second),
		CreatedBy:  "tester",
		AppVersion: "test",
		Include: IncludeSet{
			PgDump: true, VMExport: true, PKI: true, MasterKey: true, Anchors: true,
		},
		VM: VMInfo{ExportBytes: int64(len(files["vm/export.native"]))},
	}
	for _, p := range backupDataPaths {
		data, ok := files[p]
		if !ok {
			continue
		}
		sum := sha256.Sum256(data)
		m.Entries = append(m.Entries, Entry{
			Path: p, SHA256: hex.EncodeToString(sum[:]), SizeBytes: int64(len(data)),
		})
	}
	return m
}

func writeFilesTo(t *testing.T, files map[string][]byte) string {
	t.Helper()
	dir := t.TempDir()
	for rel, data := range files {
		full := filepath.Join(dir, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(full), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, data, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

func buildTestArchive(t *testing.T, files map[string][]byte) ([]byte, *Manifest) {
	t.Helper()
	src := writeFilesTo(t, files)
	m := makeTestManifest(files)
	var buf bytes.Buffer
	if err := CreateArchiveFromDir(&buf, src, m); err != nil {
		t.Fatalf("CreateArchiveFromDir: %v", err)
	}
	return buf.Bytes(), m
}

type tarSpec struct {
	name     string
	body     []byte
	typeflag byte
	linkname string
}

func craftTarGz(t *testing.T, specs []tarSpec) []byte {
	t.Helper()
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	for _, spec := range specs {
		typeflag := spec.typeflag
		if typeflag == 0 {
			typeflag = tar.TypeReg
		}
		size := int64(len(spec.body))
		if typeflag != tar.TypeReg {
			size = 0
		}
		hdr := &tar.Header{
			Name: spec.name, Mode: 0o600, Size: size, Typeflag: typeflag,
			Linkname: spec.linkname, ModTime: time.Unix(1700000000, 0).UTC(),
		}
		if err := tw.WriteHeader(hdr); err != nil {
			t.Fatalf("write tar header %q: %v", spec.name, err)
		}
		if typeflag == tar.TypeReg {
			if _, err := tw.Write(spec.body); err != nil {
				t.Fatalf("write tar body %q: %v", spec.name, err)
			}
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := gz.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func manifestTarSpec(t *testing.T, m *Manifest) tarSpec {
	t.Helper()
	raw, err := MarshalManifest(m)
	if err != nil {
		t.Fatalf("MarshalManifest: %v", err)
	}
	return tarSpec{name: ManifestName, body: raw}
}

func TestCreateAndExtractArchiveRoundTrip(t *testing.T) {
	files := sampleArchiveFiles()
	archive, manifest := buildTestArchive(t, files)

	// Inspect tar.gz structure: manifest first, then only regular files.
	gz, err := gzip.NewReader(bytes.NewReader(archive))
	if err != nil {
		t.Fatalf("gzip.NewReader: %v", err)
	}
	tr := tar.NewReader(gz)
	var names []string
	for {
		hdr, nextErr := tr.Next()
		if nextErr == io.EOF {
			break
		}
		if nextErr != nil {
			t.Fatalf("tar.Next: %v", nextErr)
		}
		if hdr.Typeflag != tar.TypeReg {
			t.Fatalf("archive entry %q type = %d, want regular", hdr.Name, hdr.Typeflag)
		}
		names = append(names, hdr.Name)
	}
	_ = gz.Close()
	if len(names) != len(manifest.Entries)+1 {
		t.Fatalf("archive entries = %d, want %d", len(names), len(manifest.Entries)+1)
	}
	if names[0] != ManifestName {
		t.Fatalf("first archive entry = %q, want manifest.json", names[0])
	}

	dest := filepath.Join(t.TempDir(), "extract")
	extracted, err := ExtractArchive(archive, dest, DefaultLimits())
	if err != nil {
		t.Fatalf("ExtractArchive: %v", err)
	}
	if !reflect.DeepEqual(extracted.Entries, manifest.Entries) {
		t.Fatalf("extracted manifest entries differ from source manifest")
	}
	if extracted.Format != ManifestFormat || extracted.Version != ManifestVersion {
		t.Fatalf("unexpected extracted manifest format/version: %+v", extracted)
	}
	if extracted.VM.ExportBytes != int64(len(files["vm/export.native"])) {
		t.Fatalf("vm.export_bytes = %d", extracted.VM.ExportBytes)
	}
	for rel, want := range files {
		full := filepath.Join(dest, filepath.FromSlash(rel))
		got, readErr := os.ReadFile(full)
		if readErr != nil {
			t.Fatalf("read extracted %s: %v", rel, readErr)
		}
		if !bytes.Equal(got, want) {
			t.Fatalf("extracted content mismatch for %s", rel)
		}
		if runtime.GOOS != "windows" {
			fi, statErr := os.Stat(full)
			if statErr != nil {
				t.Fatalf("stat extracted %s: %v", rel, statErr)
			}
			if perm := fi.Mode().Perm(); perm != 0o600 {
				t.Fatalf("extracted %s perm = %o, want 600", rel, perm)
			}
		}
	}
	if _, statErr := os.Stat(filepath.Join(dest, ManifestName)); !os.IsNotExist(statErr) {
		t.Fatalf("manifest.json should not be extracted as a data file")
	}
	// Destination must be empty for extraction to prevent overwriting.
	if _, err := ExtractArchive(archive, dest, DefaultLimits()); err == nil {
		t.Fatal("ExtractArchive into non-empty destination succeeded")
	}
}

func TestExtractRejectsUnsafeArchivePaths(t *testing.T) {
	m := makeTestManifest(sampleArchiveFiles())
	base := t.TempDir()
	for _, name := range []string{"../evil.txt", "..\\evil.txt", "/abs-evil.txt", "C:/evil.txt"} {
		t.Run(name, func(t *testing.T) {
			out := filepath.Join(base, "out-"+strings.NewReplacer("/", "_", "\\", "_", ":", "_", ".", "_").Replace(name))
			archive := craftTarGz(t, []tarSpec{
				manifestTarSpec(t, m),
				{name: name, body: []byte("evil")},
			})
			if _, err := ExtractArchive(archive, out, DefaultLimits()); err == nil {
				t.Fatalf("ExtractArchive accepted unsafe path %q", name)
			}
			if _, statErr := os.Stat(filepath.Join(base, "evil.txt")); !os.IsNotExist(statErr) {
				t.Fatal("unsafe archive entry escaped destination")
			}
			if _, statErr := os.Stat(filepath.Join(filepath.Dir(out), "evil.txt")); !os.IsNotExist(statErr) {
				t.Fatal("unsafe archive entry escaped destination")
			}
		})
	}
}

func TestExtractRejectsSymlinkAndHardlinkEntries(t *testing.T) {
	for _, tc := range []struct {
		name     string
		typeflag byte
	}{
		{"symlink", tar.TypeSymlink},
		{"hardlink", tar.TypeLink},
	} {
		t.Run(tc.name, func(t *testing.T) {
			files := map[string][]byte{"db/micromgr.dump": []byte("x")}
			m := makeTestManifest(files)
			archive := craftTarGz(t, []tarSpec{
				manifestTarSpec(t, m),
				{name: "db/micromgr.dump", typeflag: tc.typeflag, linkname: "/etc/passwd"},
			})
			out := filepath.Join(t.TempDir(), "out")
			_, err := ExtractArchive(archive, out, DefaultLimits())
			if err == nil {
				t.Fatalf("ExtractArchive accepted %s entry", tc.name)
			}
			if !strings.Contains(err.Error(), "link") {
				t.Fatalf("error = %v, want link rejection", err)
			}
			if _, statErr := os.Lstat(filepath.Join(out, "db", "micromgr.dump")); !os.IsNotExist(statErr) {
				t.Fatalf("%s entry was materialized", tc.name)
			}
		})
	}
}

func TestExtractRejectsChecksumMismatchAndRemovesPartialFile(t *testing.T) {
	files := sampleArchiveFiles()
	m := makeTestManifest(files)
	for i := range m.Entries {
		if m.Entries[i].Path == "db/micromgr.dump" {
			m.Entries[i].SHA256 = strings.Repeat("0", 64)
		}
	}
	specs := []tarSpec{manifestTarSpec(t, m)}
	for _, rel := range backupDataPaths {
		if data, ok := files[rel]; ok {
			specs = append(specs, tarSpec{name: rel, body: data})
		}
	}
	archive := craftTarGz(t, specs)
	out := filepath.Join(t.TempDir(), "out")
	_, err := ExtractArchive(archive, out, DefaultLimits())
	if err == nil || !strings.Contains(err.Error(), "checksum mismatch") {
		t.Fatalf("ExtractArchive error = %v, want checksum mismatch", err)
	}
	if _, statErr := os.Stat(filepath.Join(out, "db", "micromgr.dump")); !os.IsNotExist(statErr) {
		t.Fatal("file with bad checksum was left in destination")
	}
}

func TestExtractRejectsMissingDeclaredAndUndeclaredEntries(t *testing.T) {
	files := map[string][]byte{"db/micromgr.dump": []byte("dump-data")}
	m := makeTestManifest(files)

	// Declared entry missing from archive.
	archive := craftTarGz(t, []tarSpec{manifestTarSpec(t, m)})
	if _, err := ExtractArchive(archive, filepath.Join(t.TempDir(), "out"), DefaultLimits()); err == nil ||
		!strings.Contains(err.Error(), "missing declared entry") {
		t.Fatalf("missing-entry error = %v", err)
	}

	// Undeclared whitelisted entry present in archive.
	archive = craftTarGz(t, []tarSpec{
		manifestTarSpec(t, m),
		{name: "db/micromgr.dump", body: files["db/micromgr.dump"]},
		{name: "vm/export.native", body: []byte("undeclared")},
	})
	if _, err := ExtractArchive(archive, filepath.Join(t.TempDir(), "out"), DefaultLimits()); err == nil ||
		!strings.Contains(err.Error(), "not declared in manifest") {
		t.Fatalf("undeclared-entry error = %v", err)
	}

	// Duplicate archive entry.
	archive = craftTarGz(t, []tarSpec{
		manifestTarSpec(t, m),
		{name: "db/micromgr.dump", body: files["db/micromgr.dump"]},
		{name: "db/micromgr.dump", body: files["db/micromgr.dump"]},
	})
	if _, err := ExtractArchive(archive, filepath.Join(t.TempDir(), "out"), DefaultLimits()); err == nil {
		t.Fatal("duplicate archive entry was accepted")
	}
}

func TestExtractRequiresManifestFirst(t *testing.T) {
	m := makeTestManifest(map[string][]byte{})
	archive := craftTarGz(t, []tarSpec{
		{name: "db/micromgr.dump", body: []byte("data")},
		manifestTarSpec(t, m),
	})
	if _, err := ExtractArchive(archive, filepath.Join(t.TempDir(), "out"), DefaultLimits()); err == nil ||
		!strings.Contains(err.Error(), "manifest.json must be the first") {
		t.Fatalf("manifest-order error = %v", err)
	}
	if _, err := ExtractArchive([]byte("not gzip"), filepath.Join(t.TempDir(), "out"), DefaultLimits()); err == nil {
		t.Fatal("invalid gzip stream was accepted")
	}
}

func TestExtractEnforcesLimits(t *testing.T) {
	files := sampleArchiveFiles()
	archive, _ := buildTestArchive(t, files)

	lim := DefaultLimits()
	lim.MaxManifestBytes = 16
	if _, err := ExtractArchive(archive, filepath.Join(t.TempDir(), "out"), lim); err == nil ||
		!strings.Contains(err.Error(), "manifest.json exceeds") {
		t.Fatalf("manifest limit error = %v", err)
	}

	lim = DefaultLimits()
	lim.MaxEntries = 2
	if _, err := ExtractArchive(archive, filepath.Join(t.TempDir(), "out"), lim); err == nil {
		t.Fatal("entry count limit was not enforced")
	}

	lim = DefaultLimits()
	lim.MaxFileBytes = 4
	if _, err := ExtractArchive(archive, filepath.Join(t.TempDir(), "out"), lim); err == nil {
		t.Fatal("file size limit was not enforced")
	}

	lim = DefaultLimits()
	lim.MaxTotalBytes = int64(len(files["db/micromgr.dump"])) + 1
	if _, err := ExtractArchive(archive, filepath.Join(t.TempDir(), "out"), lim); err == nil {
		t.Fatal("total size limit was not enforced")
	}
}

func TestSafeArchivePath(t *testing.T) {
	valid := []string{
		"manifest.json", "db/micromgr.dump", "vm/export.native",
		"pki/ca.crt", "pki/ca.key", "keys/master.key",
		"anchors/latest.json", "config/app.json",
	}
	for _, p := range valid {
		if err := SafeArchivePath(p); err != nil {
			t.Errorf("SafeArchivePath(%q) = %v, want nil", p, err)
		}
	}
	invalid := []string{
		"", "/etc/passwd", "../evil", "a/../../b", "a/../b", "./a", "a/./b",
		"a//b", "a/", "a\\b", "..\\evil", "C:/evil", "a:b", "a\x00b",
		strings.Repeat("a", DefaultLimits().MaxPathLen+1),
	}
	for _, p := range invalid {
		if err := SafeArchivePath(p); err == nil {
			t.Errorf("SafeArchivePath(%q) = nil, want error", p)
		}
	}
}

func TestValidateManifest(t *testing.T) {
	valid := makeTestManifest(sampleArchiveFiles())
	if err := ValidateManifest(valid, DefaultLimits()); err != nil {
		t.Fatalf("valid manifest rejected: %v", err)
	}
	if err := ValidateManifest(nil, DefaultLimits()); err == nil {
		t.Fatal("nil manifest accepted")
	}
	zeroLimit := DefaultLimits()
	zeroLimit.MaxEntries = 0
	if err := ValidateManifest(valid, zeroLimit); err == nil {
		t.Fatal("invalid limits accepted")
	}

	mutate := []struct {
		name string
		fn   func(*Manifest)
	}{
		{"format", func(m *Manifest) { m.Format = "other" }},
		{"version", func(m *Manifest) { m.Version = 2 }},
		{"nil-entries-ok-but-bad-path", func(m *Manifest) { m.Entries[0].Path = "../evil" }},
		{"not-whitelisted", func(m *Manifest) { m.Entries[0].Path = "etc/passwd" }},
		{"self-reference", func(m *Manifest) { m.Entries[0].Path = ManifestName }},
		{"duplicate", func(m *Manifest) { m.Entries = append(m.Entries, m.Entries[0]) }},
		{"bad-sha", func(m *Manifest) { m.Entries[0].SHA256 = "not-a-sha" }},
		{"negative-size", func(m *Manifest) { m.Entries[0].SizeBytes = -1 }},
	}
	for _, tc := range mutate {
		t.Run(tc.name, func(t *testing.T) {
			m := makeTestManifest(sampleArchiveFiles())
			tc.fn(m)
			if err := ValidateManifest(m, DefaultLimits()); err == nil {
				t.Fatalf("mutated manifest (%s) was accepted", tc.name)
			}
		})
	}

	lim := DefaultLimits()
	lim.MaxEntries = 2
	if err := ValidateManifest(makeTestManifest(sampleArchiveFiles()), lim); err == nil {
		t.Fatal("entry count limit not enforced")
	}
	lim = DefaultLimits()
	lim.MaxFileBytes = 3
	if err := ValidateManifest(makeTestManifest(sampleArchiveFiles()), lim); err == nil {
		t.Fatal("file size limit not enforced")
	}
	lim = DefaultLimits()
	lim.MaxTotalBytes = 10
	if err := ValidateManifest(makeTestManifest(sampleArchiveFiles()), lim); err == nil {
		t.Fatal("total size limit not enforced")
	}
}

func TestCreateArchiveDetectsManifestDrift(t *testing.T) {
	files := sampleArchiveFiles()
	src := writeFilesTo(t, files)
	m := makeTestManifest(files)
	m.Entries[0].SHA256 = strings.Repeat("0", 64)
	var buf bytes.Buffer
	if err := CreateArchiveFromDir(&buf, src, m); err == nil {
		t.Fatal("CreateArchiveFromDir accepted a checksum mismatch")
	}

	m = makeTestManifest(files)
	m.Entries[0].SizeBytes++
	buf.Reset()
	if err := CreateArchiveFromDir(&buf, src, m); err == nil {
		t.Fatal("CreateArchiveFromDir accepted a size mismatch")
	}
}
