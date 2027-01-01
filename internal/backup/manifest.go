package backup

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

const (
	// ManifestFormat and ManifestVersion identify the backup archive layout.
	ManifestFormat  = "microops-backup"
	ManifestVersion = 1
	// ManifestName is the reserved archive member holding the manifest.
	ManifestName = "manifest.json"
)

// Limits bounds archive parsing and extraction. They protect the restore
// path from decompression bombs, duplicate members and oversized manifests.
type Limits struct {
	MaxEntries       int
	MaxManifestBytes int64
	MaxFileBytes     int64
	MaxTotalBytes    int64
	MaxPathLen       int
}

// DefaultLimits returns production limits for backup archives.
func DefaultLimits() Limits {
	return Limits{
		MaxEntries:       64,
		MaxManifestBytes: 8 << 20,
		MaxFileBytes:     1 << 40, // 1 TiB
		MaxTotalBytes:    2 << 40, // 2 TiB
		MaxPathLen:       256,
	}
}

// Entry describes one checksummed regular file inside the tar.gz archive.
type Entry struct {
	Path      string `json:"path"`
	SHA256    string `json:"sha256"`
	SizeBytes int64  `json:"size_bytes"`
}

// IncludeSet records which data categories were actually captured.
type IncludeSet struct {
	PgDump    bool `json:"pg_dump"`
	VMExport  bool `json:"vm_export"`
	PKI       bool `json:"pki"`
	MasterKey bool `json:"master_key"`
	Anchors   bool `json:"anchors"`
}

// DBInfo holds non-sensitive database metadata captured with the dump.
type DBInfo struct {
	SchemaMigrations     []string         `json:"schema_migrations,omitempty"`
	SchemaMigrationCount int              `json:"schema_migration_count"`
	Counts               map[string]int64 `json:"counts,omitempty"`
	DumpBytes            int64            `json:"dump_bytes"`
}

// VMInfo records the size of the metrics snapshot payload (VictoriaMetrics
// native export or, for Prometheus, the compressed TSDB snapshot archive).
type VMInfo struct {
	ExportBytes int64 `json:"export_bytes"`
}

// PrometheusInfo describes a Prometheus TSDB snapshot archived in the backup.
type PrometheusInfo struct {
	SnapshotName  string `json:"snapshot_name,omitempty"`
	ArchiveFormat string `json:"archive_format,omitempty"`
	ExportBytes   int64  `json:"export_bytes,omitempty"`
}

// KeyInfo records whether the master key came from an injected environment
// value rather than an on-disk keys/master.key file.
type KeyInfo struct {
	Injected bool `json:"injected"`
}

// Manifest is stored as manifest.json inside the encrypted archive.
type Manifest struct {
	Format     string     `json:"format"`
	Version    int        `json:"version"`
	CreatedAt  time.Time  `json:"created_at"`
	CreatedBy  string     `json:"created_by"`
	AppVersion string     `json:"app_version,omitempty"`
	Entries    []Entry    `json:"entries"`
	Include    IncludeSet `json:"include"`
	DB         DBInfo     `json:"db"`
	VM         VMInfo     `json:"vm"`
	// MetricsBackend is "victoriametrics" (default for legacy manifests) or
	// "prometheus". The file vm/export.native is reused as the encrypted
	// archive member for metrics data to keep backups backward compatible.
	MetricsBackend string          `json:"metrics_backend,omitempty"`
	Prometheus     *PrometheusInfo `json:"prometheus,omitempty"`
	MasterKey      KeyInfo         `json:"master_key"`
}

// backupDataPaths is the complete whitelist of data members that may appear
// in a backup archive, in manifest order.
var backupDataPaths = []string{
	"db/micromgr.dump",
	"vm/export.native",
	"pki/ca.crt",
	"pki/ca.key",
	"keys/master.key",
	"anchors/latest.json",
	"config/app.json",
}

var allowedDataPaths = func() map[string]bool {
	out := make(map[string]bool, len(backupDataPaths))
	for _, p := range backupDataPaths {
		out[p] = true
	}
	return out
}()

// SafeArchivePath validates an archive-relative member name. It rejects
// absolute paths, drive qualifiers, backslashes, NUL bytes, empty segments,
// "." / ".." segments and any non-canonical form.
func SafeArchivePath(p string) error {
	return safeArchivePath(p, DefaultLimits().MaxPathLen)
}

func safeArchivePath(p string, maxLen int) error {
	if p == "" {
		return errors.New("empty archive path")
	}
	if maxLen > 0 && len(p) > maxLen {
		return errors.New("archive path is too long")
	}
	if strings.ContainsAny(p, "\\\x00") {
		return fmt.Errorf("archive path contains forbidden characters: %q", p)
	}
	if strings.HasPrefix(p, "/") || path.IsAbs(p) {
		return fmt.Errorf("absolute archive path is not allowed: %q", p)
	}
	if strings.Contains(p, ":") {
		return fmt.Errorf("archive path contains a drive or stream qualifier: %q", p)
	}
	if path.Clean(p) != p {
		return fmt.Errorf("non-canonical archive path is not allowed: %q", p)
	}
	for _, seg := range strings.Split(p, "/") {
		if seg == "" || seg == "." || seg == ".." {
			return fmt.Errorf("archive path segment is not allowed: %q", p)
		}
	}
	return nil
}

// MarshalManifest renders the manifest deterministically. The same bytes are
// written into the archive and stored in config.backup_runs.manifest_json.
func MarshalManifest(m *Manifest) ([]byte, error) {
	if m == nil {
		return nil, errors.New("manifest is nil")
	}
	raw, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		return nil, err
	}
	return append(raw, '\n'), nil
}

// ValidateManifest performs structural, whitelist, checksum-format and size
// validation without touching any files.
func ValidateManifest(m *Manifest, lim Limits) error {
	if m == nil {
		return errors.New("manifest is missing")
	}
	if lim.MaxEntries <= 0 || lim.MaxManifestBytes <= 0 || lim.MaxFileBytes <= 0 || lim.MaxTotalBytes <= 0 || lim.MaxPathLen <= 0 {
		return errors.New("invalid archive limits")
	}
	if m.Format != ManifestFormat {
		return fmt.Errorf("unexpected backup format %q", m.Format)
	}
	if m.Version != ManifestVersion {
		return fmt.Errorf("unsupported backup manifest version %d", m.Version)
	}
	if len(m.Entries) > lim.MaxEntries {
		return fmt.Errorf("manifest declares too many entries (%d > %d)", len(m.Entries), lim.MaxEntries)
	}
	seen := make(map[string]bool, len(m.Entries))
	var total int64
	for i, e := range m.Entries {
		if err := safeArchivePath(e.Path, lim.MaxPathLen); err != nil {
			return err
		}
		if e.Path == ManifestName {
			return errors.New("manifest must not list itself")
		}
		if !allowedDataPaths[e.Path] {
			return fmt.Errorf("archive path is not whitelisted: %q", e.Path)
		}
		if seen[e.Path] {
			return fmt.Errorf("duplicate manifest entry: %q", e.Path)
		}
		seen[e.Path] = true
		if e.SizeBytes < 0 {
			return fmt.Errorf("negative size for %q", e.Path)
		}
		if e.SizeBytes > lim.MaxFileBytes {
			return fmt.Errorf("entry %q exceeds the maximum file size", e.Path)
		}
		if e.SizeBytes > lim.MaxTotalBytes || total > lim.MaxTotalBytes-e.SizeBytes {
			return errors.New("manifest entries exceed the maximum total size")
		}
		total += e.SizeBytes
		if !isSHA256Hex(e.SHA256) {
			return fmt.Errorf("invalid sha256 for entry %d", i)
		}
	}
	return nil
}

func isSHA256Hex(s string) bool {
	if len(s) != sha256.Size*2 {
		return false
	}
	_, err := hex.DecodeString(s)
	return err == nil
}

func manifestEntry(m *Manifest, rel string) (Entry, bool) {
	if m == nil {
		return Entry{}, false
	}
	for _, e := range m.Entries {
		if e.Path == rel {
			return e, true
		}
	}
	return Entry{}, false
}

func sortedEntryPaths(m *Manifest) []string {
	out := make([]string, 0, len(m.Entries))
	for _, e := range m.Entries {
		out = append(out, e.Path)
	}
	sort.Strings(out)
	return out
}

// hashFile streams a file through SHA-256 and returns (hex digest, size).
func hashFile(name string) (string, int64, error) {
	f, err := os.Open(name)
	if err != nil {
		return "", 0, err
	}
	defer f.Close()
	h := sha256.New()
	n, err := io.Copy(h, f)
	if err != nil {
		return "", 0, err
	}
	return hex.EncodeToString(h.Sum(nil)), n, nil
}

// fileEntry computes the manifest entry for a file below root.
func fileEntry(root, rel string) (Entry, error) {
	if err := SafeArchivePath(rel); err != nil {
		return Entry{}, err
	}
	if !allowedDataPaths[rel] {
		return Entry{}, fmt.Errorf("archive path is not whitelisted: %q", rel)
	}
	full := filepath.Join(root, filepath.FromSlash(rel))
	fi, err := os.Lstat(full)
	if err != nil {
		return Entry{}, err
	}
	if !fi.Mode().IsRegular() {
		return Entry{}, fmt.Errorf("%s is not a regular file", rel)
	}
	sum, size, err := hashFile(full)
	if err != nil {
		return Entry{}, err
	}
	return Entry{Path: rel, SHA256: sum, SizeBytes: size}, nil
}
