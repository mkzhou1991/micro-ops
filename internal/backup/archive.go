package backup

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// CreateArchiveFromDir writes the tar.gz archive for manifest m. manifest.json
// is always the first member so ExtractArchive can validate the whitelist and
// checksums in a single streaming pass. Each data member is re-hashed while it
// is copied into the archive so the manifest can never drift from the payload.
func CreateArchiveFromDir(w io.Writer, root string, m *Manifest) error {
	if err := ValidateManifest(m, DefaultLimits()); err != nil {
		return err
	}
	manifestBytes, err := MarshalManifest(m)
	if err != nil {
		return err
	}
	gz, err := gzip.NewWriterLevel(w, gzip.BestSpeed)
	if err != nil {
		return err
	}
	gz.Header.ModTime = m.CreatedAt.UTC()
	tw := tar.NewWriter(gz)
	writeErr := writeTarBytes(tw, ManifestName, manifestBytes, m.CreatedAt)
	if writeErr == nil {
		for _, e := range m.Entries {
			if err := writeTarFileEntry(tw, root, e, m.CreatedAt); err != nil {
				writeErr = err
				break
			}
		}
	}
	if err := tw.Close(); writeErr == nil {
		writeErr = err
	}
	if err := gz.Close(); writeErr == nil {
		writeErr = err
	}
	return writeErr
}

func writeTarBytes(tw *tar.Writer, name string, data []byte, modTime time.Time) error {
	if err := SafeArchivePath(name); err != nil {
		return err
	}
	hdr := &tar.Header{
		Name:     name,
		Mode:     0o600,
		Size:     int64(len(data)),
		ModTime:  modTime.UTC(),
		Typeflag: tar.TypeReg,
	}
	if err := tw.WriteHeader(hdr); err != nil {
		return err
	}
	_, err := tw.Write(data)
	return err
}

func writeTarFileEntry(tw *tar.Writer, root string, e Entry, modTime time.Time) error {
	if err := SafeArchivePath(e.Path); err != nil {
		return err
	}
	if !allowedDataPaths[e.Path] {
		return fmt.Errorf("archive path is not whitelisted: %q", e.Path)
	}
	full := filepath.Join(root, filepath.FromSlash(e.Path))
	fi, err := os.Lstat(full)
	if err != nil {
		return err
	}
	if fi.Mode()&os.ModeSymlink != 0 || !fi.Mode().IsRegular() {
		return fmt.Errorf("%s is not a regular file", e.Path)
	}
	if fi.Size() != e.SizeBytes {
		return fmt.Errorf("%s size differs from manifest", e.Path)
	}
	f, err := os.Open(full)
	if err != nil {
		return err
	}
	defer f.Close()
	hdr := &tar.Header{
		Name:     e.Path,
		Mode:     0o600,
		Size:     e.SizeBytes,
		ModTime:  modTime.UTC(),
		Typeflag: tar.TypeReg,
	}
	if err := tw.WriteHeader(hdr); err != nil {
		return err
	}
	h := sha256.New()
	n, err := io.Copy(tw, io.TeeReader(f, h))
	if err != nil {
		return err
	}
	if n != e.SizeBytes {
		return fmt.Errorf("%s size differs from manifest", e.Path)
	}
	if got := hex.EncodeToString(h.Sum(nil)); !strings.EqualFold(got, e.SHA256) {
		return fmt.Errorf("%s checksum differs from manifest", e.Path)
	}
	return nil
}

// ExtractArchive verifies and extracts a tar.gz backup archive into destDir.
// destDir must be absent or empty and is never allowed to receive symlinks,
// hard links, absolute paths, non-whitelisted members or undeclared files.
// Every extracted regular file is verified against the manifest SHA-256.
func ExtractArchive(tarGz []byte, destDir string, lim Limits) (m *Manifest, err error) {
	if lim.MaxEntries <= 0 || lim.MaxManifestBytes <= 0 || lim.MaxFileBytes <= 0 || lim.MaxTotalBytes <= 0 || lim.MaxPathLen <= 0 {
		return nil, errors.New("invalid archive limits")
	}
	if destDir == "" {
		return nil, errors.New("destination directory is required")
	}
	if fi, statErr := os.Lstat(destDir); statErr == nil {
		if fi.Mode()&os.ModeSymlink != 0 {
			return nil, errors.New("destination directory must not be a symlink")
		}
		if !fi.IsDir() {
			return nil, errors.New("destination is not a directory")
		}
		entries, rdErr := os.ReadDir(destDir)
		if rdErr != nil {
			return nil, rdErr
		}
		if len(entries) != 0 {
			return nil, errors.New("destination directory must be empty")
		}
	} else if os.IsNotExist(statErr) {
		if mkErr := os.MkdirAll(destDir, 0o700); mkErr != nil {
			return nil, mkErr
		}
	} else {
		return nil, statErr
	}
	_ = os.Chmod(destDir, 0o700)

	var created []string
	defer func() {
		if err != nil {
			for _, p := range created {
				_ = os.Remove(p)
			}
		}
	}()

	gz, gerr := gzip.NewReader(bytes.NewReader(tarGz))
	if gerr != nil {
		return nil, fmt.Errorf("invalid gzip stream: %w", gerr)
	}
	defer gz.Close()
	// Bound the total decompressed byte stream (payload + manifest + bounded
	// metadata overhead) so PAX header padding cannot amplify a gzip bomb.
	overhead := lim.MaxManifestBytes + int64(lim.MaxEntries+2)*(64<<10) + (1 << 20)
	maxDecompressed := lim.MaxTotalBytes
	if maxDecompressed > (1<<62)-overhead {
		maxDecompressed = 1 << 62
	} else {
		maxDecompressed += overhead
	}
	tr := tar.NewReader(&maxBytesReader{r: gz, remaining: maxDecompressed})

	hdr, herr := tr.Next()
	if herr == io.EOF {
		return nil, errors.New("archive is empty")
	}
	if herr != nil {
		return nil, fmt.Errorf("read archive: %w", herr)
	}
	if hdr.Name != ManifestName {
		return nil, errors.New("manifest.json must be the first archive entry")
	}
	if hdr.Typeflag != tar.TypeReg {
		return nil, errors.New("manifest.json must be a regular file")
	}
	if hdr.Size < 0 || hdr.Size > lim.MaxManifestBytes {
		return nil, errors.New("manifest.json exceeds the size limit")
	}
	manifestBytes := make([]byte, hdr.Size)
	if _, rerr := io.ReadFull(tr, manifestBytes); rerr != nil {
		return nil, fmt.Errorf("read manifest: %w", rerr)
	}
	m = &Manifest{}
	if jerr := json.Unmarshal(manifestBytes, m); jerr != nil {
		m = nil
		return nil, fmt.Errorf("invalid manifest JSON: %w", jerr)
	}
	if verr := ValidateManifest(m, lim); verr != nil {
		m = nil
		return nil, verr
	}

	declared := make(map[string]Entry, len(m.Entries))
	for _, e := range m.Entries {
		declared[e.Path] = e
	}
	seen := make(map[string]bool, len(m.Entries))
	totalBytes := hdr.Size
	count := 0
	for {
		hdr, herr := tr.Next()
		if herr == io.EOF {
			break
		}
		if herr != nil {
			return nil, fmt.Errorf("read archive: %w", herr)
		}
		count++
		if count > lim.MaxEntries {
			return nil, errors.New("archive contains too many entries")
		}
		if serr := safeArchivePath(hdr.Name, lim.MaxPathLen); serr != nil {
			return nil, serr
		}
		if hdr.Name == ManifestName {
			return nil, errors.New("duplicate manifest.json entry")
		}
		switch hdr.Typeflag {
		case tar.TypeReg:
		case tar.TypeSymlink, tar.TypeLink:
			return nil, fmt.Errorf("archive link entry is not allowed: %q", hdr.Name)
		default:
			return nil, fmt.Errorf("archive entry type is not allowed: %q", hdr.Name)
		}
		if hdr.Size < 0 || hdr.Size > lim.MaxFileBytes {
			return nil, fmt.Errorf("archive entry %q exceeds the file size limit", hdr.Name)
		}
		if hdr.Size > lim.MaxTotalBytes || totalBytes > lim.MaxTotalBytes-hdr.Size {
			return nil, errors.New("archive exceeds the total size limit")
		}
		totalBytes += hdr.Size
		entry, ok := declared[hdr.Name]
		if !ok {
			return nil, fmt.Errorf("archive entry is not declared in manifest: %q", hdr.Name)
		}
		if seen[hdr.Name] {
			return nil, fmt.Errorf("duplicate archive entry: %q", hdr.Name)
		}
		if hdr.Size != entry.SizeBytes {
			return nil, fmt.Errorf("size mismatch for %q", hdr.Name)
		}
		if !allowedDataPaths[hdr.Name] {
			return nil, fmt.Errorf("archive path is not whitelisted: %q", hdr.Name)
		}
		target := filepath.Join(destDir, filepath.FromSlash(hdr.Name))
		rel, rerr := filepath.Rel(destDir, target)
		if rerr != nil || rel == "." || rel == ".." || strings.HasPrefix(rel, ".."+string(os.PathSeparator)) || filepath.IsAbs(rel) {
			return nil, fmt.Errorf("archive path escapes destination: %q", hdr.Name)
		}
		if derr := os.MkdirAll(filepath.Dir(target), 0o700); derr != nil {
			return nil, fmt.Errorf("create archive directory: %w", derr)
		}
		f, oerr := os.OpenFile(target, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
		if oerr != nil {
			return nil, fmt.Errorf("create archive file %q: %w", hdr.Name, oerr)
		}
		created = append(created, target)
		h := sha256.New()
		n, cerr := io.Copy(io.MultiWriter(f, h), tr)
		if cerr == nil && n != entry.SizeBytes {
			cerr = errors.New("short read")
		}
		if chmodErr := f.Chmod(0o600); cerr == nil {
			cerr = chmodErr
		}
		if syncErr := f.Sync(); cerr == nil {
			cerr = syncErr
		}
		if closeErr := f.Close(); cerr == nil {
			cerr = closeErr
		}
		if cerr != nil {
			return nil, fmt.Errorf("extract %q: %w", hdr.Name, cerr)
		}
		if got := hex.EncodeToString(h.Sum(nil)); !strings.EqualFold(got, entry.SHA256) {
			return nil, fmt.Errorf("checksum mismatch for %q", hdr.Name)
		}
		seen[hdr.Name] = true
	}
	for _, e := range m.Entries {
		if !seen[e.Path] {
			return nil, fmt.Errorf("archive is missing declared entry: %q", e.Path)
		}
	}
	return m, nil
}

type maxBytesReader struct {
	r         io.Reader
	remaining int64
}

func (m *maxBytesReader) Read(p []byte) (int, error) {
	if m.remaining <= 0 {
		return 0, errors.New("archive exceeds the maximum decompressed size")
	}
	if int64(len(p)) > m.remaining {
		p = p[:m.remaining]
	}
	n, err := m.r.Read(p)
	m.remaining -= int64(n)
	return n, err
}
