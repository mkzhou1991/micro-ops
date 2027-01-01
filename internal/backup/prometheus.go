package backup

import (
	"archive/tar"
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"
)

// promSnapshotNameRE accepts only the timestamp-like snapshot names generated
// by Prometheus, preventing path traversal via a malicious API response.
var promSnapshotNameRE = regexp.MustCompile(`^[A-Za-z0-9_.-]{1,128}$`)

const (
	promSnapshotAPITimeout = 2 * time.Minute
	promSnapshotVersion    = "tsdb-snapshot-tar.gz"
)

// normalizeMetricsBackend maps configuration aliases. Empty defaults to
// VictoriaMetrics to preserve backups produced by existing deployments.
func normalizeMetricsBackend(raw string) string {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "prometheus", "prom":
		return "prometheus"
	default:
		return "victoriametrics"
	}
}

// exportPrometheusSnapshot calls Prometheus's admin snapshot API, then streams
// the immutable snapshot directory into destPath as a gzip-compressed tar of
// TSDB files. The snapshot is a consistent point-in-time copy including the
// head block. PrometheusDataDir must point at the Prometheus data directory as
// seen by the control plane (normally a read-only volume mount).
func exportPrometheusSnapshot(ctx context.Context, baseURL, dataDir, destPath string) (snapshotName string, size int64, err error) {
	base, err := validateVMBase(baseURL)
	if err != nil {
		return "", 0, err
	}
	dataDir = strings.TrimSpace(dataDir)
	if dataDir == "" {
		return "", 0, errors.New("未配置 Prometheus 数据目录（MICROMGR_PROMETHEUS_DATA_DIR），无法打包快照；请将 Prometheus 数据卷只读挂载到控制面")
	}

	cctx, cancel := context.WithTimeout(ctx, promSnapshotAPITimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(cctx, http.MethodPost, base+"/api/v1/admin/tsdb/snapshot", nil)
	if err != nil {
		return "", 0, errors.New("Prometheus 快照请求构造失败")
	}
	client := newVMHTTPClient()
	defer client.CloseIdleConnections()
	resp, err := client.Do(req)
	if err != nil {
		if cctx.Err() == context.DeadlineExceeded {
			return "", 0, errors.New("Prometheus 快照 API 超时")
		}
		return "", 0, errors.New("Prometheus 不可达或无法创建快照（请确认已启用 --web.enable-admin-api）")
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode/100 != 2 {
		return "", 0, fmt.Errorf("Prometheus 快照 API 返回 HTTP %d", resp.StatusCode)
	}
	var parsed struct {
		Status string `json:"status"`
		Error  string `json:"error"`
		Data   struct {
			Name string `json:"name"`
		} `json:"data"`
	}
	if err := json.Unmarshal(body, &parsed); err != nil {
		return "", 0, errors.New("Prometheus 快照 API 响应不是合法 JSON")
	}
	if parsed.Status != "success" || !promSnapshotNameRE.MatchString(parsed.Data.Name) {
		return "", 0, errors.New("Prometheus 快照 API 未返回合法快照名称")
	}
	snapName := parsed.Data.Name
	snapDir := filepath.Join(dataDir, "snapshots", snapName)
	info, statErr := os.Stat(snapDir)
	if statErr != nil || !info.IsDir() {
		return "", 0, errors.New("Prometheus 快照目录在控制面不可访问：请将 Prometheus 数据目录只读挂载至 MICROMGR_PROMETHEUS_DATA_DIR")
	}

	f, err := os.OpenFile(destPath, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return "", 0, errors.New("创建指标快照归档临时文件失败")
	}
	gz := gzip.NewWriter(f)
	tw := tar.NewWriter(gz)
	walkErr := filepath.WalkDir(snapDir, func(p string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if p == snapDir {
			return nil
		}
		rel, err := filepath.Rel(snapDir, p)
		if err != nil {
			return err
		}
		rel = filepath.ToSlash(rel)
		info, err := d.Info()
		if err != nil {
			return err
		}
		if info.Mode()&os.ModeSymlink != 0 || (!info.IsDir() && !info.Mode().IsRegular()) {
			return nil
		}
		hdr, err := tar.FileInfoHeader(info, "")
		if err != nil {
			return err
		}
		if info.IsDir() {
			hdr.Name = rel + "/"
			return tw.WriteHeader(hdr)
		}
		hdr.Name = rel
		hdr.Mode = 0o600
		hdr.Uid, hdr.Gid = 0, 0
		hdr.Uname, hdr.Gname = "", ""
		if err := tw.WriteHeader(hdr); err != nil {
			return err
		}
		src, err := os.Open(p)
		if err != nil {
			return err
		}
		_, copyErr := io.Copy(tw, src)
		closeErr := src.Close()
		if copyErr != nil {
			return copyErr
		}
		return closeErr
	})
	if walkErr == nil {
		walkErr = tw.Close()
	}
	if walkErr == nil {
		walkErr = gz.Close()
	}
	if walkErr == nil {
		walkErr = f.Sync()
	}
	if closeErr := f.Close(); walkErr == nil {
		walkErr = closeErr
	}
	if walkErr != nil {
		_ = os.Remove(destPath)
		return "", 0, fmt.Errorf("写入 Prometheus 快照归档失败: %w", walkErr)
	}
	fi, err := os.Stat(destPath)
	if err != nil || fi.Size() <= 0 {
		_ = os.Remove(destPath)
		return "", 0, errors.New("Prometheus 快照归档为空")
	}
	return snapName, fi.Size(), nil
}

// extractPrometheusSnapshot unpacks a TSDB snapshot tar.gz into an empty/new
// data directory. It refuses non-empty targets, symlinks and path traversal.
func extractPrometheusSnapshot(archivePath, destDir string) error {
	destDir = strings.TrimSpace(destDir)
	if destDir == "" {
		return errors.New("Prometheus 数据目录不能为空")
	}
	if fi, err := os.Lstat(destDir); err == nil {
		if fi.Mode()&os.ModeSymlink != 0 || !fi.IsDir() {
			return errors.New("目标 Prometheus 数据目录不是普通目录")
		}
		entries, readErr := os.ReadDir(destDir)
		if readErr != nil {
			return errors.New("无法读取目标 Prometheus 数据目录")
		}
		if len(entries) > 0 {
			return errors.New("目标 Prometheus 数据目录非空，拒绝覆盖")
		}
	} else if os.IsNotExist(err) {
		if mkErr := os.MkdirAll(destDir, 0o700); mkErr != nil {
			return errors.New("无法创建目标 Prometheus 数据目录")
		}
	} else {
		return errors.New("无法访问目标 Prometheus 数据目录")
	}

	f, err := os.Open(archivePath)
	if err != nil {
		return errors.New("无法打开 Prometheus 快照归档")
	}
	defer f.Close()
	gz, err := gzip.NewReader(f)
	if err != nil {
		return errors.New("Prometheus 快照归档不是合法 gzip")
	}
	defer gz.Close()
	tr := tar.NewReader(gz)
	lim := DefaultLimits()
	var total int64
	count := 0
	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return errors.New("Prometheus 快照归档已损坏")
		}
		name := strings.TrimSuffix(hdr.Name, "/")
		if name == "" || strings.HasPrefix(name, "/") || strings.HasPrefix(name, "\\") || strings.Contains(name, "\\") || strings.ContainsRune(name, 0) {
			return errors.New("Prometheus 快照归档包含非法路径")
		}
		for _, seg := range strings.Split(name, "/") {
			if seg == "" || seg == "." || seg == ".." {
				return errors.New("Prometheus 快照归档包含非法路径")
			}
		}
		if len(name) > lim.MaxPathLen {
			return errors.New("Prometheus 快照归档路径过长")
		}
		dst := filepath.Join(destDir, filepath.FromSlash(name))
		rel, relErr := filepath.Rel(destDir, dst)
		if relErr != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
			return errors.New("Prometheus 快照归档路径越界")
		}
		count++
		if count > 200000 {
			return errors.New("Prometheus 快照归档条目过多")
		}
		switch hdr.Typeflag {
		case tar.TypeDir:
			if err := os.MkdirAll(dst, 0o700); err != nil {
				return errors.New("创建 Prometheus 数据子目录失败")
			}
		case tar.TypeReg, tar.TypeRegA:
			if hdr.Size < 0 || hdr.Size > lim.MaxFileBytes || total > lim.MaxTotalBytes-hdr.Size {
				return errors.New("Prometheus 快照归档超出大小限制")
			}
			if err := os.MkdirAll(filepath.Dir(dst), 0o700); err != nil {
				return errors.New("创建 Prometheus 数据子目录失败")
			}
			out, err := os.OpenFile(dst, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
			if err != nil {
				return errors.New("写入 Prometheus 快照文件失败")
			}
			n, copyErr := io.Copy(out, io.LimitReader(tr, hdr.Size+1))
			closeErr := out.Close()
			if copyErr != nil || closeErr != nil || n != hdr.Size {
				_ = os.Remove(dst)
				return errors.New("Prometheus 快照文件不完整")
			}
			total += n
		default:
			return errors.New("Prometheus 快照归档包含不支持的条目类型")
		}
	}
	if count == 0 {
		return errors.New("Prometheus 快照归档为空")
	}
	return nil
}

// applyPrometheusOwnership recursively sets ownership of the restored data
// directory. uid/gid zero leaves the tree untouched (e.g. root-run Prometheus
// or non-POSIX test hosts). The CLI defaults to 65534:65534 for the official
// Prometheus image.
func applyPrometheusOwnership(root string, uid, gid int) error {
	if uid == 0 && gid == 0 {
		return nil
	}
	return filepath.WalkDir(root, func(p string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		return os.Lchown(p, uid, gid)
	})
}
