package backup

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/mkzhou1991/micro-ops/internal/ids"
)

// BackupOptions contains everything needed to build one platform backup. It
// is also usable from tests without an api.Server.
type BackupOptions struct {
	DataDir           string
	BackupDir         string
	DatabaseURL       string
	VMURL             string
	MetricsBackend    string
	PrometheusDataDir string
	MasterKey         []byte
	MasterKeyInjected bool
	AppVersion        string
	ScrapeInterval    time.Duration
	HeartbeatTimeout  time.Duration
	EvalInterval      time.Duration
	ProbeTick         time.Duration
	AIEnabled         bool
	Pool              *pgxpool.Pool
	Passphrase        []byte
	CreatedBy         string
	StartedAt         time.Time
	ID                string
}

type backupArtifact struct {
	ID            string
	Dir           string
	FileName      string
	SizeBytes     int64
	SHA256        string
	Manifest      *Manifest
	ManifestBytes []byte
	StartedAt     time.Time
	FinishedAt    time.Time
	CreatedBy     string
}

type appConfigSummary struct {
	AppVersion              string  `json:"app_version,omitempty"`
	ScrapeIntervalSeconds   float64 `json:"scrape_interval_seconds"`
	HeartbeatTimeoutSeconds float64 `json:"heartbeat_timeout_seconds"`
	EvalIntervalSeconds     float64 `json:"eval_interval_seconds"`
	ProbeTickSeconds        float64 `json:"probe_tick_seconds"`
	AIEnabled               bool    `json:"ai_enabled"`
}

var countedTables = []string{
	"config.users",
	"config.hosts",
	"config.agent_certs",
	"jobs.jobs",
	"audit.audit_events",
	"config.alert_instances",
	"ai.conversations",
	"public.schema_migrations",
}

// executeBackup produces the encrypted backup file. It never writes a plain
// backup and never persists or logs the passphrase. Returned errors are
// sanitized and safe to store/return.
func executeBackup(ctx context.Context, opts BackupOptions) (*backupArtifact, *CodedError) {
	if len(opts.Passphrase) == 0 {
		return nil, codedError(422, "backup_passphrase_required", "需要提供备份口令", "", ErrPassphraseRequired)
	}
	if opts.ID == "" {
		opts.ID = ids.New("bk")
	}
	started := opts.StartedAt
	if started.IsZero() {
		started = time.Now().UTC()
	}
	dataDir := strings.TrimSpace(opts.DataDir)
	backupDir := strings.TrimSpace(opts.BackupDir)
	if backupDir == "" && dataDir != "" {
		backupDir = filepath.Join(dataDir, "backups")
	}
	if backupDir == "" {
		return nil, codedError(500, "backup_failed", "备份目录未配置", "", nil)
	}
	dbURL := opts.DatabaseURL
	secrets := []string{dbURL, databasePassword(dbURL)}

	pgDump, err := resolveTool("MICROMGR_PG_DUMP", "pg_dump")
	if err != nil {
		return nil, codedError(503, "pg_dump_unavailable", "pg_dump 不可用，无法执行备份",
			"未找到 pg_dump（可通过 MICROMGR_PG_DUMP 指定路径）", err)
	}
	if strings.TrimSpace(dbURL) == "" {
		return nil, codedError(500, "backup_failed", "PostgreSQL 连接串未配置", "", nil)
	}
	if dataDir == "" {
		return nil, codedError(500, "backup_failed", "数据目录未配置", "", nil)
	}
	if _, err := validateVMBase(opts.VMURL); err != nil {
		return nil, codedError(503, "vm_unavailable", "VictoriaMetrics 不可用，备份已中止", err.Error(), err)
	}
	for _, rel := range []string{"pki/ca.crt", "pki/ca.key"} {
		fi, statErr := os.Stat(filepath.Join(dataDir, filepath.FromSlash(rel)))
		if statErr != nil || !fi.Mode().IsRegular() {
			return nil, codedError(500, "backup_failed", "PKI 材料缺失或不可读", "缺少 "+rel, statErr)
		}
	}

	if err := os.MkdirAll(backupDir, 0o700); err != nil {
		return nil, codedError(500, "backup_failed", "创建备份目录失败", "", err)
	}
	tmpRoot := filepath.Join(backupDir, "tmp")
	if err := os.MkdirAll(tmpRoot, 0o700); err != nil {
		tmpRoot = os.TempDir()
	}
	tempDir, err := os.MkdirTemp(tmpRoot, "backup-*")
	if err != nil {
		return nil, codedError(500, "backup_failed", "创建备份临时目录失败", "", err)
	}
	_ = os.Chmod(tempDir, 0o700)
	defer os.RemoveAll(tempDir)
	for _, sub := range []string{"db", "vm", "pki", "keys", "anchors", "config"} {
		if err := os.MkdirAll(filepath.Join(tempDir, sub), 0o700); err != nil {
			return nil, codedError(500, "backup_failed", "创建备份临时目录失败", "", err)
		}
	}

	// PKI: copy the real CA cert and private key.
	for _, rel := range []string{"pki/ca.crt", "pki/ca.key"} {
		raw, readErr := readRegularFile(filepath.Join(dataDir, filepath.FromSlash(rel)))
		if readErr != nil {
			return nil, codedError(500, "backup_failed", "PKI 材料缺失或不可读", "无法读取 "+rel, readErr)
		}
		if writeErr := writeFile600(filepath.Join(tempDir, filepath.FromSlash(rel)), raw); writeErr != nil {
			return nil, codedError(500, "backup_failed", "写入 PKI 材料失败", "", writeErr)
		}
	}

	// Master key: prefer the active injected key; otherwise copy the real file.
	injected := false
	var masterOut []byte
	masterPath := filepath.Join(dataDir, "keys", "master.key")
	fileRaw, fileErr := readRegularFile(masterPath)
	switch {
	case opts.MasterKeyInjected && len(opts.MasterKey) == 32:
		masterOut = []byte(base64.StdEncoding.EncodeToString(opts.MasterKey) + "\n")
		injected = true
	case fileErr == nil:
		key, decodeErr := decodeMasterKey(fileRaw)
		if decodeErr != nil {
			return nil, codedError(500, "backup_failed", "主密钥文件格式无效", "", decodeErr)
		}
		zeroBytes(key)
		masterOut = fileRaw
	case len(opts.MasterKey) == 32:
		masterOut = []byte(base64.StdEncoding.EncodeToString(opts.MasterKey) + "\n")
		injected = true
	default:
		return nil, codedError(500, "backup_failed", "主密钥不可用", "缺少 keys/master.key 且未提供注入主密钥", fileErr)
	}
	if err := writeFile600(filepath.Join(tempDir, "keys", "master.key"), masterOut); err != nil {
		return nil, codedError(500, "backup_failed", "写入主密钥失败", "", err)
	}
	zeroBytes(masterOut)

	// Latest audit anchor file, if any.
	anchorsIncluded := false
	anchorSrc, err := selectAnchorFile(filepath.Join(dataDir, "anchors"))
	if err != nil {
		return nil, codedError(500, "backup_failed", "读取审计锚点失败", "", err)
	}
	if anchorSrc != "" {
		raw, readErr := readRegularFile(anchorSrc)
		if readErr != nil {
			return nil, codedError(500, "backup_failed", "读取审计锚点失败", "", readErr)
		}
		if writeErr := writeFile600(filepath.Join(tempDir, "anchors", "latest.json"), raw); writeErr != nil {
			return nil, codedError(500, "backup_failed", "写入审计锚点失败", "", writeErr)
		}
		anchorsIncluded = true
	}

	// Non-sensitive configuration summary.
	summary := appConfigSummary{
		AppVersion:              opts.AppVersion,
		ScrapeIntervalSeconds:   opts.ScrapeInterval.Seconds(),
		HeartbeatTimeoutSeconds: opts.HeartbeatTimeout.Seconds(),
		EvalIntervalSeconds:     opts.EvalInterval.Seconds(),
		ProbeTickSeconds:        opts.ProbeTick.Seconds(),
		AIEnabled:               opts.AIEnabled,
	}
	appRaw, err := json.MarshalIndent(summary, "", "  ")
	if err != nil {
		return nil, codedError(500, "backup_failed", "生成配置摘要失败", "", err)
	}
	appRaw = append(appRaw, '\n')
	if err := writeFile600(filepath.Join(tempDir, "config", "app.json"), appRaw); err != nil {
		return nil, codedError(500, "backup_failed", "写入配置摘要失败", "", err)
	}

	// PostgreSQL custom-format dump.
	dumpRel := "db/micromgr.dump"
	dumpPath := filepath.Join(tempDir, filepath.FromSlash(dumpRel))
	if err := runPgDump(ctx, pgDump, dumpPath, dbURL); err != nil {
		detail := SanitizeMessage(err.Error(), secrets...)
		return nil, codedError(500, "backup_failed", "PostgreSQL 备份失败", detail, err)
	}
	dumpInfo, err := os.Stat(dumpPath)
	if err != nil || !dumpInfo.Mode().IsRegular() || dumpInfo.Size() == 0 {
		return nil, codedError(500, "backup_failed", "PostgreSQL 备份失败", "pg_dump 未生成有效转储文件", err)
	}

	// Metrics snapshot streamed to disk. VictoriaMetrics uses its native export
	// API; Prometheus uses an admin API snapshot archived as tar.gz. Either way
	// the archive member is vm/export.native and failure is fatal.
	vmRel := "vm/export.native"
	vmPath := filepath.Join(tempDir, filepath.FromSlash(vmRel))
	backend := normalizeMetricsBackend(opts.MetricsBackend)
	var vmBytes int64
	var promInfo *PrometheusInfo
	if backend == "prometheus" {
		snapName, size, snapErr := exportPrometheusSnapshot(ctx, opts.VMURL, opts.PrometheusDataDir, vmPath)
		if snapErr != nil {
			return nil, codedError(503, "vm_unavailable", "Prometheus 指标快照备份失败，备份已中止",
				SanitizeMessage(snapErr.Error(), secrets...), snapErr)
		}
		vmBytes = size
		promInfo = &PrometheusInfo{SnapshotName: snapName, ArchiveFormat: promSnapshotVersion, ExportBytes: size}
	} else {
		vmBytes, err = exportVMNative(ctx, opts.VMURL, vmPath)
		if err != nil {
			var vmErr *VMUnavailableError
			if errors.As(err, &vmErr) {
				return nil, codedError(503, "vm_unavailable", "VictoriaMetrics 导出失败，备份已中止",
					SanitizeMessage(vmErr.Error(), secrets...), err)
			}
			return nil, codedError(500, "backup_failed", "VictoriaMetrics 导出写入失败",
				SanitizeMessage(err.Error(), secrets...), err)
		}
	}

	dbInfo := DBInfo{DumpBytes: dumpInfo.Size()}
	if opts.Pool != nil {
		versions, listErr := listSchemaMigrations(ctx, opts.Pool)
		if listErr == nil {
			dbInfo.SchemaMigrations = versions
			dbInfo.SchemaMigrationCount = len(versions)
		}
		dbInfo.Counts = collectTableCounts(ctx, opts.Pool)
	}

	relPaths := []string{"db/micromgr.dump", "vm/export.native", "pki/ca.crt", "pki/ca.key", "keys/master.key"}
	if anchorsIncluded {
		relPaths = append(relPaths, "anchors/latest.json")
	}
	relPaths = append(relPaths, "config/app.json")
	m := &Manifest{
		Format:     ManifestFormat,
		Version:    ManifestVersion,
		CreatedAt:  started.UTC(),
		CreatedBy:  opts.CreatedBy,
		AppVersion: opts.AppVersion,
		Include: IncludeSet{
			PgDump:    true,
			VMExport:  true,
			PKI:       true,
			MasterKey: true,
			Anchors:   anchorsIncluded,
		},
		DB:             dbInfo,
		VM:             VMInfo{ExportBytes: vmBytes},
		MetricsBackend: backend,
		Prometheus:     promInfo,
		MasterKey:      KeyInfo{Injected: injected},
	}
	for _, rel := range relPaths {
		entry, entryErr := fileEntry(tempDir, rel)
		if entryErr != nil {
			return nil, codedError(500, "backup_failed", "生成备份清单失败", "", entryErr)
		}
		m.Entries = append(m.Entries, entry)
	}
	if err := ValidateManifest(m, DefaultLimits()); err != nil {
		return nil, codedError(500, "backup_failed", "生成备份清单失败", "", err)
	}
	manifestBytes, err := MarshalManifest(m)
	if err != nil {
		return nil, codedError(500, "backup_failed", "生成备份清单失败", "", err)
	}

	archivePath := filepath.Join(tempDir, "archive.tar.gz")
	af, err := os.OpenFile(archivePath, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return nil, codedError(500, "backup_failed", "打包备份失败", "", err)
	}
	archiveErr := CreateArchiveFromDir(af, tempDir, m)
	if closeErr := af.Close(); archiveErr == nil {
		archiveErr = closeErr
	}
	if archiveErr != nil {
		return nil, codedError(500, "backup_failed", "打包备份失败", SanitizeMessage(archiveErr.Error(), secrets...), archiveErr)
	}
	plaintext, err := os.ReadFile(archivePath)
	if err != nil {
		return nil, codedError(500, "backup_failed", "读取备份归档失败", "", err)
	}
	ciphertext, err := EncryptBackup(opts.Passphrase, plaintext)
	zeroBytes(plaintext)
	if err != nil {
		return nil, codedError(500, "backup_failed", "加密备份失败", "", err)
	}
	sum := sha256.Sum256(ciphertext)
	digest := hex.EncodeToString(sum[:])

	fileName := fmt.Sprintf("backup_%s_%s.mobk", started.UTC().Format("20060102T150405Z"), opts.ID)
	finalPath := filepath.Join(backupDir, fileName)
	f, err := os.OpenFile(finalPath, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		if errors.Is(err, os.ErrExist) {
			return nil, codedError(500, "backup_failed", "备份文件名冲突，拒绝覆盖已有文件", "", err)
		}
		return nil, codedError(500, "backup_failed", "写入备份文件失败", "", err)
	}
	writeErr := writeAndCloseNewFile(f, ciphertext)
	if writeErr != nil {
		_ = os.Remove(finalPath)
		return nil, codedError(500, "backup_failed", "写入备份文件失败", "", writeErr)
	}
	finished := time.Now().UTC()
	return &backupArtifact{
		ID:            opts.ID,
		Dir:           backupDir,
		FileName:      fileName,
		SizeBytes:     int64(len(ciphertext)),
		SHA256:        digest,
		Manifest:      m,
		ManifestBytes: manifestBytes,
		StartedAt:     started.UTC(),
		FinishedAt:    finished,
		CreatedBy:     opts.CreatedBy,
	}, nil
}

func writeAndCloseNewFile(f *os.File, data []byte) error {
	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Chmod(0o600); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		return err
	}
	return f.Close()
}

// writeFile600 creates a new file (never overwriting an existing one).
func writeFile600(path string, data []byte) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	return writeAndCloseNewFile(f, data)
}

func readRegularFile(path string) ([]byte, error) {
	fi, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	if !fi.Mode().IsRegular() {
		return nil, errors.New("not a regular file")
	}
	return os.ReadFile(path)
}

// selectAnchorFile returns the newest regular file directly under dir, or ""
// when the directory does not exist or contains no regular files.
func selectAnchorFile(dir string) (string, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		if os.IsNotExist(err) {
			return "", nil
		}
		return "", err
	}
	var best string
	var bestTime time.Time
	for _, ent := range entries {
		if ent.IsDir() {
			continue
		}
		info, infoErr := ent.Info()
		if infoErr != nil {
			continue
		}
		if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
			continue
		}
		if best == "" || info.ModTime().After(bestTime) ||
			(info.ModTime().Equal(bestTime) && ent.Name() > best) {
			best = ent.Name()
			bestTime = info.ModTime()
		}
	}
	if best == "" {
		return "", nil
	}
	return filepath.Join(dir, best), nil
}

func listSchemaMigrations(ctx context.Context, pool *pgxpool.Pool) ([]string, error) {
	rows, err := pool.Query(ctx, `SELECT version FROM public.schema_migrations ORDER BY version`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var v string
		if err := rows.Scan(&v); err != nil {
			return nil, err
		}
		out = append(out, v)
	}
	return out, rows.Err()
}

func collectTableCounts(ctx context.Context, pool *pgxpool.Pool) map[string]int64 {
	out := make(map[string]int64, len(countedTables))
	for _, tbl := range countedTables {
		var n int64
		if err := pool.QueryRow(ctx, "SELECT count(*) FROM "+tbl).Scan(&n); err == nil {
			out[tbl] = n
		}
	}
	if len(out) == 0 {
		return nil
	}
	return out
}
