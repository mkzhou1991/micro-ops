package backup

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"path"
	"path/filepath"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/mkzhou1991/micro-ops/internal/audit"
)

// RestoreOptions configures a restore into a new environment via micromgrctl.
type RestoreOptions struct {
	BackupPath    string
	Passphrase    []byte
	DatabaseURL   string
	DataDir       string
	VMURL         string
	PrometheusDir string
	// PrometheusUID/GID set ownership of the extracted Prometheus data tree so
	// an unprivileged Prometheus (the official image runs as nobody 65534) can
	// open blocks and create lock/WAL/query files. Both zero skip chown.
	PrometheusUID int
	PrometheusGID int
}

// RestoreResult is the verification summary printed by micromgrctl.
type RestoreResult struct {
	Status   string              `json:"status"`
	Steps    []Step              `json:"steps"`
	Manifest *Manifest           `json:"manifest,omitempty"`
	Audit    *audit.VerifyResult `json:"audit,omitempty"`
	Counts   map[string]int64    `json:"counts,omitempty"`
	VMImport string              `json:"vm_import,omitempty"`
	Notes    string              `json:"notes,omitempty"`
}

// RestoreToNewEnvironment restores a backup into an existing empty database
// and a new/existing-but-compatible data directory. It never drops or alters
// the target database when it is non-empty, never overwrites differing key
// files and always cleans its temporary extraction directory.
func RestoreToNewEnvironment(ctx context.Context, opts RestoreOptions) (res *RestoreResult, err error) {
	if strings.TrimSpace(opts.BackupPath) == "" {
		return nil, errors.New("backup path is required")
	}
	if len(opts.Passphrase) == 0 {
		return nil, ErrPassphraseRequired
	}
	if strings.TrimSpace(opts.DatabaseURL) == "" {
		return nil, errors.New("database url is required")
	}
	if strings.TrimSpace(opts.DataDir) == "" {
		return nil, errors.New("data dir is required")
	}
	res = &RestoreResult{Steps: make([]Step, 0), VMImport: "skipped"}
	var tempDir string
	var targetPool *pgxpool.Pool
	secrets := []string{opts.DatabaseURL, databasePassword(opts.DatabaseURL)}

	defer func() {
		cleanupStart := time.Now()
		var errs []string
		if targetPool != nil {
			targetPool.Close()
			targetPool = nil
		}
		if tempDir != "" {
			if removeErr := os.RemoveAll(tempDir); removeErr != nil {
				errs = append(errs, "清理临时目录失败")
			}
		}
		if len(errs) > 0 {
			res.Steps = append(res.Steps, Step{Name: "cleanup", Status: StepFailed,
				Detail: strings.Join(errs, "; "), DurationMS: time.Since(cleanupStart).Milliseconds()})
		} else {
			detail := "已清理恢复临时目录"
			if tempDir == "" {
				detail = "未产生临时目录"
			}
			res.Steps = append(res.Steps, Step{Name: "cleanup", Status: StepPassed,
				Detail: detail, DurationMS: time.Since(cleanupStart).Milliseconds()})
		}
		res.Status = statusFromSteps(res.Steps)
		passed, skipped, failed := countStepStatuses(res.Steps)
		if failed == 0 {
			if skipped > 0 {
				res.Notes = fmt.Sprintf("恢复完成：%d 步通过，%d 步跳过", passed, skipped)
			} else {
				res.Notes = fmt.Sprintf("恢复完成：%d 步全部通过", passed)
			}
		} else {
			res.Notes = fmt.Sprintf("恢复失败：%d 步失败（%s），%d 步通过，%d 步跳过",
				failed, strings.Join(failedStepNames(res.Steps), ", "), passed, skipped)
		}
		if res.Status == "success" {
			err = nil
		} else if err == nil {
			err = errors.New(res.Notes)
		}
	}()

	run := func(name string, fn func(context.Context) (string, string)) bool {
		start := time.Now()
		status, detail := fn(ctx)
		res.Steps = append(res.Steps, Step{Name: name, Status: status,
			Detail: SanitizeMessage(detail, secrets...), DurationMS: time.Since(start).Milliseconds()})
		return status != StepFailed
	}

	var plaintext []byte
	var manifest *Manifest
	if !run("backup_decrypt", func(context.Context) (string, string) {
		fi, statErr := os.Stat(opts.BackupPath)
		if statErr != nil || !fi.Mode().IsRegular() {
			return StepFailed, "备份文件不存在或不是普通文件"
		}
		raw, readErr := os.ReadFile(opts.BackupPath)
		if readErr != nil {
			return StepFailed, "无法读取备份文件"
		}
		pt, decErr := DecryptBackup(opts.Passphrase, raw)
		if decErr != nil {
			switch {
			case errors.Is(decErr, ErrDecryptFailed):
				return StepFailed, "解密失败：口令错误或备份已损坏"
			case errors.Is(decErr, ErrPassphraseRequired):
				return StepFailed, "未提供备份口令"
			default:
				return StepFailed, "解密失败：备份文件格式无效或已损坏"
			}
		}
		plaintext = pt
		return StepPassed, fmt.Sprintf("备份文件解密成功（密文 %d 字节）", len(raw))
	}) {
		return
	}
	defer zeroBytes(plaintext)

	if !run("archive_verify", func(context.Context) (string, string) {
		dir, mkErr := os.MkdirTemp("", "micromgr-restore-*")
		if mkErr != nil {
			return StepFailed, "创建隔离临时目录失败"
		}
		tempDir = dir
		_ = os.Chmod(dir, 0o700)
		m, extErr := ExtractArchive(plaintext, tempDir, DefaultLimits())
		if extErr != nil {
			return StepFailed, "备份包校验失败：" + extErr.Error()
		}
		manifest = m
		res.Manifest = m
		return StepPassed, fmt.Sprintf("已校验 manifest 并解包 %d 个文件", len(m.Entries))
	}) {
		return
	}

	if !run("target_database_empty", func(c context.Context) (string, string) {
		if checkErr := checkTargetDatabaseEmpty(c, opts.DatabaseURL); checkErr != nil {
			return StepFailed, checkErr.Error()
		}
		return StepPassed, "目标数据库为空（无 config/jobs/audit/ai schema 且无用户表），允许恢复"
	}) {
		return
	}

	var pgRestoreBin string
	if !run("pg_restore_available", func(context.Context) (string, string) {
		bin, toolErr := resolveTool("MICROMGR_PG_RESTORE", "pg_restore")
		if toolErr != nil {
			return StepFailed, "pg_restore_unavailable：未找到 pg_restore（可通过 MICROMGR_PG_RESTORE 指定路径）"
		}
		pgRestoreBin = bin
		return StepPassed, "pg_restore 可用"
	}) {
		return
	}

	if !run("database_restore", func(c context.Context) (string, string) {
		if _, ok := manifestEntry(manifest, "db/micromgr.dump"); !ok {
			return StepFailed, "备份包 manifest 缺少 db/micromgr.dump"
		}
		dumpPath := filepath.Join(tempDir, "db", "micromgr.dump")
		if fi, statErr := os.Stat(dumpPath); statErr != nil || !fi.Mode().IsRegular() {
			return StepFailed, "备份包缺少数据库转储文件"
		}
		if restoreErr := runPgRestore(c, pgRestoreBin, dumpPath, opts.DatabaseURL); restoreErr != nil {
			return StepFailed, "pg_restore 恢复失败：" + SanitizeMessage(restoreErr.Error(), secrets...) +
				"（目标数据库可能残留部分对象，请清理后重试）"
		}
		return StepPassed, "已将 db/micromgr.dump 恢复到目标数据库"
	}) {
		return
	}

	if !run("core_tables", func(c context.Context) (string, string) {
		pool, poolErr := pgxpool.New(c, opts.DatabaseURL)
		if poolErr != nil {
			return StepFailed, "打开目标数据库连接池失败"
		}
		targetPool = pool
		if pingErr := pool.Ping(c); pingErr != nil {
			return StepFailed, "连接目标数据库失败：" + SanitizeMessage(pingErr.Error(), secrets...)
		}
		report, verifyErr := verifyCoreTables(c, targetPool)
		if verifyErr != nil {
			return StepFailed, verifyErr.Error()
		}
		res.Counts = report.Counts
		return StepPassed, report.Detail
	}) {
		return
	}

	if !run("audit_chain", func(c context.Context) (string, string) {
		vr, verifyErr := audit.Verify(c, targetPool)
		if verifyErr != nil {
			return StepFailed, "审计链校验执行失败"
		}
		if !vr.Valid {
			return StepFailed, fmt.Sprintf("审计 hash-chain 校验失败（first_bad_seq=%d）：%s", vr.FirstBadSeq, vr.Message)
		}
		auditCopy := vr
		res.Audit = &auditCopy
		return StepPassed, fmt.Sprintf("审计 hash-chain 校验通过：checked=%d head_seq=%d", vr.Checked, vr.HeadSeq)
	}) {
		return
	}

	if !run("master_key_and_ciphertext", func(c context.Context) (string, string) {
		raw, readErr := os.ReadFile(filepath.Join(tempDir, "keys", "master.key"))
		if readErr != nil {
			return StepFailed, "备份包缺少 keys/master.key"
		}
		key, decErr := decodeMasterKey(raw)
		if decErr != nil {
			return StepFailed, "主密钥格式无效（需为 32 字节 base64）"
		}
		defer zeroBytes(key)
		return verifyMasterKeyAgainstDB(c, targetPool, key)
	}) {
		return
	}

	if !run("ca_and_agent_certs", func(c context.Context) (string, string) {
		certPEM, readErr := os.ReadFile(filepath.Join(tempDir, "pki", "ca.crt"))
		if readErr != nil {
			return StepFailed, "备份包缺少 pki/ca.crt"
		}
		return verifyCAAndAgentCerts(c, targetPool, certPEM)
	}) {
		return
	}

	if !run("data_files", func(context.Context) (string, string) {
		written, writeErr := installRestoredData(tempDir, opts.DataDir)
		if writeErr != nil {
			return StepFailed, writeErr.Error()
		}
		return StepPassed, "已写入新数据目录（文件权限 0600）：" + strings.Join(written, ", ")
	}) {
		return
	}

	_ = run("vm_import", func(c context.Context) (string, string) {
		if normalizeMetricsBackend(manifest.MetricsBackend) == "prometheus" {
			size, verifyErr := verifyVMExportFile(tempDir, manifest)
			if verifyErr != nil {
				res.VMImport = "failed"
				return StepFailed, verifyErr.Error()
			}
			dir := strings.TrimSpace(opts.PrometheusDir)
			if dir == "" {
				res.VMImport = "skipped"
				return StepSkipped, fmt.Sprintf("备份包含 Prometheus TSDB 快照归档（%d 字节）；未提供 --prometheus-dir，跳过解包（vm/export.native 保留在备份包内，未修改任何 Prometheus 数据目录）", size)
			}
			if extractErr := extractPrometheusSnapshot(filepath.Join(tempDir, "vm", "export.native"), dir); extractErr != nil {
				res.VMImport = "failed"
				return StepFailed, "Prometheus 快照解包失败：" + extractErr.Error()
			}
			if chownErr := applyPrometheusOwnership(dir, opts.PrometheusUID, opts.PrometheusGID); chownErr != nil {
				res.VMImport = "failed"
				return StepFailed, "Prometheus 数据目录归属调整失败（请以 root 运行或指定 --prometheus-uid/--prometheus-gid）：" + chownErr.Error()
			}
			res.VMImport = "prometheus_extracted"
			return StepPassed, fmt.Sprintf("已将 Prometheus TSDB 快照归档（%d 字节）解包到新的数据目录 %s；请先确认目标目录为空并以相同 Prometheus 版本启动新实例", size, dir)
		}
		vmURL := strings.TrimSpace(opts.VMURL)
		if vmURL == "" {
			res.VMImport = "skipped"
			return StepSkipped, "未提供 --vm-url，跳过 VictoriaMetrics 导入（vm/export.native 保留在备份包内，未修改任何 VM）"
		}
		size, verifyErr := verifyVMExportFile(tempDir, manifest)
		if verifyErr != nil {
			res.VMImport = "failed"
			return StepFailed, verifyErr.Error()
		}
		if importErr := importVMNative(c, vmURL, filepath.Join(tempDir, "vm", "export.native")); importErr != nil {
			res.VMImport = "failed"
			return StepFailed, "VictoriaMetrics 导入失败：" + importErr.Error()
		}
		res.VMImport = "imported"
		return StepPassed, fmt.Sprintf("已将 vm/export.native（%d 字节）导入新的 VictoriaMetrics 实例", size)
	})
	return
}

// checkTargetDatabaseEmpty requires the target DB to exist and contain no
// application schemas or user relations. It never creates the database.
func checkTargetDatabaseEmpty(ctx context.Context, databaseURL string) error {
	conn, err := pgx.Connect(ctx, databaseURL)
	if err != nil {
		return errors.New("无法连接目标数据库（要求数据库已存在且为空）：" +
			SanitizeMessage(err.Error(), databaseURL, databasePassword(databaseURL)))
	}
	defer conn.Close(context.Background())
	var appSchemas int
	if err := conn.QueryRow(ctx, `SELECT (to_regnamespace('config') IS NOT NULL)::int
		+ (to_regnamespace('jobs') IS NOT NULL)::int
		+ (to_regnamespace('audit') IS NOT NULL)::int
		+ (to_regnamespace('ai') IS NOT NULL)::int`).Scan(&appSchemas); err != nil {
		return errors.New("检查目标数据库状态失败")
	}
	if appSchemas > 0 {
		return errors.New("目标数据库非空（已存在 config/jobs/audit/ai schema），拒绝覆盖")
	}
	var objects int64
	if err := conn.QueryRow(ctx, `SELECT count(*) FROM pg_class c
		JOIN pg_namespace n ON n.oid = c.relnamespace
		WHERE n.nspname NOT IN ('pg_catalog', 'information_schema')
		  AND n.nspname NOT LIKE 'pg_toast%'
		  AND c.relkind IN ('r', 'p', 'v', 'm', 'S', 'f')`).Scan(&objects); err != nil {
		return errors.New("检查目标数据库对象失败")
	}
	if objects > 0 {
		return errors.New("目标数据库非空（已存在用户表/视图/序列），拒绝覆盖")
	}
	return nil
}

// installRestoredData copies pki/keys/anchors from the verified extraction
// directory into dataDir with 0600 file permissions. Existing files with
// different contents are never overwritten.
func installRestoredData(extractDir, dataDir string) ([]string, error) {
	if strings.TrimSpace(dataDir) == "" {
		return nil, errors.New("data-dir 不能为空")
	}
	fi, err := os.Lstat(dataDir)
	if err == nil {
		if fi.Mode()&os.ModeSymlink != 0 || !fi.IsDir() {
			return nil, errors.New("data-dir 已存在且不是普通目录")
		}
	} else if os.IsNotExist(err) {
		if mkErr := os.MkdirAll(dataDir, 0o700); mkErr != nil {
			return nil, errors.New("无法创建 data-dir")
		}
	} else {
		return nil, errors.New("无法访问 data-dir")
	}

	files := []string{"pki/ca.crt", "pki/ca.key", "keys/master.key"}
	if _, statErr := os.Stat(filepath.Join(extractDir, "anchors", "latest.json")); statErr == nil {
		files = append(files, "anchors/latest.json")
	}
	type restoredFile struct {
		rel  string
		data []byte
	}
	prepared := make([]restoredFile, 0, len(files))
	for _, rel := range files {
		data, readErr := os.ReadFile(filepath.Join(extractDir, filepath.FromSlash(rel)))
		if readErr != nil {
			return nil, fmt.Errorf("备份包缺少 %s", rel)
		}
		if dirErr := ensureSafeSubdir(dataDir, path.Dir(rel)); dirErr != nil {
			return nil, fmt.Errorf("数据目录路径不安全：%s", path.Dir(rel))
		}
		dst := filepath.Join(dataDir, filepath.FromSlash(rel))
		if existing, existErr := os.ReadFile(dst); existErr == nil {
			if !bytes.Equal(existing, data) {
				return nil, fmt.Errorf("拒绝覆盖已有不同的密钥/证书文件：%s", rel)
			}
		} else if !os.IsNotExist(existErr) {
			return nil, fmt.Errorf("无法读取目标文件：%s", rel)
		}
		prepared = append(prepared, restoredFile{rel: rel, data: data})
	}
	// All conflict checks passed before the first write.
	written := make([]string, 0, len(prepared))
	for _, item := range prepared {
		dst := filepath.Join(dataDir, filepath.FromSlash(item.rel))
		if _, existErr := os.Stat(dst); existErr == nil {
			if chmodErr := os.Chmod(dst, 0o600); chmodErr != nil {
				return nil, fmt.Errorf("无法设置文件权限：%s", item.rel)
			}
			written = append(written, item.rel)
			continue
		} else if !os.IsNotExist(existErr) {
			return nil, fmt.Errorf("无法读取目标文件：%s", item.rel)
		}
		f, openErr := os.OpenFile(dst, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
		if openErr != nil {
			if os.IsExist(openErr) {
				return nil, fmt.Errorf("拒绝覆盖已有文件：%s", item.rel)
			}
			return nil, fmt.Errorf("无法写入文件：%s", item.rel)
		}
		if writeErr := writeAndCloseNewFile(f, item.data); writeErr != nil {
			_ = os.Remove(dst)
			return nil, fmt.Errorf("无法写入文件：%s", item.rel)
		}
		written = append(written, item.rel)
	}
	return written, nil
}

// ensureSafeSubdir walks relative directory components below base, creating
// missing directories with 0700 and rejecting symlinks/non-directories.
func ensureSafeSubdir(base, relDir string) error {
	if relDir == "." || relDir == "" {
		return nil
	}
	cur := base
	for _, part := range strings.Split(relDir, "/") {
		if part == "" || part == "." || part == ".." {
			return errors.New("invalid directory component")
		}
		cur = filepath.Join(cur, part)
		fi, err := os.Lstat(cur)
		if os.IsNotExist(err) {
			if mkErr := os.Mkdir(cur, 0o700); mkErr != nil {
				return mkErr
			}
			continue
		}
		if err != nil {
			return err
		}
		if fi.Mode()&os.ModeSymlink != 0 || !fi.IsDir() {
			return errors.New("unsafe directory component")
		}
	}
	return nil
}
