package backup

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/mkzhou1991/micro-ops/internal/api"
	"github.com/mkzhou1991/micro-ops/internal/audit"
)

// performDrill decrypts the backup into an isolated temporary directory,
// restores the dump into a fresh temporary database on the same PostgreSQL
// instance, runs verification steps against that isolated database, and
// always cleans up the temporary database and directory. Production schemas,
// data directories and VictoriaMetrics are never written.
func performDrill(ctx context.Context, s *api.Server, rec *backupRecord, passphrase []byte, backupDir string) (steps []Step, notes string) {
	var tempDir, tempDB, tempURL string
	var createdDB bool
	var tempPool *pgxpool.Pool

	defer func() {
		cleanupStart := time.Now()
		var errs []string
		if tempPool != nil {
			tempPool.Close()
			tempPool = nil
		}
		if createdDB && tempDB != "" {
			if err := dropTempDatabase(s.Cfg.DatabaseURL, tempDB); err != nil {
				errs = append(errs, "删除临时数据库失败："+SanitizeMessage(err.Error(),
					s.Cfg.DatabaseURL, databasePassword(s.Cfg.DatabaseURL)))
			}
		}
		if tempDir != "" {
			if err := os.RemoveAll(tempDir); err != nil {
				errs = append(errs, "清理临时目录失败")
			}
		}
		if len(errs) > 0 {
			steps = append(steps, Step{Name: "cleanup", Status: StepFailed,
				Detail: strings.Join(errs, "; "), DurationMS: time.Since(cleanupStart).Milliseconds()})
		} else {
			detail := "已清理临时数据库与临时目录"
			if !createdDB && tempDir == "" {
				detail = "未产生临时数据库或临时目录"
			}
			steps = append(steps, Step{Name: "cleanup", Status: StepPassed,
				Detail: detail, DurationMS: time.Since(cleanupStart).Milliseconds()})
		}
		passed, skipped, failed := countStepStatuses(steps)
		if failed == 0 {
			notes = fmt.Sprintf("恢复演练通过：%d 步通过，%d 步跳过；未修改生产数据库与数据目录", passed, skipped)
		} else {
			notes = fmt.Sprintf("恢复演练失败：%d 步失败（%s），%d 步通过，%d 步跳过；未修改生产数据库与数据目录",
				failed, strings.Join(failedStepNames(steps), ", "), passed, skipped)
		}
	}()

	run := func(name string, fn func(context.Context) (string, string)) bool {
		start := time.Now()
		status, detail := fn(ctx)
		steps = append(steps, Step{Name: name, Status: status, Detail: SanitizeMessage(detail),
			DurationMS: time.Since(start).Milliseconds()})
		return status != StepFailed
	}

	var plaintext []byte
	var manifest *Manifest
	if !run("backup_decrypt", func(context.Context) (string, string) {
		if rec.StoragePath == "" || rec.StoragePath != filepath.Base(rec.StoragePath) ||
			strings.ContainsAny(rec.StoragePath, `/\`) {
			return StepFailed, "备份记录缺少合法的存储文件名"
		}
		raw, err := os.ReadFile(filepath.Join(backupDir, rec.StoragePath))
		if err != nil {
			return StepFailed, "备份文件不存在或不可读"
		}
		sum := sha256.Sum256(raw)
		if rec.SHA256 == "" || !strings.EqualFold(hex.EncodeToString(sum[:]), rec.SHA256) {
			return StepFailed, "备份文件 SHA-256 与记录不一致"
		}
		pt, err := DecryptBackup(passphrase, raw)
		if err != nil {
			switch {
			case errors.Is(err, ErrDecryptFailed):
				return StepFailed, "解密失败：口令错误或备份已损坏"
			case errors.Is(err, ErrPassphraseRequired):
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
		dir, err := os.MkdirTemp("", "micromgr-restore-*")
		if err != nil {
			return StepFailed, "创建隔离临时目录失败"
		}
		tempDir = dir
		_ = os.Chmod(dir, 0o700)
		m, err := ExtractArchive(plaintext, tempDir, DefaultLimits())
		if err != nil {
			return StepFailed, "备份包校验失败：" + SanitizeMessage(err.Error())
		}
		manifest = m
		return StepPassed, fmt.Sprintf("已校验 manifest 并解包 %d 个文件到隔离临时目录", len(m.Entries))
	}) {
		return
	}

	var pgRestoreBin string
	if !run("pg_restore_available", func(context.Context) (string, string) {
		bin, err := resolveTool("MICROMGR_PG_RESTORE", "pg_restore")
		if err != nil {
			return StepFailed, "pg_restore_unavailable：未找到 pg_restore（可通过 MICROMGR_PG_RESTORE 指定路径）"
		}
		pgRestoreBin = bin
		return StepPassed, "pg_restore 可用"
	}) {
		return
	}

	if !run("temp_database_create", func(c context.Context) (string, string) {
		name, err := randomTempDBName()
		if err != nil {
			return StepFailed, "生成临时数据库名失败"
		}
		if !tempDBNameRE.MatchString(name) {
			return StepFailed, "临时数据库名不合法"
		}
		maintURL, err := replaceDatabaseURL(s.Cfg.DatabaseURL, "postgres")
		if err != nil {
			return StepFailed, "数据库连接串无效"
		}
		conn, err := pgx.Connect(c, maintURL)
		if err != nil {
			return StepFailed, "连接维护数据库失败：" + SanitizeMessage(err.Error(),
				s.Cfg.DatabaseURL, maintURL, databasePassword(s.Cfg.DatabaseURL))
		}
		defer conn.Close(context.Background())
		if _, err := conn.Exec(c, "CREATE DATABASE "+pgx.Identifier{name}.Sanitize()); err != nil {
			return StepFailed, "创建临时数据库失败：" + SanitizeMessage(err.Error(),
				s.Cfg.DatabaseURL, maintURL, databasePassword(s.Cfg.DatabaseURL))
		}
		createdDB = true
		tempDB = name
		tu, err := replaceDatabaseURL(s.Cfg.DatabaseURL, name)
		if err != nil {
			return StepFailed, "构造临时数据库连接串失败"
		}
		tempURL = tu
		return StepPassed, fmt.Sprintf("已创建隔离临时数据库 %s（实例 %s）", name, databaseDisplay(s.Cfg.DatabaseURL))
	}) {
		return
	}

	if !run("pg_restore", func(c context.Context) (string, string) {
		if manifest == nil {
			return StepFailed, "备份 manifest 不可用"
		}
		if _, ok := manifestEntry(manifest, "db/micromgr.dump"); !ok {
			return StepFailed, "备份包 manifest 缺少 db/micromgr.dump"
		}
		dumpPath := filepath.Join(tempDir, "db", "micromgr.dump")
		if fi, err := os.Stat(dumpPath); err != nil || !fi.Mode().IsRegular() {
			return StepFailed, "备份包缺少数据库转储文件"
		}
		if err := runPgRestore(c, pgRestoreBin, dumpPath, tempURL); err != nil {
			return StepFailed, "pg_restore 恢复失败：" + SanitizeMessage(err.Error(),
				s.Cfg.DatabaseURL, tempURL, databasePassword(s.Cfg.DatabaseURL))
		}
		return StepPassed, fmt.Sprintf("已将 db/micromgr.dump 恢复到隔离临时数据库 %s", tempDB)
	}) {
		return
	}

	if !run("core_tables", func(c context.Context) (string, string) {
		pool, err := pgxpool.New(c, tempURL)
		if err != nil {
			return StepFailed, "打开临时数据库连接池失败"
		}
		tempPool = pool
		if err := pool.Ping(c); err != nil {
			return StepFailed, "连接临时数据库失败：" + SanitizeMessage(err.Error(),
				s.Cfg.DatabaseURL, tempURL, databasePassword(s.Cfg.DatabaseURL))
		}
		report, err := verifyCoreTables(c, tempPool)
		if err != nil {
			return StepFailed, err.Error()
		}
		return StepPassed, report.Detail
	}) {
		return
	}

	if !run("audit_chain", func(c context.Context) (string, string) {
		res, err := audit.Verify(c, tempPool)
		if err != nil {
			return StepFailed, "审计链校验执行失败"
		}
		if !res.Valid {
			return StepFailed, fmt.Sprintf("审计 hash-chain 校验失败（first_bad_seq=%d）：%s", res.FirstBadSeq, res.Message)
		}
		return StepPassed, fmt.Sprintf("审计 hash-chain 校验通过：checked=%d head_seq=%d", res.Checked, res.HeadSeq)
	}) {
		return
	}

	if !run("master_key_and_ciphertext", func(c context.Context) (string, string) {
		raw, err := os.ReadFile(filepath.Join(tempDir, "keys", "master.key"))
		if err != nil {
			return StepFailed, "备份包缺少 keys/master.key"
		}
		key, err := decodeMasterKey(raw)
		if err != nil {
			return StepFailed, "主密钥格式无效（需为 32 字节 base64）"
		}
		defer zeroBytes(key)
		return verifyMasterKeyAgainstDB(c, tempPool, key)
	}) {
		return
	}

	if !run("ca_and_agent_certs", func(c context.Context) (string, string) {
		certPEM, err := os.ReadFile(filepath.Join(tempDir, "pki", "ca.crt"))
		if err != nil {
			return StepFailed, "备份包缺少 pki/ca.crt"
		}
		return verifyCAAndAgentCerts(c, tempPool, certPEM)
	}) {
		return
	}

	_ = run("vm_export", func(context.Context) (string, string) {
		size, err := verifyVMExportFile(tempDir, manifest)
		if err != nil {
			return StepFailed, err.Error()
		}
		if normalizeMetricsBackend(manifest.MetricsBackend) == "prometheus" {
			return StepPassed, fmt.Sprintf("vm/export.native 为 Prometheus TSDB 快照归档，大小 %d 字节且校验和与 manifest 一致；Web 演练不修改生产数据，恢复时由 micromgrctl --prometheus-dir 解包到新的 Prometheus 数据目录", size)
		}
		return StepPassed, fmt.Sprintf("vm/export.native 大小 %d 字节且校验和与 manifest 一致；Web 演练不在生产 VM 上导入，实际 VM 导入由 micromgrctl 在新 VictoriaMetrics 上执行", size)
	})
	return
}
