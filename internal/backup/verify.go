package backup

import (
	"context"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/mkzhou1991/micro-ops/internal/secure"
)

// Step status values recorded in config.restore_drills.steps_json.
const (
	StepPassed  = "passed"
	StepFailed  = "failed"
	StepSkipped = "skipped"
)

// Step is one restore drill or CLI restore checkpoint.
type Step struct {
	Name       string `json:"name"`
	Status     string `json:"status"`
	Detail     string `json:"detail"`
	DurationMS int64  `json:"duration_ms"`
}

func countStepStatuses(steps []Step) (passed, skipped, failed int) {
	for _, s := range steps {
		switch s.Status {
		case StepPassed:
			passed++
		case StepSkipped:
			skipped++
		case StepFailed:
			failed++
		}
	}
	return passed, skipped, failed
}

func failedStepNames(steps []Step) []string {
	var out []string
	for _, s := range steps {
		if s.Status == StepFailed {
			out = append(out, s.Name)
		}
	}
	return out
}

func statusFromSteps(steps []Step) string {
	for _, s := range steps {
		if s.Status == StepFailed {
			return "failed"
		}
	}
	return "success"
}

type coreTableReport struct {
	Counts map[string]int64
	Detail string
}

var requiredCoreTables = []string{
	"config.users",
	"config.hosts",
	"config.agent_certs",
	"config.host_groups",
	"jobs.jobs",
	"audit.audit_events",
	"audit.anchors",
	"ai.conversations",
	"ai.providers",
	"public.schema_migrations",
}

// verifyCoreTables checks that the essential control-plane tables exist and
// that core counts are non-zero/reasonable for a restorable platform backup.
func verifyCoreTables(ctx context.Context, pool *pgxpool.Pool) (*coreTableReport, error) {
	var missing []string
	for _, tbl := range requiredCoreTables {
		var exists bool
		if err := pool.QueryRow(ctx, `SELECT to_regclass($1) IS NOT NULL`, tbl).Scan(&exists); err != nil {
			return nil, errors.New("检查关键表失败")
		}
		if !exists {
			missing = append(missing, tbl)
		}
	}
	if len(missing) > 0 {
		return nil, fmt.Errorf("关键表缺失：%s", strings.Join(missing, ", "))
	}
	counts := make(map[string]int64, 6)
	countTables := []string{
		"config.users", "config.hosts", "config.agent_certs",
		"jobs.jobs", "audit.audit_events", "public.schema_migrations",
	}
	for _, tbl := range countTables {
		var n int64
		if err := pool.QueryRow(ctx, "SELECT count(*) FROM "+tbl).Scan(&n); err != nil {
			return nil, fmt.Errorf("统计 %s 失败", tbl)
		}
		counts[tbl] = n
	}
	if counts["public.schema_migrations"] == 0 {
		return nil, errors.New("schema_migrations 为空，恢复的数据库不完整")
	}
	if counts["config.users"] == 0 {
		return nil, errors.New("config.users 为空，恢复的数据库不完整")
	}
	return &coreTableReport{
		Counts: counts,
		Detail: fmt.Sprintf("关键表均存在；counts: users=%d hosts=%d agent_certs=%d jobs=%d audit_events=%d schema_migrations=%d",
			counts["config.users"], counts["config.hosts"], counts["config.agent_certs"],
			counts["jobs.jobs"], counts["audit.audit_events"], counts["public.schema_migrations"]),
	}, nil
}

// verifyMasterKeyAgainstDB proves that the restored master key can read
// historical ciphertext in the restored database when such ciphertext exists.
func verifyMasterKeyAgainstDB(ctx context.Context, pool *pgxpool.Pool, key []byte) (string, string) {
	var userID, enc string
	err := pool.QueryRow(ctx,
		`SELECT id, totp_secret_enc FROM config.users
		 WHERE totp_secret_enc IS NOT NULL AND totp_secret_enc <> '' ORDER BY id LIMIT 1`).
		Scan(&userID, &enc)
	if errors.Is(err, pgx.ErrNoRows) {
		ct, encErr := secure.Encrypt(key, []byte("microops-restore-key-check"), "microops-backup-restore-check")
		if encErr != nil {
			return StepFailed, "主密钥加解密往返失败"
		}
		plain, decErr := secure.Decrypt(key, ct, "microops-backup-restore-check")
		if decErr != nil || string(plain) != "microops-restore-key-check" {
			return StepFailed, "主密钥加解密往返验证失败"
		}
		zeroBytes(plain)
		return StepSkipped, "数据库中无已加密的 TOTP 密文；主密钥已加载且加解密往返通过（未验证历史密文）"
	}
	if err != nil {
		return StepFailed, "查询历史密文失败"
	}
	plain, decErr := secure.Decrypt(key, enc, "config.users.totp_secret_enc:"+userID)
	if decErr != nil || len(plain) == 0 {
		return StepFailed, "恢复的主密钥无法解密数据库中的历史 TOTP 密文"
	}
	zeroBytes(plain)
	return StepPassed, "已用恢复的主密钥成功解密 config.users 中的历史 TOTP 密文"
}

// verifyCAAndAgentCerts parses the restored CA certificate, verifies its
// self-signature with its own public key, and checks agent_certs fingerprint
// records for consistency with config.hosts.
//
// config.agent_certs stores only serial/fingerprint/time metadata (no leaf
// PEM), so the leaf certificate signature cannot be re-verified offline; the
// detail states this limitation explicitly.
func verifyCAAndAgentCerts(ctx context.Context, pool *pgxpool.Pool, certPEM []byte) (string, string) {
	block, _ := pem.Decode(certPEM)
	if block == nil || block.Type != "CERTIFICATE" {
		return StepFailed, "CA 证书 PEM 无法解析"
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil || !cert.IsCA {
		return StepFailed, "CA 证书解析失败或不是 CA 证书"
	}
	if err := cert.CheckSignatureFrom(cert); err != nil {
		return StepFailed, "CA 证书公钥自签名验证失败"
	}
	rows, err := pool.Query(ctx,
		`SELECT ac.fingerprint, ac.host_id, COALESCE(h.cert_fingerprint, '')
		 FROM config.agent_certs ac LEFT JOIN config.hosts h ON h.id = ac.host_id
		 ORDER BY ac.created_at DESC`)
	if err != nil {
		return StepFailed, "查询 agent_certs 失败"
	}
	defer rows.Close()
	total, matched := 0, 0
	expectedHosts := make(map[string]bool)
	matchedHosts := make(map[string]bool)
	for rows.Next() {
		var fp, hostID, hostFP string
		if err := rows.Scan(&fp, &hostID, &hostFP); err != nil {
			return StepFailed, "读取 agent_certs 失败"
		}
		total++
		if len(fp) != 64 {
			return StepFailed, fmt.Sprintf("agent_certs 指纹格式无效（记录 %d）", total)
		}
		if _, err := hex.DecodeString(fp); err != nil {
			return StepFailed, fmt.Sprintf("agent_certs 指纹格式无效（记录 %d）", total)
		}
		if hostFP != "" {
			expectedHosts[hostID] = true
			if strings.EqualFold(hostFP, fp) {
				matched++
				matchedHosts[hostID] = true
			}
		}
	}
	if err := rows.Err(); err != nil {
		return StepFailed, "读取 agent_certs 失败"
	}
	if total == 0 {
		return StepSkipped, "CA 证书解析及公钥自签名验证通过；无 agent_certs 记录，跳过证书指纹核对"
	}
	for hostID := range expectedHosts {
		if !matchedHosts[hostID] {
			return StepFailed, "agent_certs 指纹与 config.hosts.cert_fingerprint 不一致"
		}
	}
	return StepPassed, fmt.Sprintf("CA 证书解析及公钥自签名验证通过；已核对 %d 条 agent_certs 指纹（%d 条与主机证书指纹一致；数据库未保存叶证书 PEM，无法重验叶证书签名）", total, matched)
}

// verifyVMExportFile verifies that vm/export.native is non-empty and matches
// both its manifest entry checksum/size and manifest.vm.export_bytes.
func verifyVMExportFile(extractDir string, m *Manifest) (int64, error) {
	if m == nil {
		return 0, errors.New("备份 manifest 不可用")
	}
	entry, ok := manifestEntry(m, "vm/export.native")
	if !ok {
		return 0, errors.New("manifest 未记录 vm/export.native")
	}
	path := filepath.Join(extractDir, "vm", "export.native")
	fi, err := os.Stat(path)
	if err != nil || !fi.Mode().IsRegular() {
		return 0, errors.New("备份包缺少 vm/export.native")
	}
	if fi.Size() <= 0 {
		return 0, errors.New("vm/export.native 为空，未保存真实 VM 导出")
	}
	if fi.Size() != entry.SizeBytes || fi.Size() != m.VM.ExportBytes {
		return 0, errors.New("vm/export.native 大小与 manifest 不一致")
	}
	sum, size, err := hashFile(path)
	if err != nil || size != fi.Size() || !strings.EqualFold(sum, entry.SHA256) {
		return 0, errors.New("vm/export.native 校验和与 manifest 不一致")
	}
	return fi.Size(), nil
}
