package store

import (
	"context"
	"embed"
	"fmt"
	"io/fs"
	"sort"
	"strings"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

//go:embed migrations/*.sql
var migrationFS embed.FS

type Store struct {
	Pool *pgxpool.Pool
}

func Open(ctx context.Context, databaseURL string, maxConns int32) (*Store, error) {
	cfg, err := pgxpool.ParseConfig(databaseURL)
	if err != nil {
		return nil, fmt.Errorf("parse database url: %w", err)
	}
	if maxConns > 0 {
		cfg.MaxConns = maxConns
	}
	pool, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		return nil, fmt.Errorf("open database pool: %w", err)
	}
	if err := pool.Ping(ctx); err != nil {
		pool.Close()
		return nil, fmt.Errorf("ping database: %w", err)
	}
	return &Store{Pool: pool}, nil
}

func (s *Store) Close() {
	if s != nil && s.Pool != nil {
		s.Pool.Close()
	}
}

func (s *Store) InTx(ctx context.Context, fn func(pgx.Tx) error) error {
	tx, err := s.Pool.BeginTx(ctx, pgx.TxOptions{})
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if err := fn(tx); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

// Migrate applies embedded SQL files in lexical order. Each file runs inside
// its own transaction and is recorded in public.schema_migrations.
func (s *Store) Migrate(ctx context.Context) error {
	entries, err := fs.ReadDir(migrationFS, "migrations")
	if err != nil {
		return err
	}
	var names []string
	for _, e := range entries {
		if !e.IsDir() && strings.HasSuffix(e.Name(), ".sql") {
			names = append(names, e.Name())
		}
	}
	sort.Strings(names)
	if _, err := s.Pool.Exec(ctx, `CREATE TABLE IF NOT EXISTS public.schema_migrations (
		version text PRIMARY KEY, applied_at timestamptz NOT NULL DEFAULT now())`); err != nil {
		return err
	}
	for _, name := range names {
		var applied bool
		if err := s.Pool.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM public.schema_migrations WHERE version=$1)`, name).Scan(&applied); err != nil {
			return err
		}
		if applied {
			continue
		}
		raw, err := migrationFS.ReadFile("migrations/" + name)
		if err != nil {
			return err
		}
		tx, err := s.Pool.Begin(ctx)
		if err != nil {
			return err
		}
		if err := execMulti(ctx, tx, string(raw)); err != nil {
			_ = tx.Rollback(ctx)
			return fmt.Errorf("migration %s: %w", name, err)
		}
		if _, err := tx.Exec(ctx, `INSERT INTO public.schema_migrations(version) VALUES ($1)`, name); err != nil {
			_ = tx.Rollback(ctx)
			return err
		}
		if err := tx.Commit(ctx); err != nil {
			return err
		}
	}
	return s.seed(ctx)
}

// execMulti uses the PostgreSQL simple-query protocol so an embedded SQL file
// containing multiple statements (including dollar-quoted PL/pgSQL) runs as a
// single transactional unit.
func execMulti(ctx context.Context, tx pgx.Tx, sql string) error {
	results, err := tx.Conn().PgConn().Exec(ctx, sql).ReadAll()
	if err != nil {
		return err
	}
	for _, r := range results {
		if r.Err != nil {
			return r.Err
		}
	}
	return nil
}

func (s *Store) seed(ctx context.Context) error {
	return s.InTx(ctx, func(tx pgx.Tx) error {
		seeds := []struct {
			id, name, risk, desc, schema, steps string
		}{
			{
				"rb_diagnostic_collect", "服务与容器检查", "L1", "只读收集主机服务、容器、资源与近况诊断信息。",
				`{}`,
				`[{"action_type":"diagnostics.collect","label":"只读诊断采集"}]`,
			},
			{
				"rb_service_restart", "重启指定服务", "L2", "仅重启本地策略允许的 systemd 单元；执行后校验活动状态。",
				`{"type":"object","properties":{"unit":{"type":"string","pattern":"^[A-Za-z0-9_.@-]{1,128}$","description":"systemd 单元名，如 nginx.service"}},"required":["unit"],"additionalProperties":false}`,
				`[{"action_type":"service.restart","label":"重启受控服务"}]`,
			},
			{
				"rb_safe_cleanup", "安全清理（journald / 包缓存）", "L2", "仅支持固定模板：journald vacuum 与包管理器缓存清理，先预览再确认。",
				`{"type":"object","properties":{"kind":{"type":"string","enum":["journald","apt_cache","dnf_cache"]},"days":{"type":"integer","minimum":1,"maximum":30}},"required":["kind"],"additionalProperties":false}`,
				`[{"action_type":"safe_cleanup","label":"固定模板清理"}]`,
			},
		}
		for _, rb := range seeds {
			if _, err := tx.Exec(ctx, `INSERT INTO config.runbooks
				(id, name, builtin, risk_level, description, params_schema_json, steps_json)
				VALUES ($1,$2,true,$3,$4,$5::jsonb,$6::jsonb)
				ON CONFLICT (id) DO NOTHING`, rb.id, rb.name, rb.risk, rb.desc, rb.schema, rb.steps); err != nil {
				return err
			}
		}

		rules := []struct {
			id, name, typ, target, condition, severity string
			forSeconds                                 int
		}{
			{"rule_cpu_high", "CPU 使用率过高", "metric", `{}`, `{"metric":"cpu_percent","operator":">=","threshold":85}`, "critical", 30},
			{"rule_mem_high", "内存使用率过高", "metric", `{}`, `{"metric":"memory_percent","operator":">=","threshold":85}`, "warning", 30},
			{"rule_disk_high", "磁盘使用率过高", "metric", `{}`, `{"metric":"disk_percent","operator":">=","threshold":90}`, "critical", 30},
			{"rule_host_offline", "主机离线", "offline", `{}`, `{}`, "critical", 0},
			{"rule_probe_failed", "探针连续失败", "probe", `{}`, `{"consecutive_failures":2}`, "warning", 0},
			{"rule_cert_expiring", "TLS 证书即将到期", "cert", `{}`, `{"days":14}`, "warning", 0},
		}
		for _, r := range rules {
			if _, err := tx.Exec(ctx, `INSERT INTO config.alert_rules
				(id, name, type, target_json, condition_json, for_seconds, severity, is_builtin, enabled)
				VALUES ($1,$2,$3,$4::jsonb,$5::jsonb,$6,$7,true,true)
				ON CONFLICT (id) DO NOTHING`, r.id, r.name, r.typ, r.target, r.condition, r.forSeconds, r.severity); err != nil {
				return err
			}
		}

		intel := []struct {
			id, kind, value, tags string
		}{
			{"intel_ip_198_51_100_23", "ip", "198.51.100.23", `["c2","demo-ioc"]`},
			{"intel_ip_203_0_113_7", "ip", "203.0.113.7", `["scanner","demo-ioc"]`},
			{"intel_domain_c2_example", "domain", "c2.demo-malicious.example", `["c2","demo-ioc"]`},
			{"intel_hash_webshell", "hash", "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855", `["webshell","demo-ioc"]`},
		}
		for _, it := range intel {
			if _, err := tx.Exec(ctx, `INSERT INTO config.threat_intel_entries
				(id, kind, value, tags_json, confidence, source)
				VALUES ($1,$2,$3,$4::jsonb,80,'builtin')
				ON CONFLICT (id) DO NOTHING`, it.id, it.kind, it.value, it.tags); err != nil {
				return err
			}
		}
		return nil
	})
}
