package backup

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/jackc/pgx/v5"
	"github.com/mkzhou1991/micro-ops/internal/api"
	"github.com/mkzhou1991/micro-ops/internal/audit"
	"github.com/mkzhou1991/micro-ops/internal/auth"
	"github.com/mkzhou1991/micro-ops/internal/ids"
)

// Engine owns the backup handlers and the backup/drill in-process locks.
type Engine struct {
	s   *api.Server
	log *slog.Logger

	runMu   sync.Mutex
	drillMu sync.Mutex
}

// Register wires the backup and restore-drill API into the API server.
// main only needs to call backup.Register(s) before srv.Router() and
// srv.Start(ctx). There are no background workers.
func Register(s *api.Server) {
	log := s.Log
	if log == nil {
		log = slog.Default()
	}
	e := &Engine{s: s, log: log}
	s.AddFeature(e.routes, nil)
}

func (e *Engine) routes(r chi.Router) {
	r.Get("/backups", e.s.Require(auth.PermBackupRead, e.handleListBackups))
	r.Post("/backups/run", e.s.Require(auth.PermBackupManage, e.handleRunBackup))
	r.Get("/backups/{id}", e.s.Require(auth.PermBackupRead, e.handleGetBackup))
	r.Post("/backups/{id}/drill", e.s.Require(auth.PermBackupManage, e.handleDrill))
	r.Get("/backups/{id}/drills", e.s.Require(auth.PermBackupRead, e.handleListDrills))
}

const backupColumns = `id, kind, "trigger", status, started_at, finished_at, size_bytes, sha256,
	encrypted, manifest_json, error, COALESCE(created_by, ''), storage_path`

type backupRecord struct {
	ID           string          `json:"id"`
	Kind         string          `json:"kind"`
	Trigger      string          `json:"trigger"`
	Status       string          `json:"status"`
	StartedAt    time.Time       `json:"started_at"`
	FinishedAt   *time.Time      `json:"finished_at"`
	SizeBytes    int64           `json:"size_bytes"`
	SHA256       string          `json:"sha256"`
	Encrypted    bool            `json:"encrypted"`
	ManifestJSON json.RawMessage `json:"manifest_json"`
	Error        string          `json:"error"`
	CreatedBy    string          `json:"created_by"`
	// StoragePath is always a relative filename and is never serialized.
	StoragePath string `json:"-"`
}

type drillRecord struct {
	ID          string     `json:"id"`
	BackupID    string     `json:"backup_id"`
	Status      string     `json:"status"`
	StartedAt   time.Time  `json:"started_at"`
	FinishedAt  *time.Time `json:"finished_at"`
	Steps       []Step     `json:"steps"`
	PerformedBy string     `json:"performed_by"`
	Notes       string     `json:"notes"`
}

func rawManifest(raw []byte) json.RawMessage {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || !json.Valid(trimmed) {
		return json.RawMessage("{}")
	}
	return json.RawMessage(trimmed)
}

func scanBackup(scanner interface{ Scan(dest ...any) error }) (*backupRecord, error) {
	var rec backupRecord
	var manifestRaw []byte
	var createdBy string
	err := scanner.Scan(&rec.ID, &rec.Kind, &rec.Trigger, &rec.Status, &rec.StartedAt, &rec.FinishedAt,
		&rec.SizeBytes, &rec.SHA256, &rec.Encrypted, &manifestRaw, &rec.Error, &createdBy, &rec.StoragePath)
	if err != nil {
		return nil, err
	}
	rec.CreatedBy = createdBy
	rec.StartedAt = rec.StartedAt.UTC()
	if rec.FinishedAt != nil {
		t := rec.FinishedAt.UTC()
		rec.FinishedAt = &t
	}
	rec.ManifestJSON = rawManifest(manifestRaw)
	return &rec, nil
}

func (e *Engine) getBackup(ctx context.Context, id string) (*backupRecord, error) {
	row := e.s.Store.Pool.QueryRow(ctx, `SELECT `+backupColumns+` FROM config.backup_runs WHERE id=$1`, id)
	return scanBackup(row)
}

func (e *Engine) backupDir() string {
	if v := strings.TrimSpace(os.Getenv("MICROMGR_BACKUP_DIR")); v != "" {
		return v
	}
	if v := strings.TrimSpace(e.s.Cfg.BackupDir); v != "" {
		return v
	}
	return filepath.Join(e.s.Cfg.DataDir, "backups")
}

func (e *Engine) backupOptions(ctx context.Context, passphrase []byte, createdBy string, started time.Time, id string) BackupOptions {
	cfg := e.s.Cfg
	vmURL := cfg.VMURL
	if vmURL == "" && e.s.VM != nil {
		vmURL = e.s.VM.BaseURL
	}
	backend := normalizeMetricsBackend(cfg.MetricsBackend)
	if e.s.VM != nil {
		if resolved, resolveErr := e.s.VM.ResolveBackend(ctx); resolveErr == nil {
			backend = normalizeMetricsBackend(resolved)
		} else if configured := e.s.VM.ConfiguredBackend(); configured != "" && configured != "auto" {
			backend = normalizeMetricsBackend(configured)
		}
	}
	return BackupOptions{
		DataDir:           cfg.DataDir,
		BackupDir:         e.backupDir(),
		DatabaseURL:       cfg.DatabaseURL,
		VMURL:             vmURL,
		MetricsBackend:    backend,
		PrometheusDataDir: cfg.PrometheusDataDir,
		MasterKey:         e.s.Key,
		MasterKeyInjected: strings.TrimSpace(cfg.MasterKey) != "" && len(e.s.Key) == 32,
		AppVersion:        api.Version,
		ScrapeInterval:    cfg.ScrapeInterval,
		HeartbeatTimeout:  cfg.HeartbeatTimeout,
		EvalInterval:      cfg.EvalInterval,
		ProbeTick:         cfg.ProbeTick,
		AIEnabled:         cfg.AIEnabled,
		Pool:              e.s.Store.Pool,
		Passphrase:        passphrase,
		CreatedBy:         createdBy,
		StartedAt:         started,
		ID:                id,
	}
}

func principalName(p *auth.Principal) string {
	if p == nil {
		return ""
	}
	if p.Username != "" {
		return p.Username
	}
	return p.UserID
}

func queryIntDefault(raw string, def int) int {
	if strings.TrimSpace(raw) == "" {
		return def
	}
	n, err := strconv.Atoi(raw)
	if err != nil {
		return def
	}
	return n
}

func clampInt(v, lo, hi int) int {
	if v < lo {
		return lo
	}
	if v > hi {
		return hi
	}
	return v
}

func (e *Engine) handleListBackups(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	page := clampInt(queryIntDefault(q.Get("page"), 1), 1, 100000)
	pageSize := clampInt(queryIntDefault(q.Get("page_size"), 20), 1, 100)
	status := strings.TrimSpace(q.Get("status"))
	if status != "" && status != "running" && status != "success" && status != "failed" {
		api.WriteError(w, r, http.StatusUnprocessableEntity, "validation_failed", "status 参数非法")
		return
	}
	where := ""
	var args []any
	if status != "" {
		args = append(args, status)
		where = " WHERE status=$1"
	}
	var total int
	if err := e.s.Store.Pool.QueryRow(r.Context(), `SELECT count(*) FROM config.backup_runs`+where, args...).Scan(&total); err != nil {
		e.log.Error("list backups count failed", "error", SanitizeMessage(err.Error()))
		api.WriteError(w, r, http.StatusInternalServerError, "internal_error", "备份记录查询失败")
		return
	}
	listArgs := append(append([]any{}, args...), pageSize, (page-1)*pageSize)
	query := `SELECT ` + backupColumns + ` FROM config.backup_runs` + where +
		fmt.Sprintf(` ORDER BY started_at DESC, id DESC LIMIT $%d OFFSET $%d`, len(listArgs)-1, len(listArgs))
	rows, err := e.s.Store.Pool.Query(r.Context(), query, listArgs...)
	if err != nil {
		e.log.Error("list backups failed", "error", SanitizeMessage(err.Error()))
		api.WriteError(w, r, http.StatusInternalServerError, "internal_error", "备份记录查询失败")
		return
	}
	defer rows.Close()
	items := make([]*backupRecord, 0)
	for rows.Next() {
		rec, scanErr := scanBackup(rows)
		if scanErr != nil {
			e.log.Error("scan backup failed", "error", SanitizeMessage(scanErr.Error()))
			api.WriteError(w, r, http.StatusInternalServerError, "internal_error", "备份记录查询失败")
			return
		}
		items = append(items, rec)
	}
	if err := rows.Err(); err != nil {
		e.log.Error("list backups rows failed", "error", SanitizeMessage(err.Error()))
		api.WriteError(w, r, http.StatusInternalServerError, "internal_error", "备份记录查询失败")
		return
	}
	api.WriteJSON(w, http.StatusOK, map[string]any{
		"items": items, "total": total, "page": page, "page_size": pageSize,
	})
}

func (e *Engine) handleGetBackup(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "id")
	rec, err := e.getBackup(r.Context(), id)
	if errors.Is(err, pgx.ErrNoRows) {
		api.WriteError(w, r, http.StatusNotFound, "not_found", "备份记录不存在")
		return
	}
	if err != nil {
		e.log.Error("get backup failed", "error", SanitizeMessage(err.Error()))
		api.WriteError(w, r, http.StatusInternalServerError, "internal_error", "备份记录查询失败")
		return
	}
	api.WriteJSON(w, http.StatusOK, rec)
}

func (e *Engine) handleRunBackup(w http.ResponseWriter, r *http.Request) {
	p, _ := auth.FromContext(r.Context())
	var req struct {
		Passphrase string `json:"passphrase"`
	}
	if err := api.DecodeOptionalJSON(r, &req); err != nil {
		api.WriteError(w, r, http.StatusUnprocessableEntity, "validation_failed", "请求格式错误")
		return
	}
	pass := req.Passphrase
	req.Passphrase = ""
	if pass == "" {
		pass = os.Getenv("MICROMGR_BACKUP_PASSPHRASE")
	}
	if pass == "" {
		zeroString(&pass)
		api.WriteError(w, r, http.StatusUnprocessableEntity, "backup_passphrase_required", "需要提供备份口令（请求体或 MICROMGR_BACKUP_PASSPHRASE）")
		return
	}
	passphrase := []byte(pass)
	pass = ""
	defer zeroBytes(passphrase)

	if !e.runMu.TryLock() {
		api.WriteError(w, r, http.StatusConflict, "backup_in_progress", "已有备份任务正在执行")
		return
	}
	defer e.runMu.Unlock()

	started := time.Now().UTC()
	id := ids.New("bk")
	ctx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), BackupOverallTimeout)
	artifact, cerr := executeBackup(ctx, e.backupOptions(ctx, passphrase, principalName(p), started, id))
	cancel()

	recCtx, recCancel := context.WithTimeout(context.WithoutCancel(r.Context()), RecordTimeout)
	defer recCancel()
	if cerr != nil {
		if recErr := e.recordBackupFailure(recCtx, p, id, started, cerr); recErr != nil {
			e.log.Error("record backup failure failed", "backup_id", id,
				"error", SanitizeMessage(recErr.Error(), databasePassword(e.s.Cfg.DatabaseURL)))
			api.WriteError(w, r, http.StatusInternalServerError, "internal_error", "备份失败且失败记录/审计写入失败")
			return
		}
		if cerr.Status == 0 {
			cerr.Status = http.StatusInternalServerError
		}
		api.WriteError(w, r, cerr.Status, cerr.Code, cerr.Message)
		return
	}
	rec, err := e.recordBackupSuccess(recCtx, p, artifact)
	if err != nil {
		// The DB transaction (record + audit) rolled back; remove this new file
		// so a success artifact never exists without a record and audit event.
		_ = os.Remove(filepath.Join(artifact.Dir, artifact.FileName))
		e.log.Error("record backup success failed", "backup_id", artifact.ID,
			"error", SanitizeMessage(err.Error(), databasePassword(e.s.Cfg.DatabaseURL)))
		api.WriteError(w, r, http.StatusInternalServerError, "internal_error", "备份记录或审计写入失败，备份产物已回滚")
		return
	}
	api.WriteJSON(w, http.StatusCreated, map[string]any{
		"id":            rec.ID,
		"status":        rec.Status,
		"size_bytes":    rec.SizeBytes,
		"sha256":        rec.SHA256,
		"encrypted":     rec.Encrypted,
		"manifest_json": rec.ManifestJSON,
		"started_at":    rec.StartedAt,
		"finished_at":   rec.FinishedAt,
	})
}

func zeroString(s *string) {
	b := []byte(*s)
	zeroBytes(b)
	*s = ""
}

func (e *Engine) recordBackupSuccess(ctx context.Context, p *auth.Principal, a *backupArtifact) (*backupRecord, error) {
	err := e.s.Store.InTx(ctx, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `INSERT INTO config.backup_runs
			(id, kind, "trigger", status, started_at, finished_at, size_bytes, sha256, encrypted,
			 manifest_json, error, created_by, storage_path)
			VALUES ($1, 'platform', 'manual', 'success', $2, $3, $4, $5, true, $6::jsonb, '', $7, $8)`,
			a.ID, a.StartedAt, a.FinishedAt, a.SizeBytes, a.SHA256, string(a.ManifestBytes), a.CreatedBy, a.FileName)
		if err != nil {
			return err
		}
		ev := audit.FromPrincipal(p, "BACKUP_CREATED", "backup_run", a.ID, "")
		ev.Params = map[string]any{
			"backup_id": a.ID, "kind": "platform", "trigger": "manual",
			"size_bytes": a.SizeBytes, "sha256": a.SHA256, "encrypted": true,
			"include": a.Manifest.Include, "finished_at": a.FinishedAt,
		}
		ev.Result = "success"
		ev.DurationMS = a.FinishedAt.Sub(a.StartedAt).Milliseconds()
		return audit.Insert(ctx, tx, ev)
	})
	if err != nil {
		return nil, err
	}
	finished := a.FinishedAt
	return &backupRecord{
		ID:           a.ID,
		Kind:         "platform",
		Trigger:      "manual",
		Status:       "success",
		StartedAt:    a.StartedAt,
		FinishedAt:   &finished,
		SizeBytes:    a.SizeBytes,
		SHA256:       a.SHA256,
		Encrypted:    true,
		ManifestJSON: rawManifest(a.ManifestBytes),
		Error:        "",
		CreatedBy:    a.CreatedBy,
		StoragePath:  a.FileName,
	}, nil
}

func (e *Engine) recordBackupFailure(ctx context.Context, p *auth.Principal, id string, started time.Time, cerr *CodedError) error {
	finished := time.Now().UTC()
	errorText := cerr.ErrorText()
	return e.s.Store.InTx(ctx, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `INSERT INTO config.backup_runs
			(id, kind, "trigger", status, started_at, finished_at, size_bytes, sha256, encrypted,
			 manifest_json, error, created_by, storage_path)
			VALUES ($1, 'platform', 'manual', 'failed', $2, $3, 0, '', true, '{}'::jsonb, $4, $5, '')`,
			id, started, finished, errorText, principalName(p))
		if err != nil {
			return err
		}
		ev := audit.FromPrincipal(p, "BACKUP_FAILED", "backup_run", id, "")
		ev.Params = map[string]any{
			"backup_id": id, "error_code": cerr.Code, "error": SanitizeMessage(errorText),
		}
		ev.Result = "failure"
		ev.ResultCode = cerr.Code
		ev.DurationMS = finished.Sub(started).Milliseconds()
		return audit.Insert(ctx, tx, ev)
	})
}

func (e *Engine) handleDrill(w http.ResponseWriter, r *http.Request) {
	p, _ := auth.FromContext(r.Context())
	id := chi.URLParam(r, "id")
	var req struct {
		Passphrase string `json:"passphrase"`
	}
	if err := api.DecodeOptionalJSON(r, &req); err != nil {
		api.WriteError(w, r, http.StatusUnprocessableEntity, "validation_failed", "请求格式错误")
		return
	}
	pass := req.Passphrase
	req.Passphrase = ""
	if pass == "" {
		pass = os.Getenv("MICROMGR_BACKUP_PASSPHRASE")
	}
	if pass == "" {
		zeroString(&pass)
		api.WriteError(w, r, http.StatusUnprocessableEntity, "backup_passphrase_required", "需要提供备份口令（请求体或 MICROMGR_BACKUP_PASSPHRASE）")
		return
	}
	passphrase := []byte(pass)
	pass = ""
	defer zeroBytes(passphrase)

	baseCtx := context.WithoutCancel(r.Context())
	lookCtx, lookCancel := context.WithTimeout(baseCtx, 10*time.Second)
	rec, err := e.getBackup(lookCtx, id)
	lookCancel()
	if errors.Is(err, pgx.ErrNoRows) {
		api.WriteError(w, r, http.StatusNotFound, "not_found", "备份记录不存在")
		return
	}
	if err != nil {
		e.log.Error("get backup for drill failed", "backup_id", id, "error", SanitizeMessage(err.Error()))
		api.WriteError(w, r, http.StatusInternalServerError, "internal_error", "备份记录查询失败")
		return
	}
	if rec.Status != "success" {
		api.WriteError(w, r, http.StatusConflict, "conflict", "仅成功的备份可以执行恢复演练")
		return
	}
	if !e.drillMu.TryLock() {
		api.WriteError(w, r, http.StatusConflict, "drill_in_progress", "已有恢复演练正在执行")
		return
	}
	defer e.drillMu.Unlock()

	started := time.Now().UTC()
	drillID := ids.New("rd")
	workCtx, cancel := context.WithTimeout(baseCtx, DrillOverallTimeout)
	steps, notes := performDrill(workCtx, e.s, rec, passphrase, e.backupDir())
	cancel()
	finished := time.Now().UTC()
	status := statusFromSteps(steps)
	if steps == nil {
		steps = make([]Step, 0)
	}
	drill := &drillRecord{
		ID:          drillID,
		BackupID:    id,
		Status:      status,
		StartedAt:   started,
		FinishedAt:  &finished,
		Steps:       steps,
		PerformedBy: principalName(p),
		Notes:       notes,
	}
	recCtx, recCancel := context.WithTimeout(baseCtx, RecordTimeout)
	defer recCancel()
	if err := e.recordDrill(recCtx, p, drill); err != nil {
		e.log.Error("record restore drill failed", "backup_id", id, "drill_id", drillID,
			"error", SanitizeMessage(err.Error(), databasePassword(e.s.Cfg.DatabaseURL)))
		api.WriteError(w, r, http.StatusInternalServerError, "internal_error", "恢复演练记录或审计写入失败")
		return
	}
	api.WriteJSON(w, http.StatusCreated, drill)
}

func (e *Engine) recordDrill(ctx context.Context, p *auth.Principal, rec *drillRecord) error {
	stepsRaw, err := json.Marshal(rec.Steps)
	if err != nil {
		return err
	}
	finished := time.Now().UTC()
	if rec.FinishedAt != nil {
		finished = *rec.FinishedAt
	}
	return e.s.Store.InTx(ctx, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `INSERT INTO config.restore_drills
			(id, backup_id, started_at, finished_at, status, steps_json, performed_by, notes)
			VALUES ($1, $2, $3, $4, $5, $6::jsonb, $7, $8)`,
			rec.ID, rec.BackupID, rec.StartedAt, finished, rec.Status, string(stepsRaw), rec.PerformedBy, rec.Notes)
		if err != nil {
			return err
		}
		passed, skipped, failed := countStepStatuses(rec.Steps)
		ev := audit.FromPrincipal(p, "RESTORE_DRILL", "restore_drill", rec.ID, "")
		ev.Params = map[string]any{
			"backup_id": rec.BackupID, "drill_id": rec.ID, "status": rec.Status,
			"steps_passed": passed, "steps_skipped": skipped, "steps_failed": failed,
			"duration_ms": finished.Sub(rec.StartedAt).Milliseconds(),
		}
		ev.Result = "success"
		ev.ResultCode = "restore_drill_success"
		if rec.Status != "success" {
			ev.Result = "failure"
			ev.ResultCode = "restore_drill_failed"
		}
		ev.DurationMS = finished.Sub(rec.StartedAt).Milliseconds()
		return audit.Insert(ctx, tx, ev)
	})
}

func decodeSteps(raw []byte) []Step {
	steps := make([]Step, 0)
	if len(bytes.TrimSpace(raw)) == 0 {
		return steps
	}
	if err := json.Unmarshal(raw, &steps); err != nil || steps == nil {
		return make([]Step, 0)
	}
	return steps
}

func (e *Engine) handleListDrills(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "id")
	var exists bool
	if err := e.s.Store.Pool.QueryRow(r.Context(),
		`SELECT EXISTS(SELECT 1 FROM config.backup_runs WHERE id=$1)`, id).Scan(&exists); err != nil {
		e.log.Error("check backup for drills failed", "error", SanitizeMessage(err.Error()))
		api.WriteError(w, r, http.StatusInternalServerError, "internal_error", "恢复演练记录查询失败")
		return
	}
	if !exists {
		api.WriteError(w, r, http.StatusNotFound, "not_found", "备份记录不存在")
		return
	}
	rows, err := e.s.Store.Pool.Query(r.Context(), `SELECT id, backup_id, started_at, finished_at,
		status, steps_json, COALESCE(performed_by, ''), notes
		FROM config.restore_drills WHERE backup_id=$1 ORDER BY started_at DESC, id DESC`, id)
	if err != nil {
		e.log.Error("list restore drills failed", "error", SanitizeMessage(err.Error()))
		api.WriteError(w, r, http.StatusInternalServerError, "internal_error", "恢复演练记录查询失败")
		return
	}
	defer rows.Close()
	items := make([]drillRecord, 0)
	for rows.Next() {
		var item drillRecord
		var stepsRaw []byte
		if err := rows.Scan(&item.ID, &item.BackupID, &item.StartedAt, &item.FinishedAt,
			&item.Status, &stepsRaw, &item.PerformedBy, &item.Notes); err != nil {
			e.log.Error("scan restore drill failed", "error", SanitizeMessage(err.Error()))
			api.WriteError(w, r, http.StatusInternalServerError, "internal_error", "恢复演练记录查询失败")
			return
		}
		item.StartedAt = item.StartedAt.UTC()
		if item.FinishedAt != nil {
			t := item.FinishedAt.UTC()
			item.FinishedAt = &t
		}
		item.Steps = decodeSteps(stepsRaw)
		items = append(items, item)
	}
	if err := rows.Err(); err != nil {
		e.log.Error("list restore drills rows failed", "error", SanitizeMessage(err.Error()))
		api.WriteError(w, r, http.StatusInternalServerError, "internal_error", "恢复演练记录查询失败")
		return
	}
	api.WriteJSON(w, http.StatusOK, map[string]any{"items": items})
}
