package backup

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
)

const (
	// PgDumpTimeout bounds one pg_dump invocation.
	PgDumpTimeout = 4 * time.Minute
	// PgRestoreTimeout bounds one pg_restore invocation.
	PgRestoreTimeout = 5 * time.Minute
	// VMExportTimeout bounds the VictoriaMetrics native export request.
	VMExportTimeout = 5 * time.Minute
	// VMImportTimeout bounds a CLI native import request.
	VMImportTimeout = 10 * time.Minute
	// BackupOverallTimeout bounds the complete synchronous backup operation.
	BackupOverallTimeout = 30 * time.Minute
	// DrillOverallTimeout bounds the complete restore drill operation.
	DrillOverallTimeout = 20 * time.Minute
	// RecordTimeout bounds terminal DB/audit writes after long operations.
	RecordTimeout = 30 * time.Second
)

// ToolUnavailableError signals a missing external PostgreSQL tool. Code() is
// "pg_dump_unavailable" or "pg_restore_unavailable".
type ToolUnavailableError struct {
	Tool string
}

func (e *ToolUnavailableError) Error() string { return e.Tool + "_unavailable" }

// Code returns the stable API error code for the missing tool.
func (e *ToolUnavailableError) Code() string { return e.Tool + "_unavailable" }

// VMUnavailableError signals that VictoriaMetrics could not be reached or did
// not return a successful export/import response.
type VMUnavailableError struct {
	Message string
}

func (e *VMUnavailableError) Error() string { return e.Message }

// CodedError is a sanitized error with an HTTP status and stable error code.
// Message is safe for API responses, DB error columns, audit params and logs;
// Detail is an additional sanitized explanation. Err stays internal.
type CodedError struct {
	Status  int
	Code    string
	Message string
	Detail  string
	Err     error
}

func (e *CodedError) Error() string { return e.Message }

// Unwrap exposes the internal cause to errors.As without including it in
// user-visible text.
func (e *CodedError) Unwrap() error { return e.Err }

// ErrorText returns the sanitized terminal error text to persist.
func (e *CodedError) ErrorText() string {
	text := e.Message
	if e.Detail != "" {
		text += ": " + e.Detail
	}
	return SanitizeMessage(text)
}

func codedError(status int, code, message, detail string, cause error) *CodedError {
	return &CodedError{Status: status, Code: code, Message: message, Detail: SanitizeMessage(detail), Err: cause}
}

// safeRecord is a limited stderr sink for child processes.
type boundedBuffer struct {
	buf bytes.Buffer
	max int
}

func (b *boundedBuffer) Write(p []byte) (int, error) {
	if b.max <= 0 {
		b.max = 8192
	}
	if b.buf.Len() < b.max {
		room := b.max - b.buf.Len()
		if len(p) > room {
			p = p[:room]
		}
		_, _ = b.buf.Write(p)
	}
	return len(p), nil
}

func (b *boundedBuffer) String() string { return b.buf.String() }

var (
	urlCredentialRE = regexp.MustCompile(`(?i)(postgres(?:ql)?://[^/@\s:]+:)[^@\s]+@`)
	kvPasswordRE    = regexp.MustCompile(`(?i)((?:password|pgpassword)\s*=\s*)[^\s&;]+`)
	vmURLUserInfoRE = regexp.MustCompile(`(?i)(https?://)[^/@\s]+@`)
)

// SanitizeMessage removes known secrets, credentials embedded in PostgreSQL
// or HTTP URLs, "password=" pairs, control characters and excess length. It
// never returns an empty placeholder with secret contents.
func SanitizeMessage(s string, secrets ...string) string {
	s = strings.TrimSpace(s)
	if s == "" {
		return ""
	}
	for _, sec := range secrets {
		if len(sec) < 4 {
			continue
		}
		s = strings.ReplaceAll(s, sec, "***")
		if esc := url.QueryEscape(sec); esc != sec && len(esc) >= 4 {
			s = strings.ReplaceAll(s, esc, "***")
		}
		if esc := url.PathEscape(sec); esc != sec && len(esc) >= 4 {
			s = strings.ReplaceAll(s, esc, "***")
		}
	}
	s = urlCredentialRE.ReplaceAllString(s, "${1}***@")
	s = kvPasswordRE.ReplaceAllString(s, "${1}***")
	s = vmURLUserInfoRE.ReplaceAllString(s, "${1}***@")
	s = strings.Map(func(r rune) rune {
		switch r {
		case '\n', '\r', '\t':
			return ' '
		default:
			return r
		}
	}, s)
	s = strings.Join(strings.Fields(s), " ")
	if runes := []rune(s); len(runes) > 400 {
		s = string(runes[:400]) + "…"
	}
	return s
}

// resolveTool finds an external binary from an override environment variable
// or PATH. It never invokes a shell.
func resolveTool(envName, defaultName string) (string, error) {
	name := defaultName
	if v := strings.TrimSpace(os.Getenv(envName)); v != "" {
		name = v
	}
	p, err := exec.LookPath(name)
	if err != nil {
		return "", &ToolUnavailableError{Tool: defaultName}
	}
	return p, nil
}

// databasePassword extracts the password from a URL or keyword DSN for the
// child process environment. It is never logged or persisted.
func databasePassword(raw string) string {
	if u, err := url.Parse(raw); err == nil && (u.Scheme == "postgres" || u.Scheme == "postgresql") && u.User != nil {
		if pw, ok := u.User.Password(); ok {
			return pw
		}
		return ""
	}
	if cfg, err := pgx.ParseConfig(raw); err == nil {
		return cfg.Password
	}
	return ""
}

// databaseDisplay returns host:port/database without credentials.
func databaseDisplay(raw string) string {
	cfg, err := pgx.ParseConfig(raw)
	if err != nil {
		return "postgresql"
	}
	host := cfg.Host
	if host == "" {
		host = "localhost"
	}
	port := cfg.Port
	if port == 0 {
		port = 5432
	}
	return fmt.Sprintf("%s/%s", net.JoinHostPort(host, strconv.Itoa(int(port))), cfg.Database)
}

// replaceDatabaseURL returns raw with only its database name replaced. URL
// form keeps every query parameter and credential (URL-escaped) intact.
func replaceDatabaseURL(raw, dbName string) (string, error) {
	u, err := url.Parse(raw)
	if err == nil && (strings.EqualFold(u.Scheme, "postgres") || strings.EqualFold(u.Scheme, "postgresql")) && u.Host != "" {
		u.Path = "/" + dbName
		u.RawPath = ""
		return u.String(), nil
	}
	cfg, err := pgx.ParseConfig(raw)
	if err != nil {
		return "", errors.New("数据库连接串格式无效")
	}
	host := cfg.Host
	if host == "" {
		host = "localhost"
	}
	port := cfg.Port
	if port == 0 {
		port = 5432
	}
	out := &url.URL{Scheme: "postgres", Path: "/" + dbName}
	q := url.Values{}
	socketHost := strings.HasPrefix(host, "/")
	if socketHost {
		q.Set("host", host)
		q.Set("port", strconv.Itoa(int(port)))
	} else {
		out.Host = net.JoinHostPort(host, strconv.Itoa(int(port)))
	}
	if cfg.User != "" {
		if cfg.Password != "" {
			out.User = url.UserPassword(cfg.User, cfg.Password)
		} else {
			out.User = url.User(cfg.User)
		}
	}
	if cfg.TLSConfig != nil {
		q.Set("sslmode", "require")
	} else {
		q.Set("sslmode", "disable")
	}
	for k, v := range cfg.RuntimeParams {
		if k != "database" && k != "sslmode" && k != "user" && k != "password" {
			q.Set(k, v)
		}
	}
	out.RawQuery = q.Encode()
	return out.String(), nil
}

// childEnv inherits the current environment (including PGPASSWORD when the
// URL has no password) and appends a password override when one was parsed.
func childEnv(password string) []string {
	env := os.Environ()
	if password != "" {
		// os/exec keeps the last value for duplicate keys on every platform.
		env = append(env, "PGPASSWORD="+password)
	}
	return env
}

// runPgDump runs pg_dump in custom format with fixed arguments and no shell.
func runPgDump(ctx context.Context, bin, dumpPath, dbURL string) error {
	if strings.TrimSpace(dbURL) == "" {
		return errors.New("PostgreSQL 连接串未配置")
	}
	cctx, cancel := context.WithTimeout(ctx, PgDumpTimeout)
	defer cancel()
	cmd := exec.CommandContext(cctx, bin, "-Fc", "--no-owner", "--no-privileges", "--file", dumpPath, dbURL)
	cmd.Env = childEnv(databasePassword(dbURL))
	cmd.Stdin = nil
	cmd.Stdout = io.Discard
	stderr := &boundedBuffer{max: 8192}
	cmd.Stderr = stderr
	cmd.WaitDelay = 5 * time.Second
	if err := cmd.Run(); err != nil {
		if cctx.Err() == context.DeadlineExceeded {
			return errors.New("pg_dump 执行超时")
		}
		detail := SanitizeMessage(stderr.String(), dbURL, databasePassword(dbURL))
		if detail == "" {
			detail = "pg_dump 执行失败"
		}
		return errors.New(detail)
	}
	fi, err := os.Stat(dumpPath)
	if err != nil || !fi.Mode().IsRegular() || fi.Size() == 0 {
		return errors.New("pg_dump 未生成有效的转储文件")
	}
	return nil
}

// runPgRestore restores a custom-format dump into targetURL without shell.
func runPgRestore(ctx context.Context, bin, dumpPath, targetURL string) error {
	cctx, cancel := context.WithTimeout(ctx, PgRestoreTimeout)
	defer cancel()
	cmd := exec.CommandContext(cctx, bin, "--no-owner", "--no-privileges", "--dbname="+targetURL, dumpPath)
	cmd.Env = childEnv(databasePassword(targetURL))
	cmd.Stdin = nil
	cmd.Stdout = io.Discard
	stderr := &boundedBuffer{max: 8192}
	cmd.Stderr = stderr
	cmd.WaitDelay = 5 * time.Second
	if err := cmd.Run(); err != nil {
		if cctx.Err() == context.DeadlineExceeded {
			return errors.New("pg_restore 执行超时")
		}
		detail := SanitizeMessage(stderr.String(), targetURL, databasePassword(targetURL))
		if detail == "" {
			detail = "pg_restore 执行失败"
		}
		return errors.New(detail)
	}
	return nil
}

func validateVMBase(raw string) (string, error) {
	base := strings.TrimRight(strings.TrimSpace(raw), "/")
	if base == "" {
		return "", &VMUnavailableError{Message: "VictoriaMetrics 地址未配置"}
	}
	u, err := url.Parse(base)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return "", &VMUnavailableError{Message: "VictoriaMetrics 地址无效"}
	}
	return base, nil
}

// newVMHTTPClient intentionally ignores HTTP(S)_PROXY environment variables
// and disables transparent decompression so the native export stream is
// stored byte-for-byte.
func newVMHTTPClient() *http.Client {
	return &http.Client{
		Transport: &http.Transport{
			Proxy: nil,
			DialContext: (&net.Dialer{
				Timeout:   10 * time.Second,
				KeepAlive: 30 * time.Second,
			}).DialContext,
			TLSHandshakeTimeout:   10 * time.Second,
			ResponseHeaderTimeout: 60 * time.Second,
			ExpectContinueTimeout: time.Second,
			IdleConnTimeout:       30 * time.Second,
			DisableCompression:    true,
			MaxIdleConns:          4,
		},
	}
}

type trackingReader struct {
	r       io.Reader
	readErr error
}

func (t *trackingReader) Read(p []byte) (int, error) {
	n, err := t.r.Read(p)
	if err != nil && err != io.EOF {
		t.readErr = err
	}
	return n, err
}

// exportVMNative streams GET /api/v1/export/native into destPath.
func exportVMNative(ctx context.Context, vmBase, destPath string) (int64, error) {
	base, err := validateVMBase(vmBase)
	if err != nil {
		return 0, err
	}
	q := url.Values{}
	q.Set("match[]", `{__name__!=""}`)
	q.Set("start", "0")
	endpoint := base + "/api/v1/export/native?" + q.Encode()

	cctx, cancel := context.WithTimeout(ctx, VMExportTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(cctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return 0, &VMUnavailableError{Message: "VictoriaMetrics 导出请求无效"}
	}
	req.Header.Set("Accept-Encoding", "identity")
	client := newVMHTTPClient()
	defer client.CloseIdleConnections()
	resp, err := client.Do(req)
	if err != nil {
		if cctx.Err() == context.DeadlineExceeded {
			return 0, &VMUnavailableError{Message: "VictoriaMetrics 导出超时"}
		}
		return 0, &VMUnavailableError{Message: "VictoriaMetrics 不可用或无法连接"}
	}
	defer resp.Body.Close()
	if resp.StatusCode/100 != 2 {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 2048))
		msg := fmt.Sprintf("VictoriaMetrics 导出返回 HTTP %d", resp.StatusCode)
		if detail := SanitizeMessage(string(body)); detail != "" {
			msg += "：" + detail
		}
		return 0, &VMUnavailableError{Message: msg}
	}
	f, err := os.OpenFile(destPath, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return 0, errors.New("创建 VM 导出临时文件失败")
	}
	src := &trackingReader{r: resp.Body}
	n, copyErr := io.Copy(f, src)
	if copyErr == nil {
		copyErr = f.Sync()
	}
	if closeErr := f.Close(); copyErr == nil {
		copyErr = closeErr
	}
	if copyErr != nil {
		_ = os.Remove(destPath)
		if src.readErr != nil || cctx.Err() != nil {
			if cctx.Err() == context.DeadlineExceeded {
				return 0, &VMUnavailableError{Message: "VictoriaMetrics 导出超时"}
			}
			return 0, &VMUnavailableError{Message: "VictoriaMetrics 导出流中断"}
		}
		return 0, errors.New("写入 VM 导出临时文件失败")
	}
	return n, nil
}

// importVMNative POSTs a native export file to a VictoriaMetrics instance.
func importVMNative(ctx context.Context, vmBase, srcPath string) error {
	base, err := validateVMBase(vmBase)
	if err != nil {
		return err
	}
	fi, err := os.Stat(srcPath)
	if err != nil || !fi.Mode().IsRegular() || fi.Size() <= 0 {
		return errors.New("VM 导出文件不可用")
	}
	f, err := os.Open(srcPath)
	if err != nil {
		return errors.New("打开 VM 导出文件失败")
	}
	defer f.Close()
	cctx, cancel := context.WithTimeout(ctx, VMImportTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(cctx, http.MethodPost, base+"/api/v1/import/native", f)
	if err != nil {
		return errors.New("构造 VictoriaMetrics 导入请求失败")
	}
	req.ContentLength = fi.Size()
	req.Header.Set("Content-Type", "application/octet-stream")
	client := newVMHTTPClient()
	defer client.CloseIdleConnections()
	resp, err := client.Do(req)
	if err != nil {
		if cctx.Err() == context.DeadlineExceeded {
			return errors.New("VictoriaMetrics 导入超时")
		}
		return errors.New("无法连接 VictoriaMetrics 导入接口")
	}
	defer resp.Body.Close()
	if resp.StatusCode/100 != 2 {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 2048))
		msg := fmt.Sprintf("VictoriaMetrics 导入返回 HTTP %d", resp.StatusCode)
		if detail := SanitizeMessage(string(body)); detail != "" {
			msg += "：" + detail
		}
		return errors.New(msg)
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	return nil
}

const (
	tempDBPrefix = "micromgr_restore_"
	tempDBLen    = 12
)

var tempDBNameRE = regexp.MustCompile(`^micromgr_restore_[a-z0-9]{12}$`)

// randomTempDBName returns micromgr_restore_ followed by 12 random lowercase
// alphanumeric characters.
func randomTempDBName() (string, error) {
	const alphabet = "abcdefghijklmnopqrstuvwxyz0123456789"
	b := make([]byte, tempDBLen)
	max := big.NewInt(int64(len(alphabet)))
	for i := range b {
		n, err := rand.Int(rand.Reader, max)
		if err != nil {
			return "", err
		}
		b[i] = alphabet[n.Int64()]
	}
	return tempDBPrefix + string(b), nil
}

// dropTempDatabase terminates leftover sessions and drops the isolated
// database. It uses a fresh background context so cleanup still runs after a
// failed or timed-out drill.
func dropTempDatabase(baseURL, name string) error {
	if !tempDBNameRE.MatchString(name) {
		return errors.New("invalid temporary database name")
	}
	maintenanceURL, err := replaceDatabaseURL(baseURL, "postgres")
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()
	conn, err := pgx.Connect(ctx, maintenanceURL)
	if err != nil {
		return errors.New(SanitizeMessage(err.Error(), baseURL, maintenanceURL, databasePassword(baseURL)))
	}
	defer conn.Close(context.Background())
	_, _ = conn.Exec(ctx, `SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE datname=$1 AND pid <> pg_backend_pid()`, name)
	if _, err := conn.Exec(ctx, `DROP DATABASE IF EXISTS `+pgx.Identifier{name}.Sanitize()+` WITH (FORCE)`); err != nil {
		return errors.New(SanitizeMessage(err.Error(), baseURL, maintenanceURL, databasePassword(baseURL)))
	}
	return nil
}

// decodeMasterKey parses the base64 32-byte master key file format.
func decodeMasterKey(raw []byte) ([]byte, error) {
	s := strings.TrimSpace(string(raw))
	if s == "" {
		return nil, errors.New("empty master key")
	}
	key, err := base64.StdEncoding.DecodeString(s)
	if err != nil {
		key, err = base64.RawStdEncoding.DecodeString(s)
	}
	if err != nil || len(key) != 32 {
		return nil, errors.New("master key must be base64-encoded 32 bytes")
	}
	return key, nil
}
