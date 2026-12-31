//go:build linux

package helper

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

const (
	portACLRunDir       = "/run/micromgr"
	portACLRevisionName = "port_acl_revision"
	portACLStateName    = "port_acl_state.json"
	portACLListingLimit = 8192
)

// portACLApplyMu serialises table rebuilds inside one helper process.
var portACLApplyMu sync.Mutex

func portACLRevisionPath() string { return filepath.Join(portACLRunDir, portACLRevisionName) }
func portACLStatePath() string    { return filepath.Join(portACLRunDir, portACLStateName) }

func portACLCompactMessage(s string) string {
	s = strings.Join(strings.Fields(strings.ReplaceAll(s, "\n", " ")), " ")
	rs := []rune(s)
	if len(rs) > 400 {
		s = string(rs[:400]) + "…"
	}
	return s
}

func portACLPermissionError(out string) bool {
	lower := strings.ToLower(out)
	for _, needle := range []string{"permission denied", "operation not permitted", "must be root", "requires root", "insufficient privileges"} {
		if strings.Contains(lower, needle) {
			return true
		}
	}
	return false
}

func truncatePortACLText(s string, limit int) string {
	if len(s) <= limit {
		return s
	}
	return s[:limit] + "\n...[truncated]"
}

func readPortACLRevision() int {
	raw, err := os.ReadFile(portACLRevisionPath())
	if err != nil {
		return 0
	}
	n, err := strconv.Atoi(strings.TrimSpace(string(raw)))
	if err != nil || n < 0 {
		return 0
	}
	return n
}

type portACLStateFile struct {
	Revision      int            `json:"revision"`
	Entries       []PortACLEntry `json:"entries"`
	UpdatedAt     string         `json:"updated_at"`
	RulesetSHA256 string         `json:"ruleset_hash,omitempty"`
}

func readPortACLState() (portACLStateFile, bool) {
	var st portACLStateFile
	raw, err := os.ReadFile(portACLStatePath())
	if err != nil {
		return st, false
	}
	if err := json.Unmarshal(raw, &st); err != nil {
		return st, false
	}
	return st, true
}

// ensurePortACLRunDir makes sure /run/micromgr exists, is a real directory,
// is owned by root and is not group/world writable. Existing installations use
// 0750 root:micromgr so the non-root agent can reach the helper socket; that
// mode is accepted (only root can write). A newly created directory is 0700.
func ensurePortACLRunDir() error {
	fi, err := os.Lstat(portACLRunDir)
	if errors.Is(err, os.ErrNotExist) {
		if err := os.MkdirAll(portACLRunDir, 0o700); err != nil {
			return fmt.Errorf("create %s: %w", portACLRunDir, err)
		}
		_ = os.Chmod(portACLRunDir, 0o700)
		fi, err = os.Lstat(portACLRunDir)
	}
	if err != nil {
		return fmt.Errorf("stat %s: %w", portACLRunDir, err)
	}
	if fi.Mode()&os.ModeSymlink != 0 || !fi.IsDir() {
		return fmt.Errorf("%s is not a regular directory", portACLRunDir)
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok || st.Uid != 0 {
		return fmt.Errorf("%s must be owned by root", portACLRunDir)
	}
	if fi.Mode().Perm()&0o022 != 0 {
		return fmt.Errorf("%s must not be group or world writable", portACLRunDir)
	}
	return nil
}

func runPortACLNft(ctx context.Context, timeout time.Duration, nftPath string, args ...string) (string, error) {
	cctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	cmd := exec.CommandContext(cctx, nftPath, args...)
	out, err := cmd.CombinedOutput()
	return strings.TrimSpace(string(out)), err
}

// writePortACLTemp writes a root-only temporary nft script inside /run/micromgr.
func writePortACLTemp(content string) (string, error) {
	f, err := os.CreateTemp(portACLRunDir, "port_acl-*.nft")
	if err != nil {
		return "", err
	}
	name := f.Name()
	if err := f.Chmod(0o600); err != nil {
		_ = f.Close()
		_ = os.Remove(name)
		return "", err
	}
	if _, err := f.WriteString(content); err != nil {
		_ = f.Close()
		_ = os.Remove(name)
		return "", err
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		_ = os.Remove(name)
		return "", err
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(name)
		return "", err
	}
	return name, nil
}

func writeFileAtomicPortACL(path, content string, perm os.FileMode) error {
	dir := filepath.Dir(path)
	f, err := os.CreateTemp(dir, ".port_acl-*.tmp")
	if err != nil {
		return err
	}
	tmp := f.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmp)
		}
	}()
	if err := f.Chmod(perm); err != nil {
		_ = f.Close()
		return err
	}
	if _, err := f.WriteString(content); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		return err
	}
	cleanup = false
	return nil
}

func writePortACLRevision(rev int) error {
	return writeFileAtomicPortACL(portACLRevisionPath(), strconv.Itoa(rev)+"\n", 0o600)
}

func writePortACLState(pol PortACLPolicy, rulesetHash string) error {
	st := portACLStateFile{
		Revision: pol.Revision, Entries: pol.Entries,
		UpdatedAt: time.Now().UTC().Format(time.RFC3339), RulesetSHA256: rulesetHash,
	}
	raw, err := json.Marshal(st)
	if err != nil {
		return err
	}
	return writeFileAtomicPortACL(portACLStatePath(), string(raw)+"\n", 0o600)
}

// restorePortACLTable rolls the dedicated table back to the previous listing
// (or removes it when it did not exist before). It only ever touches
// inet micromgr_port_acl and never flushes the global ruleset.
func restorePortACLTable(ctx context.Context, nftPath string, hadPrev bool, prevListing string) error {
	// Best-effort delete of the table created/updated by the failed attempt.
	_, _ = runPortACLNft(ctx, 10*time.Second, nftPath, "delete", "table", "inet", PortACLTableName)
	if !hadPrev || strings.TrimSpace(prevListing) == "" {
		return nil
	}
	tmp, err := writePortACLTemp(prevListing + "\n")
	if err != nil {
		return fmt.Errorf("write rollback script: %w", err)
	}
	defer os.Remove(tmp)
	out, err := runPortACLNft(ctx, 20*time.Second, nftPath, "-f", tmp)
	if err != nil {
		return fmt.Errorf("reload previous rules: %s", portACLCompactMessage(out+" "+err.Error()))
	}
	return nil
}

// rollbackAfterApplyFailure handles a failed `nft -f`. Because nft applies a
// file as one transaction, a failed apply normally leaves the previous table
// intact; in that case nothing is touched. Only if the live table differs from
// the previous version (or a table unexpectedly exists when none existed
// before) is an explicit restore attempted. The rollback uses its own deadline
// so a cancelled/timed-out apply context cannot interrupt it.
func rollbackAfterApplyFailure(nftPath string, hadPrev bool, prevListing string) error {
	rbCtx, cancel := context.WithTimeout(context.Background(), 25*time.Second)
	defer cancel()
	cur, curErr := runPortACLNft(rbCtx, 8*time.Second, nftPath, "list", "table", "inet", PortACLTableName)
	curTrim := strings.TrimSpace(cur)
	if hadPrev {
		if curErr == nil && curTrim == strings.TrimSpace(prevListing) {
			return nil
		}
		return restorePortACLTable(rbCtx, nftPath, true, prevListing)
	}
	if curErr != nil || curTrim == "" {
		return nil
	}
	return restorePortACLTable(rbCtx, nftPath, false, "")
}

// rollbackToPreviousTable restores the previous listing after the new table
// was loaded but post-check or state persistence failed.
func rollbackToPreviousTable(nftPath string, hadPrev bool, prevListing string) error {
	rbCtx, cancel := context.WithTimeout(context.Background(), 25*time.Second)
	defer cancel()
	return restorePortACLTable(rbCtx, nftPath, hadPrev, prevListing)
}

func (o *linuxOps) PortACLStatus(ctx context.Context) (any, error) {
	res := map[string]any{
		"available":    false,
		"revision":     readPortACLRevision(),
		"ruleset_hash": "",
		"table":        "inet " + PortACLTableName,
	}
	nftPath, err := exec.LookPath("nft")
	if err != nil {
		res["message"] = "nft not installed"
		return res, nil
	}
	out, listErr := runPortACLNft(ctx, 8*time.Second, nftPath, "list", "table", "inet", PortACLTableName)
	if listErr != nil || strings.TrimSpace(out) == "" {
		if listErr != nil {
			res["message"] = portACLCompactMessage(out + " " + listErr.Error())
		} else {
			res["message"] = "table inet " + PortACLTableName + " is not loaded"
		}
		return res, nil
	}
	rev := readPortACLRevision()
	sum := sha256.Sum256([]byte(out))
	res["available"] = true
	res["revision"] = rev
	res["ruleset_hash"] = hex.EncodeToString(sum[:])
	res["ruleset"] = truncatePortACLText(out, portACLListingLimit)
	if st, ok := readPortACLState(); ok && st.Revision == rev {
		res["entries"] = st.Entries
	}
	return res, nil
}

// PortACLApply validates a typed ACL policy and atomically rebuilds the
// dedicated table inet micromgr_port_acl. It never touches any other table,
// never uses a shell and never executes caller-supplied rule text.
func (o *linuxOps) PortACLApply(ctx context.Context, policy map[string]any) (any, error) {
	pol, err := ParsePortACLPolicy(policy)
	if err != nil {
		return nil, err
	}
	nftPath, err := exec.LookPath("nft")
	if err != nil {
		return nil, codeErr("nftables_unavailable", "nft not installed on this host")
	}
	if os.Geteuid() != 0 {
		return nil, codeErr("nftables_unavailable", "port ACL apply requires root/CAP_NET_ADMIN")
	}

	portACLApplyMu.Lock()
	defer portACLApplyMu.Unlock()

	if err := ensurePortACLRunDir(); err != nil {
		return nil, codeErr("acl_apply_failed", err.Error())
	}
	prevRevision := readPortACLRevision()
	prevListing, prevErr := runPortACLNft(ctx, 10*time.Second, nftPath, "list", "table", "inet", PortACLTableName)
	hadPrev := prevErr == nil && strings.TrimSpace(prevListing) != ""

	script := PortACLScript(pol)
	tmp, err := writePortACLTemp(script)
	if err != nil {
		return nil, codeErr("acl_apply_failed", "写临时规则文件失败: "+err.Error())
	}
	defer os.Remove(tmp)

	out, applyErr := runPortACLNft(ctx, 20*time.Second, nftPath, "-f", tmp)
	if applyErr != nil {
		rbErr := rollbackAfterApplyFailure(nftPath, hadPrev, prevListing)
		msg := "nft apply failed: " + portACLCompactMessage(out+" "+applyErr.Error())
		if rbErr != nil {
			msg += "; rollback failed: " + portACLCompactMessage(rbErr.Error())
		}
		if portACLPermissionError(out + " " + applyErr.Error()) {
			return nil, codeErr("nftables_unavailable", "port ACL apply requires root/CAP_NET_ADMIN: "+msg)
		}
		return nil, codeErr("acl_apply_failed", msg)
	}

	listing, listErr := runPortACLNft(ctx, 10*time.Second, nftPath, "list", "table", "inet", PortACLTableName)
	if listErr != nil || !VerifyPortACLListing(listing, PortACLScriptDropCount(pol)) {
		rbErr := rollbackToPreviousTable(nftPath, hadPrev, prevListing)
		_ = writePortACLRevision(prevRevision)
		msg := "nft post-check failed"
		if listErr != nil {
			msg += ": " + portACLCompactMessage(listing+" "+listErr.Error())
		}
		if rbErr != nil {
			msg += "; rollback failed: " + portACLCompactMessage(rbErr.Error())
		}
		return nil, codeErr("acl_apply_failed", msg)
	}

	sum := sha256.Sum256([]byte(listing))
	hash := hex.EncodeToString(sum[:])
	if err := writePortACLState(pol, hash); err != nil {
		rbErr := rollbackToPreviousTable(nftPath, hadPrev, prevListing)
		_ = writePortACLRevision(prevRevision)
		msg := "persist ACL state failed: " + err.Error()
		if rbErr != nil {
			msg += "; rollback failed: " + portACLCompactMessage(rbErr.Error())
		}
		return nil, codeErr("acl_apply_failed", msg)
	}
	if err := writePortACLRevision(pol.Revision); err != nil {
		rbErr := rollbackToPreviousTable(nftPath, hadPrev, prevListing)
		_ = writePortACLRevision(prevRevision)
		msg := "persist ACL revision failed: " + err.Error()
		if rbErr != nil {
			msg += "; rollback failed: " + portACLCompactMessage(rbErr.Error())
		}
		return nil, codeErr("acl_apply_failed", msg)
	}
	return map[string]any{
		"ok": true, "applied": true, "table": "inet " + PortACLTableName,
		"revision": pol.Revision, "previous_revision": prevRevision,
		"entries": len(pol.Entries), "drop_rules": PortACLScriptDropCount(pol),
		"ruleset_hash": hash, "ruleset": truncatePortACLText(listing, portACLListingLimit),
	}, nil
}
