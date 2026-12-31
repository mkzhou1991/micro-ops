//go:build linux

package helper

import (
	"bufio"
	"io"
	"os"
	"os/exec"
	"os/user"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/creack/pty"
	"github.com/mkzhou1991/micro-ops/gen/helperv1"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

const (
	terminalSessionMax = 60 * time.Minute
	terminalReadChunk  = 32 * 1024
	terminalCloseGrace = 3 * time.Second
)

// serveTerminal runs the interactive shell for one helper Terminal stream. The
// server-side terminal lifetime is capped at 30 minutes; the 60 minute limit
// here is only a backstop in case the control plane disappears.
func serveTerminal(stream helperv1.Helper_TerminalServer, policy Policy, open *helperv1.TerminalOpen) error {
	ctx := stream.Context()
	username := open.GetUser()
	u, err := user.Lookup(username)
	if err != nil {
		return status.Error(codes.PermissionDenied, "terminal_user_not_found")
	}
	uid64, err := strconv.ParseUint(u.Uid, 10, 32)
	if err != nil {
		return status.Error(codes.Internal, "terminal_user_lookup_failed")
	}
	gid64, err := strconv.ParseUint(u.Gid, 10, 32)
	if err != nil {
		return status.Error(codes.Internal, "terminal_user_lookup_failed")
	}
	uid, gid := uint32(uid64), uint32(gid64)
	euid := os.Geteuid()
	if euid != 0 && int(uid) != euid {
		return status.Error(codes.PermissionDenied, "terminal_user_switch_denied")
	}

	shell := resolveShell(passwdShell(username))
	home := u.HomeDir
	if home == "" {
		home = "/"
	}
	if st, serr := os.Stat(home); serr != nil || !st.IsDir() {
		home = "/"
	}

	// argv is fixed: the requested shell with an explicit login flag. No field
	// from the open frame is ever spliced into argv.
	cmd := exec.Command(shell, "-l")
	cmd.Dir = home
	cmd.Env = buildTerminalEnv(username, home, shell)
	if euid == 0 {
		groups := []uint32{gid}
		seen := map[uint32]bool{gid: true}
		if gids, gerr := u.GroupIds(); gerr == nil {
			for _, gs := range gids {
				if v, perr := strconv.ParseUint(gs, 10, 32); perr == nil && !seen[uint32(v)] {
					seen[uint32(v)] = true
					groups = append(groups, uint32(v))
				}
			}
		}
		cmd.SysProcAttr = &syscall.SysProcAttr{
			Credential: &syscall.Credential{Uid: uid, Gid: gid, Groups: groups},
		}
	}

	ptmx, err := pty.StartWithSize(cmd, &pty.Winsize{
		Cols: uint16(open.GetCols()),
		Rows: uint16(open.GetRows()),
	})
	if err != nil {
		return status.Error(codes.Internal, "terminal_start_failed")
	}

	var sendMu sync.Mutex
	var sendClosed atomic.Bool
	sendFrame := func(fr *helperv1.TerminalFrame) error {
		sendMu.Lock()
		defer sendMu.Unlock()
		if sendClosed.Load() {
			return io.ErrClosedPipe
		}
		return stream.Send(fr)
	}

	// PTY output -> agent stream.
	readerDone := make(chan struct{})
	go func() {
		defer close(readerDone)
		buf := make([]byte, terminalReadChunk)
		for {
			n, rerr := ptmx.Read(buf)
			if n > 0 {
				chunk := make([]byte, n)
				copy(chunk, buf[:n])
				if serr := sendFrame(&helperv1.TerminalFrame{Kind: &helperv1.TerminalFrame_Data{Data: chunk}}); serr != nil {
					return
				}
			}
			if rerr != nil {
				return
			}
		}
	}()

	// Agent stream -> PTY input / resize / close.
	recvCh := make(chan error, 1)
	go func() {
		for {
			frame, rerr := stream.Recv()
			if rerr != nil {
				recvCh <- rerr
				return
			}
			if frame == nil {
				continue
			}
			if data := frame.GetData(); len(data) > 0 {
				if _, werr := ptmx.Write(data); werr != nil {
					recvCh <- werr
					return
				}
				continue
			}
			if rs := frame.GetResize(); rs != nil {
				if rs.GetCols() >= terminalMinCols && rs.GetCols() <= terminalMaxCols &&
					rs.GetRows() >= terminalMinRows && rs.GetRows() <= terminalMaxRows {
					_ = pty.Setsize(ptmx, &pty.Winsize{Cols: uint16(rs.GetCols()), Rows: uint16(rs.GetRows())})
				}
				continue
			}
			if frame.GetClose() != nil {
				recvCh <- io.EOF
				return
			}
			// Subsequent open frames are ignored; the first frame already
			// established the session parameters.
		}
	}()

	maxTimer := time.NewTimer(terminalSessionMax)
	defer maxTimer.Stop()

	select {
	case <-ctx.Done():
	case <-maxTimer.C:
	case <-recvCh:
	case <-readerDone:
	}

	// Stop accepting further sends before tearing the PTY down.
	sendClosed.Store(true)
	_ = ptmx.Close()
	terminateTerminalProcess(cmd)
	select {
	case <-readerDone:
	case <-time.After(time.Second):
	}
	return nil
}

// passwdShell returns the login shell field for username from /etc/passwd.
func passwdShell(username string) string {
	f, err := os.Open("/etc/passwd")
	if err != nil {
		return ""
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := sc.Text()
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		parts := strings.SplitN(line, ":", 7)
		if len(parts) == 7 && parts[0] == username {
			return parts[6]
		}
	}
	return ""
}

// terminateTerminalProcess closes the PTY, sends SIGHUP to the session's
// process group and reaps the child. If the shell ignores SIGHUP it is killed
// after a short grace period so no zombie is left behind.
func terminateTerminalProcess(cmd *exec.Cmd) {
	if cmd == nil || cmd.Process == nil {
		return
	}
	pid := cmd.Process.Pid
	_ = syscall.Kill(-pid, syscall.SIGHUP)
	_ = cmd.Process.Signal(syscall.SIGHUP)
	done := make(chan struct{})
	go func() {
		_ = cmd.Wait()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(terminalCloseGrace):
		_ = cmd.Process.Kill()
		<-done
	}
}
