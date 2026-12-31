package helper

import (
	"errors"
	"io"

	"github.com/mkzhou1991/micro-ops/gen/helperv1"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

const (
	terminalMinCols = 20
	terminalMaxCols = 400
	terminalMinRows = 5
	terminalMaxRows = 200
	terminalPathEnv = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
)

// allowedTerminalShells is the closed set of shells the helper is willing to
// execute for an interactive terminal. Anything else falls back to /bin/sh.
var allowedTerminalShells = map[string]bool{
	"/bin/bash": true,
	"/bin/sh":   true,
	"/bin/zsh":  true,
	"/bin/dash": true,
}

// resolveShell maps a candidate login shell to the closed helper allowlist.
func resolveShell(candidate string) string {
	if allowedTerminalShells[candidate] {
		return candidate
	}
	return "/bin/sh"
}

// validateTerminalOpen enforces the local terminal policy and validates the
// open frame. The control plane performs the same checks, but the helper never
// trusts the agent to have done so.
func validateTerminalOpen(policy Policy, open *helperv1.TerminalOpen) error {
	if open == nil {
		return status.Error(codes.InvalidArgument, "terminal_open_required")
	}
	if !policy.AllowTerminal {
		return status.Error(codes.PermissionDenied, "terminal_disabled")
	}
	if open.GetUser() == "" || !policy.terminalUserAllowed(open.GetUser()) {
		return status.Error(codes.PermissionDenied, "terminal_user_not_allowed")
	}
	if open.GetCols() < terminalMinCols || open.GetCols() > terminalMaxCols ||
		open.GetRows() < terminalMinRows || open.GetRows() > terminalMaxRows {
		return status.Error(codes.InvalidArgument, "invalid_terminal_size")
	}
	return nil
}

// buildTerminalEnv returns the fixed environment for the shell process. No
// caller-supplied environment variables are accepted.
func buildTerminalEnv(username, home, shell string) []string {
	if home == "" {
		home = "/"
	}
	shell = resolveShell(shell)
	return []string{
		"HOME=" + home,
		"USER=" + username,
		"LOGNAME=" + username,
		"SHELL=" + shell,
		"TERM=xterm-256color",
		"LANG=C.UTF-8",
		"PATH=" + terminalPathEnv,
	}
}

// serveTerminalStream performs the policy, peer and first-frame checks shared
// by all platforms before dispatching to the build-specific implementation.
func (s *Service) serveTerminalStream(stream helperv1.Helper_TerminalServer) error {
	if !s.policy.AllowTerminal {
		return status.Error(codes.PermissionDenied, "terminal_disabled")
	}
	if err := s.authorizedPeer(stream.Context()); err != nil {
		return err
	}
	first, err := stream.Recv()
	if err != nil {
		if errors.Is(err, io.EOF) {
			return status.Error(codes.InvalidArgument, "terminal_open_required")
		}
		return err
	}
	open := first.GetOpen()
	if open == nil {
		return status.Error(codes.InvalidArgument, "terminal_open_required")
	}
	if err := validateTerminalOpen(s.policy, open); err != nil {
		return err
	}
	return serveTerminal(stream, s.policy, open)
}
