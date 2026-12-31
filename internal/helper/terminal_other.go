//go:build !linux

package helper

import (
	"github.com/mkzhou1991/micro-ops/gen/helperv1"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

func serveTerminal(stream helperv1.Helper_TerminalServer, policy Policy, open *helperv1.TerminalOpen) error {
	return status.Error(codes.Unimplemented, "terminal_unsupported_platform")
}
