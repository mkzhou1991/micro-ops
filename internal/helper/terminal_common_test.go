package helper

import (
	"context"
	"io"
	"runtime"
	"strings"
	"testing"

	"github.com/mkzhou1991/micro-ops/gen/helperv1"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/peer"
	"google.golang.org/grpc/status"
)

type fakePeerAuth struct{ uid int }

func (a fakePeerAuth) AuthType() string { return "test-peer" }
func (a fakePeerAuth) PeerUID() int     { return a.uid }

type fakeTerminalStream struct {
	ctx     context.Context
	recv    []*helperv1.TerminalFrame
	idx     int
	recvErr error
	sent    []*helperv1.TerminalFrame
}

var _ helperv1.Helper_TerminalServer = (*fakeTerminalStream)(nil)

func (f *fakeTerminalStream) Send(fr *helperv1.TerminalFrame) error {
	f.sent = append(f.sent, fr)
	return nil
}

func (f *fakeTerminalStream) Recv() (*helperv1.TerminalFrame, error) {
	if f.idx < len(f.recv) {
		fr := f.recv[f.idx]
		f.idx++
		return fr, nil
	}
	if f.recvErr != nil {
		return nil, f.recvErr
	}
	return nil, io.EOF
}

func (f *fakeTerminalStream) SetHeader(metadata.MD) error  { return nil }
func (f *fakeTerminalStream) SendHeader(metadata.MD) error { return nil }
func (f *fakeTerminalStream) SetTrailer(metadata.MD)       {}
func (f *fakeTerminalStream) Context() context.Context     { return f.ctx }
func (f *fakeTerminalStream) SendMsg(any) error            { return nil }
func (f *fakeTerminalStream) RecvMsg(any) error            { return nil }

func peerCtx(uid int) context.Context {
	return peer.NewContext(context.Background(), &peer.Peer{AuthInfo: fakePeerAuth{uid: uid}})
}

func terminalTestPolicy() Policy {
	p := DefaultPolicy()
	p.AllowTerminal = true
	p.TerminalUsers = []string{"ops", "deploy"}
	p.AgentUID = 1000
	return p
}

func TestResolveShellWhitelist(t *testing.T) {
	cases := map[string]string{
		"/bin/bash":      "/bin/bash",
		"/bin/sh":        "/bin/sh",
		"/bin/zsh":       "/bin/zsh",
		"/bin/dash":      "/bin/dash",
		"":               "/bin/sh",
		"/usr/bin/fish":  "/bin/sh",
		"/bin/bash -i":   "/bin/sh",
		"/bin/bash;id":   "/bin/sh",
		"/usr/bin/bash":  "/bin/sh",
		"/bin/../bin/sh": "/bin/sh",
	}
	for in, want := range cases {
		if got := resolveShell(in); got != want {
			t.Errorf("resolveShell(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestBuildTerminalEnv(t *testing.T) {
	env := buildTerminalEnv("ops", "/home/ops", "/bin/bash")
	joined := "\x00" + strings.Join(env, "\x00") + "\x00"
	for _, want := range []string{
		"HOME=/home/ops", "USER=ops", "LOGNAME=ops", "SHELL=/bin/bash",
		"TERM=xterm-256color", "LANG=C.UTF-8",
		"PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
	} {
		if !strings.Contains(joined, "\x00"+want+"\x00") {
			t.Errorf("env missing %q: %v", want, env)
		}
	}
	if len(env) != 7 {
		t.Fatalf("env has %d entries, want 7: %v", len(env), env)
	}
	// Home falls back to / and disallowed shells fall back to /bin/sh.
	env = buildTerminalEnv("ops", "", "/usr/bin/fish")
	if env[0] != "HOME=/" || env[3] != "SHELL=/bin/sh" {
		t.Fatalf("fallback env = %v", env)
	}
}

func validOpen(user string, cols, rows int32) *helperv1.TerminalOpen {
	return &helperv1.TerminalOpen{User: user, Cols: cols, Rows: rows, Reason: "remote-terminal"}
}

func TestValidateTerminalOpen(t *testing.T) {
	p := terminalTestPolicy()
	if err := validateTerminalOpen(p, validOpen("ops", 80, 24)); err != nil {
		t.Fatalf("valid open rejected: %v", err)
	}
	if err := validateTerminalOpen(p, validOpen("deploy", 20, 5)); err != nil {
		t.Fatalf("min size rejected: %v", err)
	}
	if err := validateTerminalOpen(p, validOpen("deploy", 400, 200)); err != nil {
		t.Fatalf("max size rejected: %v", err)
	}

	check := func(name string, policy Policy, open *helperv1.TerminalOpen, wantCode codes.Code, wantMsg string) {
		t.Helper()
		err := validateTerminalOpen(policy, open)
		if status.Code(err) != wantCode {
			t.Fatalf("%s: code = %v, want %v (err=%v)", name, status.Code(err), wantCode, err)
		}
		if wantMsg != "" && status.Convert(err).Message() != wantMsg {
			t.Fatalf("%s: message = %q, want %q", name, status.Convert(err).Message(), wantMsg)
		}
	}

	check("nil open", p, nil, codes.InvalidArgument, "terminal_open_required")
	disabled := p
	disabled.AllowTerminal = false
	check("terminal disabled", disabled, validOpen("ops", 80, 24), codes.PermissionDenied, "terminal_disabled")
	check("user not allowed", p, validOpen("root", 80, 24), codes.PermissionDenied, "terminal_user_not_allowed")
	check("user case sensitive", p, validOpen("OPS", 80, 24), codes.PermissionDenied, "terminal_user_not_allowed")
	check("empty user", p, validOpen("", 80, 24), codes.PermissionDenied, "terminal_user_not_allowed")
	check("user injection", p, validOpen("ops;id", 80, 24), codes.PermissionDenied, "terminal_user_not_allowed")
	check("cols low", p, validOpen("ops", 19, 24), codes.InvalidArgument, "invalid_terminal_size")
	check("cols high", p, validOpen("ops", 401, 24), codes.InvalidArgument, "invalid_terminal_size")
	check("rows low", p, validOpen("ops", 80, 4), codes.InvalidArgument, "invalid_terminal_size")
	check("rows high", p, validOpen("ops", 80, 201), codes.InvalidArgument, "invalid_terminal_size")

	// Empty allowlist rejects every user.
	empty := p
	empty.TerminalUsers = nil
	check("empty allowlist", empty, validOpen("ops", 80, 24), codes.PermissionDenied, "terminal_user_not_allowed")
}

func TestServiceTerminalDisabled(t *testing.T) {
	p := DefaultPolicy()
	if p.AllowTerminal {
		t.Fatal("default policy must disable terminal")
	}
	svc := NewService(p)
	err := svc.Terminal(nil)
	if status.Code(err) != codes.PermissionDenied || status.Convert(err).Message() != "terminal_disabled" {
		t.Fatalf("disabled terminal error = %v", err)
	}
}

func TestServeTerminalStreamChecksBeforePTY(t *testing.T) {
	p := terminalTestPolicy()
	newSvc := func(policy Policy) *Service {
		return &Service{policy: policy}
	}

	t.Run("peer credentials required", func(t *testing.T) {
		stream := &fakeTerminalStream{ctx: context.Background()}
		err := newSvc(p).Terminal(stream)
		if status.Code(err) != codes.Unauthenticated {
			t.Fatalf("missing peer: code = %v, want Unauthenticated", status.Code(err))
		}
		if len(stream.recv) != 0 {
			t.Fatal("stream was read before peer check")
		}
	})

	t.Run("wrong peer uid rejected", func(t *testing.T) {
		stream := &fakeTerminalStream{
			ctx:  peerCtx(999),
			recv: []*helperv1.TerminalFrame{{Kind: &helperv1.TerminalFrame_Open{Open: validOpen("ops", 80, 24)}}},
		}
		err := newSvc(p).Terminal(stream)
		if status.Code(err) != codes.PermissionDenied {
			t.Fatalf("wrong peer: code = %v, want PermissionDenied", status.Code(err))
		}
		if stream.idx != 0 {
			t.Fatal("stream was read before peer authorization")
		}
	})

	t.Run("root peer allowed", func(t *testing.T) {
		// root is only accepted when agent_uid is explicitly configured to 0
		rootPolicy := p
		rootPolicy.AgentUID = 0
		stream := &fakeTerminalStream{
			ctx:  peerCtx(0),
			recv: []*helperv1.TerminalFrame{{Kind: &helperv1.TerminalFrame_Data{Data: []byte("x")}}},
		}
		err := newSvc(rootPolicy).Terminal(stream)
		if status.Code(err) != codes.InvalidArgument || status.Convert(err).Message() != "terminal_open_required" {
			t.Fatalf("non-open first frame error = %v", err)
		}
	})

	t.Run("data first frame invalid", func(t *testing.T) {
		stream := &fakeTerminalStream{
			ctx:  peerCtx(p.AgentUID),
			recv: []*helperv1.TerminalFrame{{Kind: &helperv1.TerminalFrame_Data{Data: []byte("x")}}},
		}
		err := newSvc(p).Terminal(stream)
		if status.Code(err) != codes.InvalidArgument || status.Convert(err).Message() != "terminal_open_required" {
			t.Fatalf("data first frame error = %v", err)
		}
	})

	t.Run("empty first recv invalid", func(t *testing.T) {
		stream := &fakeTerminalStream{ctx: peerCtx(p.AgentUID)}
		err := newSvc(p).Terminal(stream)
		if status.Code(err) != codes.InvalidArgument || status.Convert(err).Message() != "terminal_open_required" {
			t.Fatalf("EOF first frame error = %v", err)
		}
	})

	t.Run("user not allowlisted", func(t *testing.T) {
		stream := &fakeTerminalStream{
			ctx:  peerCtx(p.AgentUID),
			recv: []*helperv1.TerminalFrame{{Kind: &helperv1.TerminalFrame_Open{Open: validOpen("root", 80, 24)}}},
		}
		err := newSvc(p).Terminal(stream)
		if status.Code(err) != codes.PermissionDenied || status.Convert(err).Message() != "terminal_user_not_allowed" {
			t.Fatalf("disallowed user error = %v", err)
		}
		if len(stream.sent) != 0 {
			t.Fatal("helper sent frames for a rejected user")
		}
	})

	t.Run("invalid size rejected", func(t *testing.T) {
		stream := &fakeTerminalStream{
			ctx:  peerCtx(p.AgentUID),
			recv: []*helperv1.TerminalFrame{{Kind: &helperv1.TerminalFrame_Open{Open: validOpen("ops", 10, 24)}}},
		}
		err := newSvc(p).Terminal(stream)
		if status.Code(err) != codes.InvalidArgument || status.Convert(err).Message() != "invalid_terminal_size" {
			t.Fatalf("invalid size error = %v", err)
		}
	})

	t.Run("disabled policy checked first", func(t *testing.T) {
		disabled := p
		disabled.AllowTerminal = false
		stream := &fakeTerminalStream{ctx: context.Background()}
		err := newSvc(disabled).Terminal(stream)
		if status.Code(err) != codes.PermissionDenied || status.Convert(err).Message() != "terminal_disabled" {
			t.Fatalf("disabled policy error = %v", err)
		}
	})

	t.Run("non-linux returns unimplemented after validation", func(t *testing.T) {
		if runtime.GOOS == "linux" {
			t.Skip("linux would start a real PTY; covered by container integration test")
		}
		stream := &fakeTerminalStream{
			ctx:  peerCtx(p.AgentUID),
			recv: []*helperv1.TerminalFrame{{Kind: &helperv1.TerminalFrame_Open{Open: validOpen("ops", 80, 24)}}},
		}
		err := newSvc(p).Terminal(stream)
		if status.Code(err) != codes.Unimplemented {
			t.Fatalf("non-linux error = %v, want Unimplemented", err)
		}
	})
}
