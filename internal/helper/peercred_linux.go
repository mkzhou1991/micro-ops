//go:build linux

package helper

import (
	"context"
	"errors"
	"net"
	"syscall"

	"google.golang.org/grpc/credentials"
)

type peerCreds struct{}

type peerAuthInfo struct {
	uid int
	pid int
}

func (a *peerAuthInfo) AuthType() string { return "unix-so-peercred" }
func (a *peerAuthInfo) PeerUID() int     { return a.uid }
func (a *peerAuthInfo) PeerPID() int     { return a.pid }

func newPeerCreds() credentials.TransportCredentials { return peerCreds{} }

// NewPeerCredentials returns server-side transport credentials that collect
// and verify SO_PEERCRED on the accepted Unix socket.
func NewPeerCredentials() credentials.TransportCredentials { return peerCreds{} }

func (peerCreds) Info() credentials.ProtocolInfo {
	return credentials.ProtocolInfo{SecurityProtocol: "unix-so-peercred", SecurityVersion: "1"}
}

func (peerCreds) ClientHandshake(context.Context, string, net.Conn) (net.Conn, credentials.AuthInfo, error) {
	return nil, nil, errors.New("peercreds is server-side only")
}

func (peerCreds) ServerHandshake(rawConn net.Conn) (net.Conn, credentials.AuthInfo, error) {
	sc, ok := rawConn.(syscall.Conn)
	if !ok {
		return nil, nil, errors.New("connection does not expose a raw file descriptor")
	}
	rc, err := sc.SyscallConn()
	if err != nil {
		return nil, nil, err
	}
	var ucred *syscall.Ucred
	var sockErr error
	if err := rc.Control(func(fd uintptr) {
		ucred, sockErr = syscall.GetsockoptUcred(int(fd), syscall.SOL_SOCKET, syscall.SO_PEERCRED)
	}); err != nil {
		return nil, nil, err
	}
	if sockErr != nil {
		return nil, nil, sockErr
	}
	return rawConn, &peerAuthInfo{uid: int(ucred.Uid), pid: int(ucred.Pid)}, nil
}

func (peerCreds) Clone() credentials.TransportCredentials { return peerCreds{} }
func (peerCreds) OverrideServerName(string) error         { return nil }
