//go:build !linux

package helper

import (
	"context"
	"errors"
	"net"

	"google.golang.org/grpc/credentials"
)

type peerCreds struct{}

func newPeerCreds() credentials.TransportCredentials       { return peerCreds{} }
func NewPeerCredentials() credentials.TransportCredentials { return peerCreds{} }
func (peerCreds) Info() credentials.ProtocolInfo {
	return credentials.ProtocolInfo{SecurityProtocol: "unix-so-peercred", SecurityVersion: "1"}
}
func (peerCreds) ClientHandshake(context.Context, string, net.Conn) (net.Conn, credentials.AuthInfo, error) {
	return nil, nil, errors.New("peercreds is server-side only")
}
func (peerCreds) ServerHandshake(net.Conn) (net.Conn, credentials.AuthInfo, error) {
	return nil, nil, errors.New("SO_PEERCRED helper is only supported on Linux")
}
func (peerCreds) Clone() credentials.TransportCredentials { return peerCreds{} }
func (peerCreds) OverrideServerName(string) error         { return nil }
