package helperclient

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"time"

	"github.com/mkzhou1991/micro-ops/gen/helperv1"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
)

type RemoteError struct {
	Code    string
	Message string
}

func (e *RemoteError) Error() string {
	if e.Message == "" {
		return e.Code
	}
	return e.Code + ": " + e.Message
}

type Client struct {
	conn *grpc.ClientConn
	cli  helperv1.HelperClient
}

// Dial connects to the root helper over a Unix domain socket. The connection
// is local-only and is not exposed on any network interface.
func Dial(socket string) (*Client, error) {
	if socket == "" {
		return nil, errors.New("helper socket not configured")
	}
	conn, err := grpc.NewClient("passthrough:///helper",
		grpc.WithTransportCredentials(insecure.NewCredentials()),
		grpc.WithContextDialer(func(ctx context.Context, _ string) (net.Conn, error) {
			d := net.Dialer{Timeout: 2 * time.Second}
			return d.DialContext(ctx, "unix", socket)
		}),
		grpc.WithDefaultCallOptions(grpc.MaxCallRecvMsgSize(8<<20)),
	)
	if err != nil {
		return nil, err
	}
	return &Client{conn: conn, cli: helperv1.NewHelperClient(conn)}, nil
}

func (c *Client) Close() error {
	if c == nil || c.conn == nil {
		return nil
	}
	return c.conn.Close()
}

func (c *Client) Call(ctx context.Context, method string, payload any, jobID string) (json.RawMessage, error) {
	if c == nil || c.cli == nil {
		return nil, &RemoteError{Code: "helper_unavailable", Message: "helper not connected"}
	}
	if payload == nil {
		payload = map[string]any{}
	}
	payloadJSON, err := json.Marshal(payload)
	if err != nil {
		return nil, err
	}
	if _, hasDeadline := ctx.Deadline(); !hasDeadline {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, 100*time.Second)
		defer cancel()
	}
	resp, err := c.cli.Call(ctx, &helperv1.HelperRequest{
		Method: method, PayloadJson: string(payloadJSON), JobId: jobID,
	})
	if err != nil {
		return nil, fmt.Errorf("helper RPC: %w", err)
	}
	if !resp.Ok {
		return nil, &RemoteError{Code: resp.ErrorCode, Message: resp.Message}
	}
	if resp.DataJson == "" {
		return json.RawMessage("null"), nil
	}
	return json.RawMessage(resp.DataJson), nil
}

func (c *Client) Terminal(ctx context.Context) (helperv1.Helper_TerminalClient, error) {
	if c == nil || c.cli == nil {
		return nil, &RemoteError{Code: "helper_unavailable", Message: "helper not connected"}
	}
	return c.cli.Terminal(ctx)
}
