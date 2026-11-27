package wire

import (
	"context"

	"github.com/coder/websocket"

	"github.com/ohno1007/wifi_mcp/internal/secure"
)

// Link is the data plane of one device↔relay connection, either a plain
// WebSocket (permessage-deflate negotiated by the library) or a WMS1 secure
// channel carried in binary WebSocket messages.
type Link interface {
	// ReadBatch returns the next batch of frames.
	ReadBatch(ctx context.Context) ([]byte, error)
	// WriteBatch sends a batch. opaque batches (already end-to-end encrypted)
	// are not compressed again.
	WriteBatch(ctx context.Context, b []byte, opaque bool) error
	Ping(ctx context.Context) error
	Close()
}

// WSMsg adapts a WebSocket to secure.MsgConn (binary messages only).
type WSMsg struct{ C *websocket.Conn }

func (w WSMsg) ReadMsg(ctx context.Context) ([]byte, error) {
	for {
		typ, data, err := w.C.Read(ctx)
		if err != nil {
			return nil, err
		}
		if typ == websocket.MessageBinary {
			return data, nil
		}
	}
}

func (w WSMsg) WriteMsg(ctx context.Context, b []byte) error {
	return w.C.Write(ctx, websocket.MessageBinary, b)
}

type plainLink struct{ c *websocket.Conn }

// NewPlainLink wraps an unencrypted (or TLS-protected) WebSocket.
func NewPlainLink(c *websocket.Conn) Link { return plainLink{c} }

func (l plainLink) ReadBatch(ctx context.Context) ([]byte, error) { return WSMsg{l.c}.ReadMsg(ctx) }
func (l plainLink) WriteBatch(ctx context.Context, b []byte, _ bool) error {
	return l.c.Write(ctx, websocket.MessageBinary, b)
}
func (l plainLink) Ping(ctx context.Context) error { return l.c.Ping(ctx) }
func (l plainLink) Close()                         { _ = l.c.CloseNow() }

type secureLink struct {
	c  *websocket.Conn
	sc *secure.Conn
}

// NewSecureLink wraps a WebSocket on which a WMS1 handshake has completed.
func NewSecureLink(c *websocket.Conn, sc *secure.Conn) Link { return secureLink{c, sc} }

func (l secureLink) ReadBatch(ctx context.Context) ([]byte, error) { return l.sc.Recv(ctx) }
func (l secureLink) WriteBatch(ctx context.Context, b []byte, opaque bool) error {
	return l.sc.Send(ctx, b, !opaque)
}
func (l secureLink) Ping(ctx context.Context) error { return l.c.Ping(ctx) }
func (l secureLink) Close()                         { _ = l.c.CloseNow() }

// SecureReadLimit bounds every WebSocket message of a WMS1 connection: records
// are at most 64 KiB, so nothing larger is ever legitimate.
const SecureReadLimit = 66 << 10
