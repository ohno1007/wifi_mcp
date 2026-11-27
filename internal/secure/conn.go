package secure

import (
	"context"
)

// MsgConn is a reliable, ordered, message-oriented transport (a WebSocket).
type MsgConn interface {
	ReadMsg(ctx context.Context) ([]byte, error)
	WriteMsg(ctx context.Context, b []byte) error
}

// Conn is a secure message pipe over a MsgConn.
type Conn struct {
	mc   MsgConn
	sess *Session
}

// Dial runs the initiator side over mc. payload travels (encrypted) in the
// first message; the responder's payload is returned.
func Dial(ctx context.Context, mc MsgConn, cfg Config, payload []byte) (*Conn, []byte, error) {
	h, err := NewInitiator(cfg)
	if err != nil {
		return nil, nil, err
	}
	m1, err := h.Initiate(payload)
	if err != nil {
		return nil, nil, err
	}
	if err := mc.WriteMsg(ctx, m1); err != nil {
		return nil, nil, err
	}
	m2, err := mc.ReadMsg(ctx)
	if err != nil {
		return nil, nil, err
	}
	reply, sess, err := h.Complete(m2)
	if err != nil {
		return nil, nil, err
	}
	return &Conn{mc, sess}, reply, nil
}

// Accept runs the responder side over mc.
func Accept(ctx context.Context, mc MsgConn, cfg Config, reply []byte) (*Conn, []byte, error) {
	h, err := NewResponder(cfg)
	if err != nil {
		return nil, nil, err
	}
	m1, err := mc.ReadMsg(ctx)
	if err != nil {
		return nil, nil, err
	}
	payload, m2, sess, err := h.Respond(m1, reply)
	if err != nil {
		return nil, nil, err
	}
	if err := mc.WriteMsg(ctx, m2); err != nil {
		return nil, nil, err
	}
	return &Conn{mc, sess}, payload, nil
}

// Send encrypts and writes one message. Calls are serialised.
func (c *Conn) Send(ctx context.Context, msg []byte, compress bool) error {
	return c.sess.SealTo(msg, compress, func(rec []byte) error { return c.mc.WriteMsg(ctx, rec) })
}

// Recv reads records until one whole message is available.
func (c *Conn) Recv(ctx context.Context) ([]byte, error) {
	for {
		rec, err := c.mc.ReadMsg(ctx)
		if err != nil {
			return nil, err
		}
		msg, done, err := c.sess.Open(rec)
		if err != nil {
			return nil, err
		}
		if done {
			return msg, nil
		}
	}
}

// SetMaxMessage limits the size of messages Recv will accept.
func (c *Conn) SetMaxMessage(n int) { c.sess.SetMaxMessage(n) }

// Session exposes the underlying session (tests, advanced use).
func (c *Conn) Session() *Session { return c.sess }
