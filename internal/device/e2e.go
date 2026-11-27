package device

import (
	"bytes"
	"context"
	"encoding/json"
	"log/slog"
	"sync"
	"sync/atomic"
	"time"

	"github.com/ohno1007/wifi_mcp/internal/mcp"
	"github.com/ohno1007/wifi_mcp/internal/secure"
	"github.com/ohno1007/wifi_mcp/internal/wire"
)

const (
	maxE2ESessions   = 16
	handshakeBurst   = 40 // handshake attempts the device will process per burst…
	handshakePerSec  = 20 // …and sustained rate: caps what an attacker who knows the route can make the phone compute
	e2eHandshakeInfo = 512
)

// e2eHub terminates end-to-end encrypted sessions. Everything the relay
// forwards for them is opaque: handshake messages and AEAD records.
type e2eHub struct {
	key      secure.Key
	pairing  secure.Pairing
	name     string
	compress bool
	handler  *mcp.Server
	slots    *slots
	log      *slog.Logger

	mu     sync.Mutex
	sess   map[uint32]*e2eSession
	tokens float64
	last   time.Time
}

type e2eSession struct {
	sid    uint32
	st     *secure.Session // nil until the handshake completed
	mcp    *mcp.Session
	ctx    context.Context
	cancel context.CancelFunc
}

func newE2EHub(key secure.Key, p secure.Pairing, name string, compress bool, h *mcp.Server, sl *slots, log *slog.Logger) *e2eHub {
	return &e2eHub{key: key, pairing: p, name: name, compress: compress, handler: h, slots: sl, log: log,
		sess: map[uint32]*e2eSession{}, tokens: handshakeBurst, last: time.Now()}
}

func (h *e2eHub) allowHandshake() bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	now := time.Now()
	h.tokens = min(handshakeBurst, h.tokens+now.Sub(h.last).Seconds()*handshakePerSec)
	h.last = now
	if h.tokens < 1 {
		return false
	}
	h.tokens--
	return true
}

func (h *e2eHub) open(ctx context.Context, sid uint32) bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	if len(h.sess) >= maxE2ESessions {
		return false
	}
	c, cancel := context.WithCancel(ctx)
	h.sess[sid] = &e2eSession{sid: sid, mcp: mcp.NewSession(), ctx: c, cancel: cancel}
	return true
}

func (h *e2eHub) close(sid uint32) {
	h.mu.Lock()
	es := h.sess[sid]
	delete(h.sess, sid)
	h.mu.Unlock()
	if es != nil {
		es.cancel()
		es.mcp.CancelAll()
	}
}

func (h *e2eHub) closeAll() {
	h.mu.Lock()
	all := h.sess
	h.sess = map[uint32]*e2eSession{}
	h.mu.Unlock()
	for _, es := range all {
		es.cancel()
		es.mcp.CancelAll()
	}
}

// data handles one SData frame. It is called from the link's read loop, so
// records of one session are processed strictly in order.
func (h *e2eHub) data(sid uint32, payload []byte, send func(wire.Frame) error) {
	h.mu.Lock()
	es := h.sess[sid]
	h.mu.Unlock()
	if es == nil { // e.g. state lost across a reconnect: make the bridge start over
		_ = send(wire.Frame{Type: wire.TypeClose, SID: sid})
		return
	}

	if es.st == nil { // first message: handshake
		if !h.allowHandshake() {
			h.reject(sid, send, "rate limited")
			return
		}
		hs, err := secure.NewResponder(secure.Config{Static: h.key, PSK: h.pairing.PSK(), Prologue: h.pairing.Prologue()})
		if err != nil {
			h.reject(sid, send, err.Error())
			return
		}
		reply, _ := json.Marshal(map[string]string{"device": h.name})
		p1, m2, st, err := hs.Respond(payload, reply)
		if err != nil { // wrong PSK, wrong key, garbage: say nothing useful to the peer
			h.reject(sid, send, "handshake failed")
			return
		}
		es.st = st
		h.log.Debug("e2e session established", "sid", sid, "client", string(bytes.TrimSpace(p1)))
		_ = send(wire.Frame{Type: wire.TypeSData, SID: sid, Payload: m2})
		return
	}

	msg, done, err := es.st.Open(payload)
	if err != nil {
		h.log.Warn("e2e record rejected, closing session", "sid", sid, "err", err)
		h.close(sid)
		_ = send(wire.Frame{Type: wire.TypeClose, SID: sid})
		return
	}
	if !done {
		return
	}
	go h.process(es, msg, send)
}

func (h *e2eHub) reject(sid uint32, send func(wire.Frame) error, why string) {
	h.log.Info("e2e handshake refused", "sid", sid, "why", why)
	h.close(sid)
	_ = send(wire.Frame{Type: wire.TypeSReject, SID: sid})
}

// process runs one decrypted JSON-RPC message (or batch) and sends the sealed reply.
func (h *e2eHub) process(es *e2eSession, msg []byte, send func(wire.Frame) error) {
	var resp []byte
	if h.slots.acquire(es.ctx) {
		resp = h.handle(es, msg)
		h.slots.release()
	} else if es.ctx.Err() == nil {
		resp = mcp.ErrorResponse(extractID(msg), mcp.CodeBusy, "device busy: too many queued calls")
	}
	if resp == nil || es.ctx.Err() != nil {
		return
	}
	err := es.st.SealTo(resp, h.compress, func(rec []byte) error {
		return send(wire.Frame{Type: wire.TypeSData, SID: es.sid, Payload: rec})
	})
	if err != nil && es.ctx.Err() == nil {
		h.log.Debug("e2e send failed", "sid", es.sid, "err", err)
	}
}

func (h *e2eHub) handle(es *e2eSession, msg []byte) []byte {
	if t := bytes.TrimLeft(msg, " \t\r\n"); len(t) > 0 && t[0] == '[' { // JSON-RPC batch
		var items []json.RawMessage
		if json.Unmarshal(t, &items) != nil || len(items) == 0 {
			return mcp.ErrorResponse(nil, mcp.CodeInvalidRequest, "invalid batch")
		}
		out := make([][]byte, 0, len(items))
		for _, it := range items {
			if r := h.handler.Handle(es.ctx, es.mcp, it); r != nil {
				out = append(out, r)
			}
		}
		if len(out) == 0 {
			return nil
		}
		return append(append([]byte{'['}, bytes.Join(out, []byte{','})...), ']')
	}
	return h.handler.Handle(es.ctx, es.mcp, msg)
}

// slots bounds concurrent tool calls. Excess calls wait their turn (an AI
// client firing a batch of commands is normal) up to maxQueued; beyond that
// the device says "busy" instead of piling up goroutines.
type slots struct {
	ch      chan struct{}
	waiting atomic.Int32
}

const maxQueued = 256

func newSlots(n int) *slots { return &slots{ch: make(chan struct{}, n)} }

func (s *slots) acquire(ctx context.Context) bool {
	select {
	case s.ch <- struct{}{}:
		return true
	default:
	}
	if s.waiting.Add(1) > maxQueued {
		s.waiting.Add(-1)
		return false
	}
	defer s.waiting.Add(-1)
	select {
	case s.ch <- struct{}{}:
		return true
	case <-ctx.Done():
		return false
	}
}

func (s *slots) release() { <-s.ch }
