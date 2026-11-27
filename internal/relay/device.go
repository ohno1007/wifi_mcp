package relay

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"sync"
	"sync/atomic"
	"time"

	"github.com/coder/websocket"

	"github.com/ohno1007/wifi_mcp/internal/wire"
)

var (
	errOffline = errors.New("device offline")
	errBusy    = errors.New("device link congested")
	errTooMany = errors.New("too many sessions for this device")
)

// JSON-RPC error codes used by the relay itself.
const (
	codeDeviceGone = -32001
	codeTimeout    = -32002
)

func rpcError(id json.RawMessage, code int, msg string) []byte {
	if len(id) == 0 {
		id = json.RawMessage("null")
	}
	b, _ := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": id, "error": map[string]any{"code": code, "message": msg}})
	return b
}

// devConn is one live WebSocket link to a device.
type devConn struct {
	ws     *websocket.Conn // for close codes
	link   wire.Link       // data plane (plain or WMS1-encrypted)
	bt     *wire.Batcher
	cancel context.CancelFunc
	since  time.Time
}

// Device is the runtime state of a registered device, online or not.
type Device struct {
	srv *Server
	id  string

	mu       sync.Mutex
	conn     *devConn
	sessions map[uint32]*Session
	byPub    map[string]*Session
	pending  map[uint64]*pendingReq
	nextSID  uint32

	nextCorr atomic.Uint64
	bytesIn  atomic.Uint64 // wire bytes received from the device (post-decompression)
	bytesOut atomic.Uint64
}

func newDevice(s *Server, id string) *Device {
	return &Device{srv: s, id: id, sessions: map[uint32]*Session{}, byPub: map[string]*Session{}, pending: map[uint64]*pendingReq{}}
}

type pendingReq struct {
	sid  uint32
	id   json.RawMessage
	ch   chan []byte // buffered(1); nil for legacy SSE sessions
	sess *Session
}

func (p *pendingReq) deliver(payload []byte) {
	if p.ch != nil {
		p.ch <- payload
	} else {
		p.sess.publish(payload)
	}
}

func (d *Device) online() bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.conn != nil
}

// attach installs c as the live link and returns the previous one, if any.
func (d *Device) attach(c *devConn) *devConn {
	d.mu.Lock()
	old := d.conn
	d.conn = c
	var lost map[uint64]*pendingReq
	if old != nil { // requests in flight on the old link will never be answered
		lost, d.pending = d.pending, map[uint64]*pendingReq{}
	}
	d.mu.Unlock()
	failAll(lost, "device reconnected")
	if old != nil {
		d.closeOpaque() // the device lost its end-to-end state with the old link
	}
	return old
}

// detach clears c if it is still the live link.
func (d *Device) detach(c *devConn) {
	d.mu.Lock()
	var lost map[uint64]*pendingReq
	if d.conn == c {
		d.conn = nil
		lost, d.pending = d.pending, map[uint64]*pendingReq{}
	}
	d.mu.Unlock()
	failAll(lost, "device disconnected")
	if lost != nil || c != nil {
		d.closeOpaque()
	}
}

// closeOpaque ends every end-to-end session: their state lived in the device
// process and is gone once the link dropped; bridges will handshake afresh.
func (d *Device) closeOpaque() {
	d.mu.Lock()
	var all []*Session
	for _, s := range d.sessions {
		if s.opaque {
			all = append(all, s)
		}
	}
	d.mu.Unlock()
	for _, s := range all {
		d.removeSession(s, false)
	}
}

func failAll(m map[uint64]*pendingReq, why string) {
	for _, p := range m {
		p.deliver(rpcError(p.id, codeDeviceGone, why))
	}
}

// send enqueues a frame towards the device with bounded waiting.
func (d *Device) send(ctx context.Context, f wire.Frame) error {
	d.mu.Lock()
	c := d.conn
	d.mu.Unlock()
	if c == nil {
		return errOffline
	}
	sctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	if err := c.bt.Send(sctx, f); err != nil {
		switch {
		case errors.Is(err, wire.ErrClosed):
			return errOffline
		case ctx.Err() != nil:
			return ctx.Err()
		default:
			return errBusy
		}
	}
	return nil
}

// request forwards a JSON-RPC request. For normal HTTP sessions the returned
// channel yields the response; for legacy SSE sessions it is nil and the
// response is pushed into the session's stream.
func (d *Device) request(ctx context.Context, s *Session, id json.RawMessage, payload []byte) (uint64, chan []byte, error) {
	corr := d.nextCorr.Add(1)
	p := &pendingReq{sid: s.sid, id: id, sess: s}
	if !s.legacy {
		p.ch = make(chan []byte, 1)
	}
	d.mu.Lock()
	d.pending[corr] = p
	d.mu.Unlock()
	if err := d.send(ctx, wire.Frame{Type: wire.TypeReq, SID: s.sid, Corr: corr, Payload: payload}); err != nil {
		d.mu.Lock()
		delete(d.pending, corr)
		d.mu.Unlock()
		return 0, nil, err
	}
	d.bytesOut.Add(uint64(len(payload)))
	return corr, p.ch, nil
}

// cancel withdraws request corr (client disconnected or timed out).
func (d *Device) cancel(corr uint64, sid uint32) {
	d.mu.Lock()
	_, ok := d.pending[corr]
	delete(d.pending, corr)
	d.mu.Unlock()
	if ok {
		ctx, c := context.WithTimeout(context.Background(), time.Second)
		defer c()
		_ = d.send(ctx, wire.Frame{Type: wire.TypeCancel, SID: sid, Corr: corr})
	}
}

// onFrame handles a frame arriving from the device.
func (d *Device) onFrame(f wire.Frame) {
	d.bytesIn.Add(uint64(len(f.Payload)))
	switch f.Type {
	case wire.TypeResp:
		d.mu.Lock()
		p := d.pending[f.Corr]
		delete(d.pending, f.Corr)
		d.mu.Unlock()
		if p != nil { // nil: the client already gave up
			p.deliver(f.Payload)
		}
	case wire.TypeEvent:
		if f.SID == 0 {
			d.mu.Lock()
			all := make([]*Session, 0, len(d.sessions))
			for _, s := range d.sessions {
				all = append(all, s)
			}
			d.mu.Unlock()
			for _, s := range all {
				s.publish(f.Payload)
			}
			return
		}
		if s := d.sessionBySID(f.SID); s != nil {
			s.publish(f.Payload)
		}
	case wire.TypeSData:
		if s := d.sessionBySID(f.SID); s != nil && s.opaque {
			s.publish(f.Payload)
		}
	case wire.TypeSReject:
		if s := d.sessionBySID(f.SID); s != nil && s.opaque {
			d.srv.lim.fail(s.ip) // someone without the pairing secret is knocking
			d.removeSession(s, false)
		}
	case wire.TypeClose:
		if s := d.sessionBySID(f.SID); s != nil {
			d.removeSession(s, false)
		}
	}
}

func (d *Device) sessionBySID(sid uint32) *Session {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.sessions[sid]
}

func (d *Device) sessionByPub(pub string) *Session {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.byPub[pub]
}

func (d *Device) newSession(ctx context.Context, legacy bool) (*Session, error) {
	return d.create(ctx, &Session{legacy: legacy})
}

// newOpaque creates an end-to-end encrypted session (bridge ↔ device).
func (d *Device) newOpaque(ctx context.Context, ip string) (*Session, error) {
	return d.create(ctx, &Session{opaque: true, ip: ip})
}

func (d *Device) create(ctx context.Context, s *Session) (*Session, error) {
	d.mu.Lock()
	if d.conn == nil {
		d.mu.Unlock()
		return nil, errOffline
	}
	if len(d.sessions) >= d.srv.cfg.MaxSessions {
		d.mu.Unlock()
		return nil, errTooMany
	}
	d.nextSID++
	if d.nextSID == 0 {
		d.nextSID = 1
	}
	s.dev, s.sid, s.pub, s.subs = d, d.nextSID, randHex(16), map[*subscriber]struct{}{}
	s.touch()
	d.sessions[s.sid] = s
	d.byPub[s.pub] = s
	d.mu.Unlock()
	typ := wire.TypeOpen
	if s.opaque {
		typ = wire.TypeSOpen
	}
	if err := d.send(ctx, wire.Frame{Type: typ, SID: s.sid}); err != nil {
		d.removeSession(s, false)
		return nil, err
	}
	return s, nil
}

// removeSession drops s, optionally telling the device.
func (d *Device) removeSession(s *Session, notify bool) {
	d.mu.Lock()
	if d.sessions[s.sid] != s {
		d.mu.Unlock()
		return
	}
	delete(d.sessions, s.sid)
	delete(d.byPub, s.pub)
	for c, p := range d.pending {
		if p.sid == s.sid {
			delete(d.pending, c)
		}
	}
	d.mu.Unlock()
	s.closeSubs()
	if notify {
		ctx, c := context.WithTimeout(context.Background(), time.Second)
		defer c()
		_ = d.send(ctx, wire.Frame{Type: wire.TypeClose, SID: s.sid})
	}
}

func (d *Device) reapIdle(idle time.Duration) {
	d.mu.Lock()
	var stale []*Session
	for _, s := range d.sessions {
		if s.idleFor() > idle {
			stale = append(stale, s)
		}
	}
	d.mu.Unlock()
	for _, s := range stale {
		d.removeSession(s, true)
	}
}

func (d *Device) closeAllSessions() {
	d.mu.Lock()
	all := make([]*Session, 0, len(d.sessions))
	for _, s := range d.sessions {
		all = append(all, s)
	}
	d.mu.Unlock()
	for _, s := range all {
		d.removeSession(s, true)
	}
}

func (d *Device) sessionCount() int {
	d.mu.Lock()
	defer d.mu.Unlock()
	return len(d.sessions)
}

// ---- Session ----

// Session is one AI client's MCP session on a device.
type Session struct {
	dev    *Device
	sid    uint32
	pub    string // value of Mcp-Session-Id / SSE sessionId
	legacy bool   // HTTP+SSE transport: responses go through the stream
	opaque bool   // end-to-end encrypted: the relay only shuttles bytes (SData frames)
	ip     string // opaque sessions: client address, for failure accounting

	last atomic.Int64 // unix nanos of last client activity

	mu     sync.Mutex
	subs   map[*subscriber]struct{}
	closed bool
}

type subscriber struct {
	ch   chan []byte
	done chan struct{}
}

func (s *Session) touch() { s.last.Store(time.Now().UnixNano()) }

func (s *Session) idleFor() time.Duration {
	s.mu.Lock()
	n := len(s.subs)
	s.mu.Unlock()
	if n > 0 { // an open stream counts as activity
		return 0
	}
	return time.Since(time.Unix(0, s.last.Load()))
}

func (s *Session) subscribe() *subscriber {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return nil
	}
	sub := &subscriber{ch: make(chan []byte, 1024), done: make(chan struct{})}
	s.subs[sub] = struct{}{}
	return sub
}

func (s *Session) unsubscribe(sub *subscriber) {
	s.mu.Lock()
	delete(s.subs, sub)
	s.mu.Unlock()
	s.touch()
}

// publish fans a device→client message out to every open stream.
func (s *Session) publish(p []byte) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for sub := range s.subs {
		select {
		case sub.ch <- p:
		default:
			if s.opaque { // a dropped record would corrupt the encrypted stream: end the session instead
				go s.dev.removeSession(s, true)
				return
			}
			s.dev.srv.log.Warn("subscriber queue full, dropping message", "device", s.dev.id, "sid", s.sid)
		}
	}
}

func (s *Session) closeSubs() {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return
	}
	s.closed = true
	for sub := range s.subs {
		close(sub.done)
	}
}

func (s *Session) String() string { return fmt.Sprintf("%s#%d", s.dev.id, s.sid) }

func frameNotif(sid uint32, payload []byte) wire.Frame {
	return wire.Frame{Type: wire.TypeNotif, SID: sid, Payload: payload}
}
