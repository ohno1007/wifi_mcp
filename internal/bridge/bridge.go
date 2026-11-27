// Package bridge is mcpc's engine: a stdio MCP server (what every AI client
// can launch) that tunnels each JSON-RPC message, end-to-end encrypted, to a
// device through the relay. The relay only ever sees ciphertext.
package bridge

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/coder/websocket"

	"github.com/ohno1007/wifi_mcp/internal/secure"
	"github.com/ohno1007/wifi_mcp/internal/wire"
)

// Address is a parsed wms://host[:port][/prefix]/wms1_<token> address.
type Address struct {
	WSURL   string // ws(s)://host/prefix/wms/client/<route>
	Pairing secure.Pairing
}

// ParseAddress understands wms:// (cleartext WebSocket; safe because every
// message is end-to-end encrypted) and wmss:// (WebSocket over TLS).
func ParseAddress(s string) (Address, error) {
	var a Address
	u, err := url.Parse(strings.TrimSpace(s))
	if err != nil || u.Host == "" {
		return a, errors.New("address must look like wms://host:port/wms1_…")
	}
	switch u.Scheme {
	case "wms":
		u.Scheme = "ws"
	case "wmss":
		u.Scheme = "wss"
	default:
		return a, fmt.Errorf("unsupported scheme %q (use wms:// or wmss://)", u.Scheme)
	}
	path := strings.Trim(u.Path, "/")
	i := strings.LastIndex(path, "/")
	prefix, token := "", path
	if i >= 0 {
		prefix, token = "/"+path[:i], path[i+1:]
	}
	if a.Pairing, err = secure.ParseToken(token); err != nil {
		return a, err
	}
	u.Path, u.RawQuery, u.Fragment = prefix+"/wms/client/"+a.Pairing.Route(), "", ""
	a.WSURL = u.String()
	return a, nil
}

// Options configures a Bridge.
type Options struct {
	Address        string
	NoCompress     bool
	Version        string
	ConnectTimeout time.Duration
	HTTP           *http.Client
	Log            *slog.Logger
}

// Bridge tunnels stdio MCP traffic to one device.
type Bridge struct {
	addr Address
	opt  Options
	log  *slog.Logger

	outMu sync.Mutex
	out   io.Writer

	mu  sync.Mutex
	cur *link
}

// Run serves in/out until in reaches EOF or ctx ends.
func Run(ctx context.Context, opt Options, in io.Reader, out io.Writer) error {
	addr, err := ParseAddress(opt.Address)
	if err != nil {
		return err
	}
	if opt.ConnectTimeout <= 0 {
		opt.ConnectTimeout = 20 * time.Second
	}
	if opt.Log == nil {
		opt.Log = slog.Default()
	}
	b := &Bridge{addr: addr, opt: opt, log: opt.Log, out: out}

	go func() { // connect eagerly: fail fast on a bad address and save the first call a round trip
		if _, err := b.ensureLink(ctx); err != nil {
			b.log.Warn("device not reachable yet (will retry on the next request)", "err", err)
		}
	}()

	lines := make(chan []byte)
	go func() {
		defer close(lines)
		br := bufio.NewReaderSize(in, 1<<20)
		for {
			line, err := br.ReadBytes('\n')
			if line = bytes.TrimSpace(line); len(line) > 0 {
				select {
				case lines <- line:
				case <-ctx.Done():
					return
				}
			}
			if err != nil {
				return
			}
		}
	}()
	for {
		select {
		case line, ok := <-lines:
			if !ok {
				b.shutdown()
				return nil
			}
			b.dispatch(ctx, line)
		case <-ctx.Done():
			b.shutdown()
			return nil
		}
	}
}

func (b *Bridge) shutdown() {
	b.mu.Lock()
	l := b.cur
	b.mu.Unlock()
	if l != nil {
		l.drop(errors.New("bridge closing"), false)
	}
}

func (b *Bridge) writeOut(msg []byte) {
	if bytes.IndexByte(msg, '\n') >= 0 { // stdio framing is one message per line
		var buf bytes.Buffer
		if json.Compact(&buf, msg) == nil {
			msg = buf.Bytes()
		}
	}
	b.outMu.Lock()
	defer b.outMu.Unlock()
	_, _ = b.out.Write(append(append(make([]byte, 0, len(msg)+1), msg...), '\n'))
}

func rpcError(id json.RawMessage, msg string) []byte {
	if len(id) == 0 {
		id = json.RawMessage("null")
	}
	b, _ := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": id, "error": map[string]any{"code": -32001, "message": msg}})
	return b
}

type head struct {
	ID     json.RawMessage `json:"id"`
	Method string          `json:"method"`
}

// requestIDs returns the ids of the requests (not notifications) in a message or batch.
func requestIDs(msg []byte) []json.RawMessage {
	var items []json.RawMessage
	if msg[0] == '[' {
		_ = json.Unmarshal(msg, &items)
	} else {
		items = []json.RawMessage{msg}
	}
	var ids []json.RawMessage
	for _, it := range items {
		var h head
		if json.Unmarshal(it, &h) == nil && len(h.ID) > 0 && string(h.ID) != "null" && h.Method != "" {
			ids = append(ids, h.ID)
		}
	}
	return ids
}

func (b *Bridge) dispatch(ctx context.Context, msg []byte) {
	ids := requestIDs(msg)
	fail := func(err error) {
		b.log.Warn("cannot forward message", "err", err)
		for _, id := range ids {
			b.writeOut(rpcError(id, err.Error()))
		}
	}
	l, err := b.ensureLink(ctx)
	if err != nil {
		fail(err)
		return
	}
	if err := l.send(msg, ids); err != nil {
		fail(fmt.Errorf("connection to device lost: %w", err))
	}
}

func (b *Bridge) ensureLink(ctx context.Context) (*link, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.cur != nil && !b.cur.isDead() {
		return b.cur, nil
	}
	l, err := b.connect(ctx)
	if err != nil {
		return nil, err
	}
	b.cur = l
	return l, nil
}

func (b *Bridge) connect(ctx context.Context) (*link, error) {
	cctx, cancel := context.WithTimeout(ctx, b.opt.ConnectTimeout)
	defer cancel()
	ws, resp, err := websocket.Dial(cctx, b.addr.WSURL, &websocket.DialOptions{
		HTTPClient: b.opt.HTTP, Subprotocols: []string{"wms1"}, CompressionMode: websocket.CompressionDisabled,
	})
	if err != nil {
		switch {
		case resp != nil && resp.StatusCode == http.StatusNotFound:
			return nil, errors.New("relay does not know this address (wrong, rotated with mcpd -rotate, or the device never registered)")
		case resp != nil && resp.StatusCode == http.StatusTooManyRequests:
			return nil, errors.New("relay is rate limiting this IP, wait a minute")
		}
		return nil, fmt.Errorf("cannot reach relay: %w", err)
	}
	ws.SetReadLimit(wire.SecureReadLimit)

	hello, _ := json.Marshal(map[string]string{"app": "mcpc/" + b.opt.Version})
	sc, peer, err := secure.Dial(cctx, wire.WSMsg{C: ws}, secure.Config{
		PeerStatic: b.addr.Pairing.DevicePub[:], PSK: b.addr.Pairing.PSK(), Prologue: b.addr.Pairing.Prologue(),
	}, hello)
	if err != nil {
		_ = ws.CloseNow()
		switch websocket.CloseStatus(err) {
		case 4503:
			return nil, errors.New("device is offline (mcpd is not connected to the relay)")
		case 4429:
			return nil, errors.New("device has too many sessions open")
		case websocket.StatusPolicyViolation:
			return nil, errors.New("device refused the handshake: address is wrong or was rotated")
		}
		if errors.Is(err, secure.ErrHandshake) {
			return nil, errors.New("authentication failed: the peer is not the device this address belongs to")
		}
		return nil, fmt.Errorf("handshake: %w", err)
	}
	var info struct {
		Device string `json:"device"`
	}
	_ = json.Unmarshal(peer, &info)
	b.log.Info("connected end-to-end", "device", info.Device, "route", b.addr.Pairing.Route())

	lctx, lcancel := context.WithCancel(ctx)
	l := &link{b: b, ws: ws, sc: sc, ctx: lctx, cancel: lcancel, pending: map[string]json.RawMessage{}}
	go l.readLoop()
	go l.keepAlive()
	return l, nil
}

// link is one live end-to-end session.
type link struct {
	b      *Bridge
	ws     *websocket.Conn
	sc     *secure.Conn
	ctx    context.Context
	cancel context.CancelFunc

	mu      sync.Mutex
	pending map[string]json.RawMessage // outstanding request ids
	dead    bool
}

func (l *link) isDead() bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.dead
}

func (l *link) send(msg []byte, ids []json.RawMessage) error {
	l.mu.Lock()
	if l.dead {
		l.mu.Unlock()
		return errors.New("link closed")
	}
	for _, id := range ids {
		l.pending[string(id)] = id
	}
	l.mu.Unlock()
	if err := l.sc.Send(l.ctx, msg, !l.b.opt.NoCompress); err != nil {
		l.drop(err, false) // answers the pending ids, including these
		return nil
	}
	return nil
}

func (l *link) readLoop() {
	for {
		msg, err := l.sc.Recv(l.ctx)
		if err != nil {
			l.drop(err, true)
			return
		}
		l.settle(msg)
		l.b.writeOut(msg)
	}
}

// settle forgets the ids a response (or batch of responses) answers.
func (l *link) settle(msg []byte) {
	var items []json.RawMessage
	if len(msg) > 0 && msg[0] == '[' {
		_ = json.Unmarshal(msg, &items)
	} else {
		items = []json.RawMessage{msg}
	}
	l.mu.Lock()
	for _, it := range items {
		var h head
		if json.Unmarshal(it, &h) == nil && h.Method == "" && len(h.ID) > 0 {
			delete(l.pending, string(h.ID))
		}
	}
	l.mu.Unlock()
}

func (l *link) keepAlive() {
	t := time.NewTicker(25 * time.Second)
	defer t.Stop()
	for {
		select {
		case <-l.ctx.Done():
			return
		case <-t.C:
			pctx, pc := context.WithTimeout(l.ctx, 15*time.Second)
			err := l.ws.Ping(pctx)
			pc()
			if err != nil {
				l.drop(err, true)
				return
			}
		}
	}
}

// drop tears the link down and answers every outstanding request with an error,
// so the AI client never waits on a call that can no longer complete.
func (l *link) drop(err error, report bool) {
	l.mu.Lock()
	if l.dead {
		l.mu.Unlock()
		return
	}
	l.dead = true
	pending := l.pending
	l.pending = nil
	l.mu.Unlock()
	l.cancel()
	_ = l.ws.CloseNow()
	if report {
		l.b.log.Warn("device link closed", "err", err)
	}
	for _, id := range pending {
		l.b.writeOut(rpcError(id, "connection to device lost: "+err.Error()+" (it will reconnect on your next request)"))
	}
}
