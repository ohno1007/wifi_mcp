// Package device is the relay client run by mcpd: it dials the relay, obtains
// its addresses, and serves MCP requests with the local tool set — either
// forwarded by the relay (plain HTTP mode) or arriving end-to-end encrypted
// from an AI-side bridge.
package device

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"math/rand"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/coder/websocket"

	"github.com/ohno1007/wifi_mcp/internal/mcp"
	"github.com/ohno1007/wifi_mcp/internal/secure"
	"github.com/ohno1007/wifi_mcp/internal/wire"
)

// Options configures the client.
type Options struct {
	Server      string // wms://host:port, wmss://…, or http(s)://, ws(s):// (scheme only chooses TLS vs. cleartext)
	EnrollKey   string
	Name        string
	StatePath   string
	TTL         time.Duration             // requested lifetime of the plain MCP URL (0 = relay default)
	Rotate      bool                      // new addresses on startup: invalidates the old E2E address and plain URL
	RelayKey    []byte                    // relay's WMS1 public key (32 bytes): encrypts and authenticates the link
	AllowPlain  bool                      // permit an unencrypted link (no RelayKey, cleartext scheme)
	NoCompress  bool                      // never deflate before encrypting
	Compression websocket.CompressionMode // permessage-deflate for plain links
	CAFile      string                    // extra trusted root CAs (PEM) for TLS
	Meta        map[string]string
	MaxInflight int // concurrent tool calls (default 64)

	Handler *mcp.Server
	Log     *slog.Logger
	OnReady func(Info) // called after every successful handshake
	HTTP    *http.Client
}

// Info describes how to reach this device.
type Info struct {
	DeviceID   string
	E2EAddress string // wms://relay/…/wms1_… for mcpc: end-to-end encrypted
	MCPURL     string // plain Streamable HTTP URL (empty unless the relay serves plain HTTP)
	SSEURL     string // plain legacy SSE URL
	Expires    time.Time
	Resumed    bool
	Reissued   bool // plain token is new this run
	Secure     bool // device↔relay link is WMS1-encrypted
	RelayFP    string
}

// FatalError means retrying cannot help (bad enroll key, wrong pinned key...).
type FatalError struct{ Code, Msg string }

func (e *FatalError) Error() string { return e.Code + ": " + e.Msg }

// Client maintains the relay link.
type Client struct {
	opt     Options
	log     *slog.Logger
	wsBase  string // ws(s)://host[/prefix]
	httpURL string // http(s)://host[/prefix]
	httpc   *http.Client

	key     secure.Key
	pairing secure.Pairing
	e2e     *e2eHub

	rotate bool // consumed on first successful hello
	slots  *slots
}

// New validates options, loads or creates the device's end-to-end identity.
func New(opt Options) (*Client, error) {
	if opt.Handler == nil {
		return nil, errors.New("Handler is required")
	}
	if opt.Log == nil {
		opt.Log = slog.Default()
	}
	if opt.StatePath == "" {
		opt.StatePath = DefaultStatePath()
	}
	if opt.MaxInflight <= 0 {
		opt.MaxInflight = 64
	}
	ws, hs, cleartext, wmsScheme, err := normalizeServer(opt.Server)
	if err != nil {
		return nil, err
	}
	switch {
	case len(opt.RelayKey) != 0 && len(opt.RelayKey) != 32:
		return nil, errors.New("relay key must be 32 bytes")
	case len(opt.RelayKey) == 0 && wmsScheme:
		return nil, errors.New("wms:// needs the relay's public key (--relay-key): that is what makes the link secure")
	case len(opt.RelayKey) == 0 && cleartext && !opt.AllowPlain:
		return nil, errors.New("refusing an unencrypted link to the relay: pass --relay-key (WMS1 encryption), use https://, or --allow-plain if you really mean it")
	}
	c := &Client{opt: opt, log: opt.Log, wsBase: ws, httpURL: hs, rotate: opt.Rotate, slots: newSlots(opt.MaxInflight)}

	// device identity: static key + pairing secret, created once and persisted
	st := loadState(opt.StatePath)
	if st.StaticKey == "" {
		k, err := secure.GenerateKey()
		if err != nil {
			return nil, err
		}
		st.StaticKey = secure.EncodeKey(k.Private[:])
	}
	if st.E2ESecret == "" || opt.Rotate {
		s, err := secure.NewSecret()
		if err != nil {
			return nil, err
		}
		st.E2ESecret = secure.EncodeKey(s[:])
	}
	if err := saveState(opt.StatePath, st); err != nil {
		opt.Log.Warn("cannot save state (addresses will change after restart)", "err", err, "path", opt.StatePath)
	}
	priv, err1 := secure.DecodeKey(st.StaticKey)
	sec, err2 := secure.DecodeKey(st.E2ESecret)
	if err1 != nil || err2 != nil {
		return nil, fmt.Errorf("corrupt keys in %s (delete the file to start over)", opt.StatePath)
	}
	if c.key, err = secure.KeyFromPrivate(priv); err != nil {
		return nil, err
	}
	copy(c.pairing.Secret[:], sec)
	c.pairing.DevicePub = c.key.Public
	c.e2e = newE2EHub(c.key, c.pairing, opt.Name, !opt.NoCompress, opt.Handler, c.slots, opt.Log)

	c.httpc = opt.HTTP
	if c.httpc == nil {
		tr := http.DefaultTransport.(*http.Transport).Clone()
		if opt.CAFile != "" {
			pem, err := os.ReadFile(opt.CAFile)
			if err != nil {
				return nil, err
			}
			pool, _ := x509.SystemCertPool()
			if pool == nil {
				pool = x509.NewCertPool()
			}
			if !pool.AppendCertsFromPEM(pem) {
				return nil, fmt.Errorf("no certificates found in %s", opt.CAFile)
			}
			tr.TLSClientConfig = &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}
		}
		c.httpc = &http.Client{Transport: tr}
	}
	return c, nil
}

// Address returns the end-to-end pairing token (what follows the host in the address).
func (c *Client) PairingToken() string { return c.pairing.Token() }

func normalizeServer(s string) (wsBase, httpBase string, cleartext, wms bool, err error) {
	if s == "" {
		return "", "", false, false, errors.New("relay server address is required (--server)")
	}
	if !strings.Contains(s, "://") {
		s = "wms://" + s
	}
	u, err := url.Parse(s)
	if err != nil || u.Host == "" {
		return "", "", false, false, fmt.Errorf("bad server address %q", s)
	}
	path := strings.TrimRight(u.Path, "/")
	h, w := *u, *u
	switch u.Scheme {
	case "http", "ws":
		h.Scheme, w.Scheme, cleartext = "http", "ws", true
	case "https", "wss":
		h.Scheme, w.Scheme = "https", "wss"
	case "wms":
		h.Scheme, w.Scheme, cleartext, wms = "http", "ws", true, true
	case "wmss":
		h.Scheme, w.Scheme, wms = "https", "wss", true
	default:
		return "", "", false, false, fmt.Errorf("unsupported scheme %q", u.Scheme)
	}
	h.Path, w.Path = path, path
	h.RawQuery, w.RawQuery, h.Fragment, w.Fragment = "", "", "", ""
	return w.String(), h.String(), cleartext, wms, nil
}

// Run keeps the link up until ctx ends or a FatalError occurs.
func (c *Client) Run(ctx context.Context) error {
	backoff := time.Second
	for ctx.Err() == nil {
		start := time.Now()
		err := c.session(ctx)
		if ctx.Err() != nil {
			return nil
		}
		var fe *FatalError
		if errors.As(err, &fe) {
			return fe
		}
		if time.Since(start) > 30*time.Second {
			backoff = time.Second
		}
		wait := backoff/2 + time.Duration(rand.Int63n(int64(backoff)))
		c.log.Warn("relay link down, retrying", "err", err, "in", wait.Round(100*time.Millisecond))
		select {
		case <-ctx.Done():
			return nil
		case <-time.After(wait):
		}
		backoff = min(backoff*2, time.Minute)
	}
	return nil
}

func (c *Client) session(ctx context.Context) error {
	st := loadState(c.opt.StatePath)
	if st.Server != c.httpURL { // pointed at a different relay: the old relay identity is meaningless
		st = State{Server: c.httpURL, StaticKey: st.StaticKey, E2ESecret: st.E2ESecret}
	}
	secureLink := len(c.opt.RelayKey) == 32

	dialURL := c.wsBase + "/ws/device"
	opts := &websocket.DialOptions{
		HTTPClient: c.httpc, Subprotocols: []string{wire.Subprotocol},
		CompressionMode: c.opt.Compression, CompressionThreshold: 256,
	}
	if secureLink {
		dialURL = c.wsBase + "/wms/device"
		opts.CompressionMode = websocket.CompressionDisabled // WMS1 deflates before encrypting
	}
	dctx, dcancel := context.WithTimeout(ctx, 20*time.Second)
	ws, resp, err := websocket.Dial(dctx, dialURL, opts)
	dcancel()
	if err != nil {
		if resp != nil && resp.StatusCode == http.StatusTooManyRequests {
			return &FatalError{wire.CodeRateLimited, "relay is rate limiting this IP; wait a minute and retry"}
		}
		if resp != nil && resp.StatusCode == http.StatusNotFound && secureLink {
			return &FatalError{"no_wms", "relay does not offer /wms/device (too old?)"}
		}
		return err
	}
	defer ws.CloseNow()

	hctx, hcancel := context.WithTimeout(ctx, 15*time.Second)
	defer hcancel()
	var (
		send  func([]byte) error
		recv  func() ([]byte, error)
		link  wire.Link
		raise func()
	)
	if secureLink {
		ws.SetReadLimit(wire.SecureReadLimit)
		sc, _, err := secure.Dial(hctx, wire.WSMsg{C: ws}, secure.Config{PeerStatic: c.opt.RelayKey, Prologue: secure.LinkPrologue}, nil)
		if err != nil {
			// The relay answers a handshake it cannot verify with a policy-violation close and no
			// explanation (it must not help an attacker): that is how a wrong pinned key looks.
			if errors.Is(err, secure.ErrHandshake) || websocket.CloseStatus(err) == websocket.StatusPolicyViolation {
				return &FatalError{"relay_key_mismatch", "the server did not prove it holds the pinned relay key " +
					secure.Fingerprint(c.opt.RelayKey) + " — wrong --relay-key, or someone is impersonating the relay"}
			}
			return fmt.Errorf("secure handshake: %w", err)
		}
		sc.SetMaxMessage(64 << 10)
		send = func(b []byte) error { return sc.Send(hctx, b, false) }
		recv = func() ([]byte, error) { return sc.Recv(hctx) }
		link = wire.NewSecureLink(ws, sc)
		raise = func() { sc.SetMaxMessage(wire.MaxMessage) }
	} else {
		ws.SetReadLimit(wire.MaxMessage)
		send = func(b []byte) error { return ws.Write(hctx, websocket.MessageText, b) }
		recv = func() ([]byte, error) {
			typ, data, err := ws.Read(hctx)
			if err == nil && typ != websocket.MessageText {
				err = errors.New("unexpected binary message")
			}
			return data, err
		}
		link = wire.NewPlainLink(ws)
		raise = func() {}
	}

	hello := wire.Hello{T: "hello", V: wire.Version, EnrollKey: c.opt.EnrollKey, Secret: st.Secret,
		Name: c.opt.Name, Meta: c.opt.Meta, TTL: int64(c.opt.TTL / time.Second), Route: c.pairing.Route(),
		Rotate: c.rotate || (st.Secret != "" && st.Token == "")}
	hb, _ := json.Marshal(hello)
	if err := send(hb); err != nil {
		return err
	}
	data, err := recv()
	if err != nil {
		return fmt.Errorf("handshake: %w", err)
	}
	var head struct {
		T string `json:"t"`
	}
	_ = json.Unmarshal(data, &head)
	if head.T == "error" {
		var em wire.ErrorMsg
		_ = json.Unmarshal(data, &em)
		if em.Code == wire.CodeUnknownDev && c.opt.EnrollKey != "" { // relay lost our record: enroll afresh
			c.log.Warn("relay does not know this device any more, re-enrolling")
			st.Secret, st.Token, st.DeviceID = "", "", ""
			_ = saveState(c.opt.StatePath, st)
			return errors.New("re-enrolling")
		}
		return &FatalError{em.Code, em.Message}
	}
	var wl wire.Welcome
	if err := json.Unmarshal(data, &wl); err != nil || wl.T != "welcome" {
		return errors.New("handshake: bad welcome")
	}
	hcancel()
	raise()

	reissued := wl.Token != ""
	st.DeviceID = wl.DeviceID
	if wl.Secret != "" {
		st.Secret = wl.Secret
	}
	if wl.Token != "" {
		st.Token = wl.Token
	}
	st.Expires = wl.Expires
	st.Base = strings.TrimRight(wl.Base, "/")
	if st.Base == "" {
		st.Base = c.httpURL
	}
	if err := saveState(c.opt.StatePath, st); err != nil {
		c.log.Warn("cannot save state (addresses will change after restart)", "err", err, "path", c.opt.StatePath)
	}
	c.rotate = false

	info := Info{DeviceID: wl.DeviceID, E2EAddress: e2eAddress(st.Base, c.pairing.Token()),
		Resumed: wl.Resumed, Reissued: reissued, Secure: secureLink}
	if secureLink {
		info.RelayFP = secure.Fingerprint(c.opt.RelayKey)
	}
	if wl.Plain && st.Token != "" {
		info.MCPURL, info.SSEURL = st.Base+"/mcp/"+st.Token, st.Base+"/sse/"+st.Token
	}
	if wl.Expires != 0 {
		info.Expires = time.Unix(wl.Expires, 0)
	}
	if c.opt.OnReady != nil {
		c.opt.OnReady(info)
	}
	return c.serve(ctx, link)
}

// e2eAddress turns the relay's base URL into the address mcpc takes.
func e2eAddress(base, token string) string {
	u, err := url.Parse(base)
	if err != nil {
		return base + "/" + token
	}
	u.Scheme = map[string]string{"https": "wmss", "wss": "wmss"}[u.Scheme]
	if u.Scheme == "" {
		u.Scheme = "wms"
	}
	return strings.TrimRight(u.String(), "/") + "/" + token
}

// serve pumps frames until the link drops.
func (c *Client) serve(ctx context.Context, link wire.Link) error {
	cctx, cancel := context.WithCancel(ctx)
	defer cancel()
	bt := wire.NewBatcher(2048, 256<<10)
	defer bt.Close()
	defer link.Close()

	go func() {
		_ = bt.Run(cctx, func(ctx context.Context, b []byte, opaque bool) error {
			wctx, wc := context.WithTimeout(ctx, 30*time.Second)
			defer wc()
			return link.WriteBatch(wctx, b, opaque)
		})
		cancel()
	}()
	go func() { // heartbeat
		t := time.NewTicker(20 * time.Second)
		defer t.Stop()
		for {
			select {
			case <-cctx.Done():
				return
			case <-t.C:
				pctx, pc := context.WithTimeout(cctx, 10*time.Second)
				err := link.Ping(pctx)
				pc()
				if err != nil {
					c.log.Warn("relay ping failed", "err", err)
					cancel()
					return
				}
			}
		}
	}()

	send := func(f wire.Frame) error {
		sctx, sc := context.WithTimeout(cctx, 10*time.Second)
		defer sc()
		return bt.Send(sctx, f)
	}

	var mu sync.Mutex
	sessions := map[uint32]*mcp.Session{} // plain (relay-terminated) MCP sessions
	inflight := map[uint64]context.CancelFunc{}
	session := func(sid uint32) *mcp.Session {
		mu.Lock()
		defer mu.Unlock()
		s := sessions[sid]
		if s == nil { // e.g. relay re-used a session across our reconnect
			s = mcp.NewSession()
			sessions[sid] = s
		}
		return s
	}
	defer func() {
		mu.Lock()
		for _, s := range sessions {
			s.CancelAll()
		}
		mu.Unlock()
		c.e2e.closeAll()
	}()

	handle := func(f wire.Frame) error {
		switch f.Type {
		case wire.TypeOpen:
			session(f.SID)
		case wire.TypeClose:
			mu.Lock()
			s := sessions[f.SID]
			delete(sessions, f.SID)
			mu.Unlock()
			if s != nil {
				s.CancelAll()
			}
			c.e2e.close(f.SID)
		case wire.TypeNotif:
			c.opt.Handler.Handle(cctx, session(f.SID), f.Payload)
		case wire.TypeCancel:
			mu.Lock()
			cf := inflight[f.Corr]
			mu.Unlock()
			if cf != nil {
				cf()
			}
		case wire.TypeSOpen:
			if !c.e2e.open(cctx, f.SID) {
				_ = send(wire.Frame{Type: wire.TypeClose, SID: f.SID})
			}
		case wire.TypeSData:
			c.e2e.data(f.SID, f.Payload, send)
		case wire.TypeReq:
			sess := session(f.SID)
			rctx, rcancel := context.WithCancel(cctx)
			mu.Lock()
			inflight[f.Corr] = rcancel // registered before queueing so a CANCEL also stops a call that is still waiting
			mu.Unlock()
			go func() {
				var resp []byte
				if c.slots.acquire(rctx) {
					resp = c.opt.Handler.Handle(rctx, sess, f.Payload)
					c.slots.release()
				} else if rctx.Err() == nil {
					resp = mcp.ErrorResponse(extractID(f.Payload), mcp.CodeBusy, "device busy: too many queued calls")
				}
				mu.Lock()
				delete(inflight, f.Corr)
				mu.Unlock()
				cancelled := rctx.Err() != nil
				rcancel()
				if cancelled && cctx.Err() == nil {
					return // relay told us the client is gone; nobody wants the answer
				}
				if resp == nil {
					resp = mcp.ErrorResponse(extractID(f.Payload), mcp.CodeInternal, "no response produced")
				}
				_ = send(wire.Frame{Type: wire.TypeResp, SID: f.SID, Corr: f.Corr, Payload: resp})
			}()
		}
		return nil
	}

	for {
		data, err := link.ReadBatch(cctx)
		if err != nil {
			if cctx.Err() != nil && ctx.Err() == nil {
				return errors.New("link lost")
			}
			return err
		}
		if err := wire.Decode(data, handle); err != nil {
			return fmt.Errorf("bad frame from relay: %w", err)
		}
	}
}

func extractID(payload []byte) json.RawMessage {
	var h struct {
		ID json.RawMessage `json:"id"`
	}
	_ = json.Unmarshal(payload, &h)
	return h.ID
}
