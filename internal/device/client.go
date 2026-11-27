// Package device is the relay client run by mcpd: it dials the relay, obtains
// an MCP URL, and serves MCP requests (forwarded over the WebSocket) with the
// local tool set.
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
	"github.com/ohno1007/wifi_mcp/internal/wire"
)

// Options configures the client.
type Options struct {
	Server      string // https://relay.example.com (ws/wss also accepted)
	EnrollKey   string
	Name        string
	StatePath   string
	TTL         time.Duration // requested token lifetime (0 = relay default)
	Rotate      bool          // ask for a fresh MCP URL on startup
	Compression websocket.CompressionMode
	CAFile      string // extra trusted root CAs (PEM)
	Meta        map[string]string
	MaxInflight int // concurrent tool calls (default 64)

	Handler *mcp.Server
	Log     *slog.Logger
	OnReady func(Info) // called after every successful handshake
	HTTP    *http.Client
}

// Info describes the device's public MCP endpoints.
type Info struct {
	DeviceID string
	MCPURL   string // Streamable HTTP
	SSEURL   string // legacy HTTP+SSE
	Expires  time.Time
	Resumed  bool
	Reissued bool // token is new this run
}

// FatalError means retrying cannot help (bad enroll key...).
type FatalError struct{ Code, Msg string }

func (e *FatalError) Error() string { return e.Code + ": " + e.Msg }

// Client maintains the relay link.
type Client struct {
	opt     Options
	log     *slog.Logger
	wsURL   string
	httpURL string
	httpc   *http.Client

	rotate bool // consumed on first successful hello
	sem    chan struct{}
}

// New validates options and prepares the client.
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
	ws, hs, err := normalizeServer(opt.Server)
	if err != nil {
		return nil, err
	}
	c := &Client{opt: opt, log: opt.Log, wsURL: ws, httpURL: hs, rotate: opt.Rotate, sem: make(chan struct{}, opt.MaxInflight)}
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

func normalizeServer(s string) (wsURL, httpURL string, err error) {
	if s == "" {
		return "", "", errors.New("relay server address is required (--server)")
	}
	if !strings.Contains(s, "://") {
		s = "https://" + s
	}
	u, err := url.Parse(s)
	if err != nil || u.Host == "" {
		return "", "", fmt.Errorf("bad server address %q", s)
	}
	path := strings.TrimRight(u.Path, "/")
	h, w := *u, *u
	switch u.Scheme {
	case "http", "ws":
		h.Scheme, w.Scheme = "http", "ws"
	case "https", "wss":
		h.Scheme, w.Scheme = "https", "wss"
	default:
		return "", "", fmt.Errorf("unsupported scheme %q", u.Scheme)
	}
	h.Path, w.Path = path, path+"/ws/device"
	h.RawQuery, w.RawQuery = "", ""
	return w.String(), h.String(), nil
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
	if st.Server != c.httpURL { // pointed at a different relay: old identity is meaningless
		st = State{Server: c.httpURL}
	}

	dctx, dcancel := context.WithTimeout(ctx, 20*time.Second)
	ws, resp, err := websocket.Dial(dctx, c.wsURL, &websocket.DialOptions{
		HTTPClient:           c.httpc,
		Subprotocols:         []string{wire.Subprotocol},
		CompressionMode:      c.opt.Compression,
		CompressionThreshold: 256,
	})
	dcancel()
	if err != nil {
		if resp != nil && resp.StatusCode == http.StatusTooManyRequests {
			return &FatalError{wire.CodeRateLimited, "relay is rate limiting this IP; wait a minute and retry"}
		}
		return err
	}
	defer ws.CloseNow()
	ws.SetReadLimit(wire.MaxMessage)

	hello := wire.Hello{T: "hello", V: wire.Version, EnrollKey: c.opt.EnrollKey, Secret: st.Secret,
		Name: c.opt.Name, Meta: c.opt.Meta, TTL: int64(c.opt.TTL / time.Second),
		Rotate: c.rotate || (st.Secret != "" && st.Token == "")}
	hb, _ := json.Marshal(hello)
	hctx, hcancel := context.WithTimeout(ctx, 15*time.Second)
	defer hcancel()
	if err := ws.Write(hctx, websocket.MessageText, hb); err != nil {
		return err
	}
	typ, data, err := ws.Read(hctx)
	if err != nil {
		return fmt.Errorf("handshake: %w", err)
	}
	if typ != websocket.MessageText {
		return errors.New("handshake: unexpected binary message")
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
			_ = saveState(c.opt.StatePath, State{Server: c.httpURL})
			return errors.New("re-enrolling")
		}
		return &FatalError{em.Code, em.Message}
	}
	var wl wire.Welcome
	if err := json.Unmarshal(data, &wl); err != nil || wl.T != "welcome" {
		return errors.New("handshake: bad welcome")
	}
	hcancel()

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
		c.log.Warn("cannot save state (URL will change after restart)", "err", err, "path", c.opt.StatePath)
	}
	c.rotate = false
	if st.Token == "" {
		return &FatalError{"no_token", "relay did not issue a token"}
	}
	base := st.Base
	info := Info{DeviceID: wl.DeviceID, MCPURL: base + "/mcp/" + st.Token, SSEURL: base + "/sse/" + st.Token,
		Resumed: wl.Resumed, Reissued: reissued}
	if wl.Expires != 0 {
		info.Expires = time.Unix(wl.Expires, 0)
	}
	if c.opt.OnReady != nil {
		c.opt.OnReady(info)
	}
	return c.serve(ctx, ws)
}

// serve pumps frames until the link drops.
func (c *Client) serve(ctx context.Context, ws *websocket.Conn) error {
	cctx, cancel := context.WithCancel(ctx)
	defer cancel()
	bt := wire.NewBatcher(2048, 256<<10)
	defer bt.Close()

	go func() {
		_ = bt.Run(cctx, func(ctx context.Context, b []byte) error {
			wctx, wc := context.WithTimeout(ctx, 30*time.Second)
			defer wc()
			return ws.Write(wctx, websocket.MessageBinary, b)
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
				err := ws.Ping(pctx)
				pc()
				if err != nil {
					c.log.Warn("relay ping failed", "err", err)
					cancel()
					return
				}
			}
		}
	}()

	var mu sync.Mutex
	sessions := map[uint32]*mcp.Session{}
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
		defer mu.Unlock()
		for _, s := range sessions {
			s.CancelAll()
		}
	}()

	reply := func(f wire.Frame) {
		sctx, sc := context.WithTimeout(cctx, 10*time.Second)
		defer sc()
		_ = bt.Send(sctx, f)
	}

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
		case wire.TypeNotif:
			c.opt.Handler.Handle(cctx, session(f.SID), f.Payload)
		case wire.TypeCancel:
			mu.Lock()
			cf := inflight[f.Corr]
			mu.Unlock()
			if cf != nil {
				cf()
			}
		case wire.TypeReq:
			sess := session(f.SID)
			select {
			case c.sem <- struct{}{}:
			default:
				reply(wire.Frame{Type: wire.TypeResp, SID: f.SID, Corr: f.Corr,
					Payload: mcp.ErrorResponse(extractID(f.Payload), mcp.CodeBusy, "device busy: too many concurrent calls")})
				return nil
			}
			rctx, rcancel := context.WithCancel(cctx)
			mu.Lock()
			inflight[f.Corr] = rcancel
			mu.Unlock()
			go func() {
				defer func() { <-c.sem }()
				resp := c.opt.Handler.Handle(rctx, sess, f.Payload)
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
				reply(wire.Frame{Type: wire.TypeResp, SID: f.SID, Corr: f.Corr, Payload: resp})
			}()
		}
		return nil
	}

	for {
		typ, data, err := ws.Read(cctx)
		if err != nil {
			if cctx.Err() != nil && ctx.Err() == nil {
				return errors.New("link lost")
			}
			return err
		}
		if typ != websocket.MessageBinary {
			continue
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
