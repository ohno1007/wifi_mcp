// Package relay is the public rendezvous server. Devices dial in over
// WebSocket and receive an MCP token URL; AI clients talk MCP (Streamable HTTP
// or legacy SSE) to that URL and the relay multiplexes their sessions onto the
// device's single WebSocket.
package relay

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"log/slog"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/coder/websocket"

	"github.com/ohno1007/wifi_mcp/internal/wire"
)

// Config configures the relay.
type Config struct {
	PublicURL      string        // https://mcp.example.com ; derived from the request when empty
	DataFile       string        // JSON file for device records ("" = memory only)
	EnrollKey      string        // shared secret for registering devices; generated when empty
	TrustProxy     bool          // honour X-Forwarded-For / X-Forwarded-Proto
	MaxTTL         time.Duration // upper bound for token lifetime, 0 = unlimited
	DefaultTTL     time.Duration // lifetime when the device asks for none, 0 = unlimited
	Compression    websocket.CompressionMode
	RequestTimeout time.Duration // per MCP request
	SessionIdle    time.Duration // drop sessions idle this long
	MaxSessions    int           // per device
	MaxBody        int64         // per MCP POST body
	Retention      time.Duration // forget devices unseen this long
	Logger         *slog.Logger
}

func (c *Config) defaults() {
	if c.RequestTimeout <= 0 {
		c.RequestTimeout = 20 * time.Minute
	}
	if c.SessionIdle <= 0 {
		c.SessionIdle = 30 * time.Minute
	}
	if c.MaxSessions <= 0 {
		c.MaxSessions = 32
	}
	if c.MaxBody <= 0 {
		c.MaxBody = 8 << 20
	}
	if c.Retention <= 0 {
		c.Retention = 30 * 24 * time.Hour
	}
	if c.Logger == nil {
		c.Logger = slog.Default()
	}
}

// Server is the relay.
type Server struct {
	cfg   Config
	log   *slog.Logger
	store *Store
	lim   *failLimiter

	mu      sync.Mutex
	devices map[string]*Device

	stop chan struct{}
	once sync.Once
}

// New builds a relay and loads its store.
func New(cfg Config) (*Server, error) {
	cfg.defaults()
	st, err := OpenStore(cfg.DataFile)
	if err != nil {
		return nil, err
	}
	switch {
	case cfg.EnrollKey != "":
		if st.EnrollKey() != cfg.EnrollKey {
			if err := st.SetEnrollKey(cfg.EnrollKey); err != nil {
				return nil, err
			}
		}
	case st.EnrollKey() == "":
		cfg.EnrollKey = "ek_" + randString(24)
		if err := st.SetEnrollKey(cfg.EnrollKey); err != nil {
			return nil, err
		}
		cfg.Logger.Warn("generated a new enroll key (give it to devices via --enroll-key)", "enroll_key", cfg.EnrollKey)
	default:
		cfg.EnrollKey = st.EnrollKey()
	}
	return &Server{cfg: cfg, log: cfg.Logger, store: st, lim: newFailLimiter(10, time.Minute),
		devices: map[string]*Device{}, stop: make(chan struct{})}, nil
}

// EnrollKey returns the key devices must present to register.
func (s *Server) EnrollKey() string { return s.cfg.EnrollKey }

// Store exposes the record store (tests, tooling).
func (s *Server) Store() *Store { return s.store }

// Handler returns the HTTP handler serving every endpoint.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /ws/device", s.handleDeviceWS)
	mux.HandleFunc("GET /healthz", s.handleHealth)
	mux.HandleFunc("GET /admin/devices", s.handleAdminDevices)
	for _, p := range []string{"/mcp", "/mcp/{token}"} {
		mux.HandleFunc("POST "+p, s.handleMCPPost)
		mux.HandleFunc("GET "+p, s.handleMCPGet)
		mux.HandleFunc("DELETE "+p, s.handleMCPDelete)
	}
	mux.HandleFunc("GET /sse/{token}", s.handleSSE)
	mux.HandleFunc("POST /messages/{token}", s.handleMessages)
	return mux
}

// Run starts housekeeping until ctx ends. Serve the Handler yourself.
func (s *Server) Run(ctx context.Context) {
	t := time.NewTicker(30 * time.Second)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			s.Close()
			return
		case <-s.stop:
			return
		case <-t.C:
			s.reap()
		}
	}
}

// Close stops housekeeping and flushes the store.
func (s *Server) Close() {
	s.once.Do(func() { close(s.stop) })
	_ = s.store.Flush()
}

func (s *Server) reap() {
	s.mu.Lock()
	devs := make([]*Device, 0, len(s.devices))
	for _, d := range s.devices {
		devs = append(devs, d)
	}
	s.mu.Unlock()
	for _, d := range devs {
		d.reapIdle(s.cfg.SessionIdle)
	}
	s.lim.gc()
	if n := s.store.Prune(s.cfg.Retention, func(id string) bool {
		s.mu.Lock()
		d := s.devices[id]
		s.mu.Unlock()
		return d != nil && d.online()
	}); n > 0 {
		s.log.Info("pruned stale devices", "count", n)
	}
	_ = s.store.Flush()
}

func (s *Server) device(id string) *Device {
	s.mu.Lock()
	defer s.mu.Unlock()
	d := s.devices[id]
	if d == nil {
		d = newDevice(s, id)
		s.devices[id] = d
	}
	return d
}

func (s *Server) clientIP(r *http.Request) string {
	if s.cfg.TrustProxy {
		if xf := r.Header.Get("X-Forwarded-For"); xf != "" {
			ip, _, _ := strings.Cut(xf, ",")
			return strings.TrimSpace(ip)
		}
	}
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}

func (s *Server) ttlFor(requested int64) time.Duration {
	ttl := time.Duration(requested) * time.Second
	if ttl <= 0 {
		ttl = s.cfg.DefaultTTL
	}
	if s.cfg.MaxTTL > 0 && (ttl <= 0 || ttl > s.cfg.MaxTTL) {
		ttl = s.cfg.MaxTTL
	}
	return ttl
}

func (s *Server) handleHealth(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	online, sessions := 0, 0
	for _, d := range s.devices {
		if d.online() {
			online++
		}
		sessions += d.sessionCount()
	}
	s.mu.Unlock()
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{"ok": true, "devices_online": online, "sessions": sessions})
}

func (s *Server) handleAdminDevices(w http.ResponseWriter, r *http.Request) {
	ip := s.clientIP(r)
	key := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
	if s.lim.blocked(ip) {
		http.Error(w, "too many failures", http.StatusTooManyRequests)
		return
	}
	if subtle.ConstantTimeCompare([]byte(key), []byte(s.cfg.EnrollKey)) != 1 {
		s.lim.fail(ip)
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	type row struct {
		ID       string            `json:"id"`
		Name     string            `json:"name"`
		Online   bool              `json:"online"`
		Meta     map[string]string `json:"meta,omitempty"`
		Sessions int               `json:"sessions"`
		LastSeen int64             `json:"last_seen"`
		Expires  int64             `json:"expires,omitempty"`
		BytesIn  uint64            `json:"bytes_from_device"`
		BytesOut uint64            `json:"bytes_to_device"`
	}
	var rows []row
	for _, rec := range s.store.List() {
		d := s.device(rec.ID)
		rows = append(rows, row{rec.ID, rec.Name, d.online(), rec.Meta, d.sessionCount(), rec.LastSeen, rec.Expires, d.bytesIn.Load(), d.bytesOut.Load()})
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(rows)
}

// handleDeviceWS accepts a device link: handshake, then frame pump.
func (s *Server) handleDeviceWS(w http.ResponseWriter, r *http.Request) {
	ip := s.clientIP(r)
	if s.lim.blocked(ip) {
		http.Error(w, "too many failed attempts", http.StatusTooManyRequests)
		return
	}
	c, err := websocket.Accept(w, r, &websocket.AcceptOptions{
		Subprotocols:         []string{wire.Subprotocol},
		CompressionMode:      s.cfg.Compression,
		CompressionThreshold: 256,
	})
	if err != nil {
		return
	}
	defer c.CloseNow()
	c.SetReadLimit(64 << 10) // until authenticated

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	fail := func(code, msg string) {
		b, _ := json.Marshal(wire.ErrorMsg{T: "error", Code: code, Message: msg})
		wctx, wc := context.WithTimeout(ctx, 5*time.Second)
		defer wc()
		_ = c.Write(wctx, websocket.MessageText, b)
		_ = c.Close(websocket.StatusPolicyViolation, code)
	}

	hctx, hc := context.WithTimeout(ctx, 10*time.Second)
	typ, data, err := c.Read(hctx)
	hc()
	var h wire.Hello
	if err != nil || typ != websocket.MessageText || json.Unmarshal(data, &h) != nil || h.T != "hello" || h.V != wire.Version {
		fail(wire.CodeBadHello, "expected a hello message (protocol v1)")
		return
	}

	var rec Record
	var secret, token string
	welcome := wire.Welcome{T: "welcome", Base: strings.TrimRight(s.cfg.PublicURL, "/")}
	if h.Secret != "" {
		var ok bool
		if rec, ok = s.store.LookupSecret(h.Secret); !ok {
			if subtle.ConstantTimeCompare([]byte(h.EnrollKey), []byte(s.cfg.EnrollKey)) != 1 {
				s.lim.fail(ip)
			}
			fail(wire.CodeUnknownDev, "device secret not recognised; re-enroll")
			return
		}
		welcome.Resumed = true
		if h.Rotate || rec.Expired(time.Now()) {
			rec, token, _ = s.store.Rotate(rec.ID, s.ttlFor(h.TTL))
		}
	} else {
		if subtle.ConstantTimeCompare([]byte(h.EnrollKey), []byte(s.cfg.EnrollKey)) != 1 {
			s.lim.fail(ip)
			fail(wire.CodeBadEnrollKey, "bad enroll key")
			return
		}
		name := h.Name
		if name == "" {
			name = "device"
		}
		rec, secret, token = s.store.Create(name, h.Meta, s.ttlFor(h.TTL))
	}
	s.store.Touch(rec.ID, h.Name, h.Meta)
	welcome.DeviceID, welcome.Secret, welcome.Token, welcome.Expires = rec.ID, secret, token, rec.Expires

	wb, _ := json.Marshal(welcome)
	wctx, wc := context.WithTimeout(ctx, 10*time.Second)
	err = c.Write(wctx, websocket.MessageText, wb)
	wc()
	if err != nil {
		return
	}
	c.SetReadLimit(wire.MaxMessage)

	dev := s.device(rec.ID)
	dc := &devConn{ws: c, bt: wire.NewBatcher(2048, 256<<10), cancel: cancel, since: time.Now()}
	if old := dev.attach(dc); old != nil {
		old.cancel()
		_ = old.ws.Close(4001, "replaced by a newer connection")
	}
	if token != "" { // old sessions belong to a URL that no longer works
		dev.closeAllSessions()
	}
	s.log.Info("device online", "device", rec.ID, "name", rec.Name, "ip", ip, "resumed", welcome.Resumed,
		"compression", c.Subprotocol() != "" && s.cfg.Compression != websocket.CompressionDisabled)

	// writer
	go func() {
		err := dc.bt.Run(ctx, func(ctx context.Context, b []byte) error {
			wctx, wc := context.WithTimeout(ctx, 30*time.Second)
			defer wc()
			dev.bytesOut.Add(uint64(len(b)))
			return c.Write(wctx, websocket.MessageBinary, b)
		})
		if err != nil && ctx.Err() == nil {
			s.log.Debug("device writer stopped", "device", rec.ID, "err", err)
		}
		cancel()
	}()
	// heartbeat: detects half-open links that TCP would not notice for minutes
	go func() {
		t := time.NewTicker(25 * time.Second)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				pctx, pc := context.WithTimeout(ctx, 15*time.Second)
				err := c.Ping(pctx)
				pc()
				if err != nil {
					s.log.Info("device ping failed", "device", rec.ID, "err", err)
					cancel()
					return
				}
			}
		}
	}()

	// reader
	for {
		typ, data, err := c.Read(ctx)
		if err != nil {
			break
		}
		if typ != websocket.MessageBinary {
			continue
		}
		if err := wire.Decode(data, func(f wire.Frame) error { dev.onFrame(f); return nil }); err != nil {
			s.log.Warn("bad frame from device", "device", rec.ID, "err", err)
			break
		}
	}
	cancel()
	dc.bt.Close()
	dev.detach(dc)
	s.store.Touch(rec.ID, "", nil)
	s.log.Info("device offline", "device", rec.ID)
}
