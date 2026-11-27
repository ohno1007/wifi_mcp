package e2e

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/coder/websocket"

	"github.com/ohno1007/wifi_mcp/internal/bridge"
	"github.com/ohno1007/wifi_mcp/internal/device"
	"github.com/ohno1007/wifi_mcp/internal/mcp"
	"github.com/ohno1007/wifi_mcp/internal/relay"
	"github.com/ohno1007/wifi_mcp/internal/secure"
	"github.com/ohno1007/wifi_mcp/internal/tools"
)

// ---- wire recorder: everything a network observer (or the relay) can see ----

type recorder struct {
	mu    sync.Mutex
	conns []*recStream
}

// recStream holds both directions of one TCP connection as seen at the relay.
type recStream struct{ c2s, s2c bytes.Buffer }

func (r *recorder) newConn() *recStream {
	r.mu.Lock()
	defer r.mu.Unlock()
	rs := &recStream{}
	r.conns = append(r.conns, rs)
	return rs
}

// decode shows a sniffer's view: WebSocket frames are unmasked (the mask key
// travels in the clear next to the payload, so masking is no protection).
func decode(raw []byte) []byte {
	i := bytes.Index(raw, []byte("\r\n\r\n"))
	if i < 0 || !bytes.Contains(bytes.ToLower(raw[:i]), []byte("upgrade: websocket")) {
		return raw // plain HTTP: bytes as they are
	}
	out := append([]byte{}, raw[:i+4]...)
	body := raw[i+4:]
	for len(body) >= 2 {
		masked, n, off := body[1]&0x80 != 0, int(body[1]&0x7f), 2
		switch n {
		case 126:
			if len(body) < 4 {
				return out
			}
			n, off = int(binary.BigEndian.Uint16(body[2:])), 4
		case 127:
			if len(body) < 10 {
				return out
			}
			n, off = int(binary.BigEndian.Uint64(body[2:])), 10
		}
		var key [4]byte
		if masked {
			if len(body) < off+4 {
				return out
			}
			copy(key[:], body[off:])
			off += 4
		}
		if len(body) < off+n {
			return out
		}
		payload := append([]byte{}, body[off:off+n]...)
		if masked {
			for i := range payload {
				payload[i] ^= key[i%4]
			}
		}
		out = append(out, payload...)
		body = body[off+n:]
	}
	return out
}

func (r *recorder) hasBytes(b []byte) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, c := range r.conns {
		if bytes.Contains(decode(c.c2s.Bytes()), b) || bytes.Contains(decode(c.s2c.Bytes()), b) {
			return true
		}
	}
	return false
}

func (r *recorder) has(s string) bool { return r.hasBytes([]byte(s)) }

type recListener struct {
	net.Listener
	rec *recorder
}

func (l recListener) Accept() (net.Conn, error) {
	c, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}
	return recConn{c, l.rec, l.rec.newConn()}, nil
}

type recConn struct {
	net.Conn
	rec *recorder
	rs  *recStream
}

func (c recConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	c.rec.mu.Lock()
	c.rs.c2s.Write(p[:n])
	c.rec.mu.Unlock()
	return n, err
}

func (c recConn) Write(p []byte) (int, error) {
	c.rec.mu.Lock()
	c.rs.s2c.Write(p)
	c.rec.mu.Unlock()
	return c.Conn.Write(p)
}

// ---- secure rig ----

type srig struct {
	t       *testing.T
	relay   *relay.Server
	ts      *httptest.Server
	rec     *recorder
	state   string
	info    device.Info
	stopDev context.CancelFunc
	devDone chan error
	env     *tools.Env
}

func newSRig(t *testing.T) *srig {
	t.Helper()
	srv, err := relay.New(relay.Config{EnrollKey: enrollKey, Logger: quiet}) // secure only: AllowPlain false
	if err != nil {
		t.Fatal(err)
	}
	rec := &recorder{}
	ts := httptest.NewUnstartedServer(srv.Handler())
	ts.Listener = recListener{ts.Listener, rec}
	ts.Start()
	r := &srig{t: t, relay: srv, ts: ts, rec: rec, state: filepath.Join(t.TempDir(), "state.json")}
	t.Cleanup(func() { r.stopDevice(); ts.Close(); srv.Close() })
	r.startDevice(false)
	return r
}

func (r *srig) server() string { return "wms://" + r.ts.Listener.Addr().String() }

func (r *srig) startDevice(rotate bool) {
	r.t.Helper()
	reg := mcp.NewRegistry()
	r.env = tools.Register(reg, tools.Config{MaxOutput: 64 << 10})
	ready := make(chan device.Info, 4)
	cl, err := device.New(device.Options{
		Server: r.server(), RelayKey: r.relay.PublicKey(), EnrollKey: enrollKey, Name: "phone", StatePath: r.state, Rotate: rotate,
		Handler: &mcp.Server{Name: "test-device", Version: "t", Tools: reg}, Log: quiet,
		OnReady: func(i device.Info) { ready <- i },
	})
	if err != nil {
		r.t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	r.stopDev, r.devDone = cancel, make(chan error, 1)
	go func() { r.devDone <- cl.Run(ctx) }()
	select {
	case r.info = <-ready:
	case err := <-r.devDone:
		r.t.Fatalf("device exited early: %v", err)
	case <-time.After(5 * time.Second):
		r.t.Fatal("device never became ready")
	}
}

func (r *srig) stopDevice() {
	if r.stopDev == nil {
		return
	}
	r.stopDev()
	select {
	case <-r.devDone:
	case <-time.After(3 * time.Second):
	}
	r.env.Shutdown()
	r.stopDev = nil
}

// ---- stdio MCP client that drives a bridge exactly like an AI client would ----

type stdio struct {
	t      *testing.T
	in     *io.PipeWriter
	cancel context.CancelFunc
	done   chan struct{}
	mu     sync.Mutex
	wait   map[string]chan []byte
	nextID atomic.Int64
}

func newStdio(t *testing.T, address string) *stdio {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	inR, inW := io.Pipe()
	outR, outW := io.Pipe()
	c := &stdio{t: t, in: inW, cancel: cancel, done: make(chan struct{}), wait: map[string]chan []byte{}}
	go func() {
		bridge.Run(ctx, bridge.Options{Address: address, Log: quiet, Version: "test"}, inR, outW)
		outW.Close()
		close(c.done)
	}()
	go func() {
		sc := bufio.NewScanner(outR)
		sc.Buffer(make([]byte, 1<<20), 64<<20)
		for sc.Scan() {
			line := append([]byte(nil), sc.Bytes()...)
			var h struct {
				ID json.RawMessage `json:"id"`
			}
			if json.Unmarshal(line, &h) != nil {
				continue
			}
			c.mu.Lock()
			ch := c.wait[string(h.ID)]
			delete(c.wait, string(h.ID))
			c.mu.Unlock()
			if ch != nil {
				ch <- line
			}
		}
	}()
	t.Cleanup(c.close)
	return c
}

func (c *stdio) close() {
	c.in.Close()
	c.cancel()
	select {
	case <-c.done:
	case <-time.After(3 * time.Second):
	}
}

func (c *stdio) send(v any) {
	b, _ := json.Marshal(v)
	if _, err := c.in.Write(append(b, '\n')); err != nil {
		c.t.Fatalf("write to bridge: %v", err)
	}
}

func (c *stdio) begin(method string, params any) (id int64, ch chan []byte) {
	id = c.nextID.Add(1)
	ch = make(chan []byte, 1)
	c.mu.Lock()
	c.wait[fmt.Sprint(id)] = ch
	c.mu.Unlock()
	c.send(map[string]any{"jsonrpc": "2.0", "id": id, "method": method, "params": params})
	return
}

func (c *stdio) request(method string, params any) rpc {
	c.t.Helper()
	_, ch := c.begin(method, params)
	select {
	case b := <-ch:
		var x rpc
		if err := json.Unmarshal(b, &x); err != nil {
			c.t.Fatalf("bad response %q", b)
		}
		return x
	case <-time.After(15 * time.Second):
		c.t.Fatalf("no response to %s", method)
		return rpc{}
	}
}

func (c *stdio) notify(method string, params any) {
	c.send(map[string]any{"jsonrpc": "2.0", "method": method, "params": params})
}

func (c *stdio) tool(name string, args map[string]any) (string, bool) {
	c.t.Helper()
	x := c.request("tools/call", map[string]any{"name": name, "arguments": args})
	if x.Error != nil {
		return "rpc error: " + x.Error.Message, true
	}
	var res mcp.Result
	json.Unmarshal(x.Result, &res)
	if len(res.Content) == 0 {
		c.t.Fatalf("empty result: %s", x.Result)
	}
	return res.Content[0].Text, res.IsError
}

func (c *stdio) init() {
	c.t.Helper()
	x := c.request("initialize", map[string]any{"protocolVersion": "2025-06-18", "capabilities": map[string]any{}, "clientInfo": map[string]any{"name": "t", "version": "1"}})
	if x.Error != nil || !strings.Contains(string(x.Result), `"test-device"`) {
		c.t.Fatalf("initialize: %+v %s", x.Error, x.Result)
	}
	c.notify("notifications/initialized", nil)
}

// ---- tests ----

func TestSecureEndToEnd(t *testing.T) {
	r := newSRig(t)
	if !strings.HasPrefix(r.info.E2EAddress, "wms://127.0.0.1:") || !r.info.Secure || r.info.MCPURL != "" {
		t.Fatalf("info: %+v", r.info)
	}
	c := newStdio(t, r.info.E2EAddress)
	c.init()

	if x := c.request("tools/list", nil); !strings.Contains(string(x.Result), `"shell_exec"`) {
		t.Fatalf("tools/list: %s", x.Result)
	}
	out, isErr := c.tool("shell_exec", map[string]any{"command": "echo hello-e2e; id -u"})
	if isErr || !strings.Contains(out, "hello-e2e") {
		t.Fatalf("shell_exec: %q", out)
	}
	// push + pull a file through the encrypted tunnel, verified by hash
	data := make([]byte, 2<<20)
	rand.Read(data)
	dst := filepath.Join(t.TempDir(), "blob")
	for off := 0; off < len(data); off += 512 << 10 {
		c.tool("fs_write", map[string]any{"path": dst, "content": base64.StdEncoding.EncodeToString(data[off : off+512<<10]), "encoding": "base64", "append": off > 0})
	}
	if got, _ := os.ReadFile(dst); !bytes.Equal(got, data) {
		t.Fatal("file pushed through the E2E tunnel differs")
	}
	// a big, highly compressible result crosses as a multi-record message
	out, _ = c.tool("shell_exec", map[string]any{"command": "yes 'ActivityManager: Start proc' | head -c 600000"})
	if !strings.Contains(out, "ActivityManager") || !strings.Contains(out, "bytes truncated") {
		t.Fatalf("large result: %.100q", out)
	}
	// JSON-RPC batch
	c.send([]any{
		map[string]any{"jsonrpc": "2.0", "id": 9001, "method": "ping"},
		map[string]any{"jsonrpc": "2.0", "id": 9002, "method": "nope"},
	})
	// (batch responses are an array without a single id; just make sure the link is still healthy afterwards)
	if out, _ := c.tool("shell_exec", map[string]any{"command": "echo still-alive"}); !strings.Contains(out, "still-alive") {
		t.Fatalf("link unhealthy after batch: %q", out)
	}
}

func TestWireNeverCarriesPlaintextOrSecrets(t *testing.T) {
	r := newSRig(t)
	c := newStdio(t, r.info.E2EAddress)
	c.init()

	var rnd [8]byte
	rand.Read(rnd[:])
	marker := "MARKER" + hex.EncodeToString(rnd[:])
	file := filepath.Join(t.TempDir(), "note.txt")
	c.tool("shell_exec", map[string]any{"command": "echo " + marker + "-OUT"})
	c.tool("fs_write", map[string]any{"path": file, "content": marker + "-FILE-CONTENT"})
	c.tool("fs_read", map[string]any{"path": file})
	c.request("tools/list", nil)

	// sanity: the recorder really sees this traffic (route is in the WebSocket URL; the paths are cleartext)
	p, _ := secure.ParseToken(r.info.E2EAddress[strings.LastIndex(r.info.E2EAddress, "/")+1:])
	if !r.rec.has("/wms/client/"+p.Route()) || !r.rec.has("/wms/device") {
		t.Fatal("recorder is not capturing the connections")
	}
	st, _ := os.ReadFile(r.state)
	var state struct {
		StaticKey, Secret, Token string
	}
	var raw map[string]string
	json.Unmarshal(st, &raw)
	state.StaticKey, state.Secret, state.Token = raw["static_key"], raw["secret"], raw["token"]

	for name, secret := range map[string][]byte{
		"command text":             []byte(marker),
		"tool name":                []byte("shell_exec"),
		"JSON-RPC envelope":        []byte("jsonrpc"),
		"method":                   []byte("tools/call"),
		"enroll key":               []byte(enrollKey),
		"pairing token":            []byte(p.Token()),
		"pairing token prefix":     []byte(secure.TokenPrefix),
		"pairing secret (raw)":     p.Secret[:],
		"pairing secret (b64)":     []byte(secure.EncodeKey(p.Secret[:])),
		"psk":                      p.PSK(),
		"device private key":       []byte(state.StaticKey),
		"device secret":            []byte(state.Secret),
		"relay-issued plain token": []byte(state.Token),
		"hello message":            []byte(`"enroll_key"`),
		"device name":              []byte("phone"),
	} {
		if len(secret) > 0 && r.rec.hasBytes(secret) {
			t.Errorf("%s appears on the wire", name)
		}
	}
}

// The recorder must be able to see plaintext when there is plaintext, or the test above proves nothing.
func TestRecorderDetectsPlaintextInPlainMode(t *testing.T) {
	rec := &recorder{}
	r := newRigRec(t, false, rec)
	sid := r.initialize()
	r.call(sid, "shell_exec", map[string]any{"command": "echo PLAIN-MARKER-123"})
	for _, want := range []string{"PLAIN-MARKER-123", "shell_exec", enrollKey, "jsonrpc"} {
		if !rec.has(want) {
			t.Errorf("plain mode should leak %q to the recorder (it does not: test would be vacuous)", want)
		}
	}
}

func TestDefaultsRefuseUnencryptedPaths(t *testing.T) {
	r := newSRig(t)
	for _, c := range []struct{ method, path string }{
		{"POST", "/mcp/x"}, {"GET", "/sse/x"}, {"POST", "/messages/x"}, {"GET", "/ws/device"},
	} {
		req, _ := http.NewRequest(c.method, r.ts.URL+c.path, strings.NewReader("{}"))
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != 404 {
			t.Errorf("%s %s = %d, want 404 on a secure-only relay", c.method, c.path, resp.StatusCode)
		}
	}
	// the device refuses to talk to a relay in the clear unless told to
	if _, err := device.New(device.Options{Server: "http://127.0.0.1:1", Handler: &mcp.Server{Tools: mcp.NewRegistry()}, StatePath: filepath.Join(t.TempDir(), "s")}); err == nil || !strings.Contains(err.Error(), "refusing") {
		t.Errorf("cleartext without relay key accepted: %v", err)
	}
	if _, err := device.New(device.Options{Server: "wms://127.0.0.1:1", Handler: &mcp.Server{Tools: mcp.NewRegistry()}, StatePath: filepath.Join(t.TempDir(), "s")}); err == nil {
		t.Error("wms:// without relay key accepted")
	}
}

func TestWrongRelayKeyIsFatalAndExplained(t *testing.T) {
	r := newSRig(t)
	other, _ := secure.GenerateKey()
	cl, err := device.New(device.Options{
		Server: r.server(), RelayKey: other.Public[:], EnrollKey: enrollKey, StatePath: filepath.Join(t.TempDir(), "s.json"),
		Handler: &mcp.Server{Tools: mcp.NewRegistry()}, Log: quiet,
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	var fe *device.FatalError
	if err := cl.Run(ctx); !errors.As(err, &fe) || fe.Code != "relay_key_mismatch" {
		t.Fatalf("Run = %v", err)
	}
	if !strings.Contains(fe.Msg, secure.Fingerprint(other.Public[:])) {
		t.Errorf("message should name the pinned fingerprint: %s", fe.Msg)
	}
}

func TestBadEnrollKeyOverSecureLink(t *testing.T) {
	r := newSRig(t)
	cl, _ := device.New(device.Options{
		Server: r.server(), RelayKey: r.relay.PublicKey(), EnrollKey: "wrong", StatePath: filepath.Join(t.TempDir(), "s.json"),
		Handler: &mcp.Server{Tools: mcp.NewRegistry()}, Log: quiet,
	})
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	var fe *device.FatalError
	if err := cl.Run(ctx); !errors.As(err, &fe) || fe.Code != "bad_enroll_key" {
		t.Fatalf("Run = %v", err)
	}
}

func addressWith(t *testing.T, good string, mutate func(p *secure.Pairing)) string {
	t.Helper()
	i := strings.LastIndex(good, "/")
	p, err := secure.ParseToken(good[i+1:])
	if err != nil {
		t.Fatal(err)
	}
	mutate(&p)
	return good[:i+1] + p.Token()
}

func TestWrongAddressesAreRejectedWithClearErrors(t *testing.T) {
	r := newSRig(t)

	// unknown secret → unknown route
	bad := addressWith(t, r.info.E2EAddress, func(p *secure.Pairing) { p.Secret, _ = secure.NewSecret() })
	c := newStdio(t, bad)
	if x := c.request("initialize", map[string]any{}); x.Error == nil || !strings.Contains(x.Error.Message, "does not know this address") {
		t.Errorf("unknown route: %+v", x.Error)
	}

	// right route (secret) but the device key the client pinned is not the device's: the device must
	// refuse and the client must not talk to anybody it cannot authenticate
	other, _ := secure.GenerateKey()
	bad = addressWith(t, r.info.E2EAddress, func(p *secure.Pairing) { p.DevicePub = other.Public })
	c2 := newStdio(t, bad)
	if x := c2.request("initialize", map[string]any{}); x.Error == nil || !(strings.Contains(x.Error.Message, "refused") || strings.Contains(x.Error.Message, "authentication failed")) {
		t.Errorf("wrong device key: %+v", x.Error)
	}

	// and the genuine address still works afterwards
	good := newStdio(t, r.info.E2EAddress)
	good.init()
}

// A malicious relay (or anyone on the path) flips one bit of one encrypted record.
func TestTamperingBreaksTheSessionNotTheDevice(t *testing.T) {
	r := newSRig(t)
	var armed atomic.Bool
	proxy := newTamperProxy(t, r.ts.Listener.Addr().String(), &armed)
	viaProxy := strings.Replace(r.info.E2EAddress, r.ts.Listener.Addr().String(), proxy, 1)

	c := newStdio(t, viaProxy)
	c.init()
	if out, _ := c.tool("shell_exec", map[string]any{"command": "echo before"}); !strings.Contains(out, "before") {
		t.Fatal(out)
	}
	armed.Store(true) // corrupt the next device→client record
	out, isErr := c.tool("shell_exec", map[string]any{"command": "echo tampered-response-" + strings.Repeat("x", 200)})
	if !isErr || !strings.Contains(out, "connection to device lost") {
		t.Fatalf("tampering must kill the session and fail the call, got isErr=%v %q", isErr, out)
	}
	if strings.Contains(out, "tampered-response") {
		t.Fatal("a corrupted record's content reached the client")
	}
	// the bridge heals itself on the next request, the device is unharmed
	deadline := time.Now().Add(5 * time.Second)
	for {
		out, isErr = c.tool("shell_exec", map[string]any{"command": "echo recovered"})
		if !isErr && strings.Contains(out, "recovered") {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("did not recover: %q", out)
		}
		time.Sleep(100 * time.Millisecond)
	}
}

// newTamperProxy forwards TCP to target; while armed it flips one bit in the next large server→client chunk.
func newTamperProxy(t *testing.T, target string, armed *atomic.Bool) string {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			cc, err := ln.Accept()
			if err != nil {
				return
			}
			sc, err := net.Dial("tcp", target)
			if err != nil {
				cc.Close()
				continue
			}
			go func() { io.Copy(sc, cc); sc.Close() }()
			go func() {
				buf := make([]byte, 64<<10)
				for {
					n, err := sc.Read(buf)
					if n > 0 {
						if n > 100 && armed.CompareAndSwap(true, false) {
							buf[n-5] ^= 0x01
						}
						cc.Write(buf[:n])
					}
					if err != nil {
						cc.Close()
						return
					}
				}
			}()
		}
	}()
	return ln.Addr().String()
}

func TestDeviceDropAndReturnOverE2E(t *testing.T) {
	r := newSRig(t)
	c := newStdio(t, r.info.E2EAddress)
	c.init()
	pidFile := filepath.Join(t.TempDir(), "pid")
	_, ch := c.begin("tools/call", map[string]any{"name": "shell_exec", "arguments": map[string]any{"command": fmt.Sprintf("echo $$ > %s; exec sleep 60", pidFile), "timeout_sec": 120}})
	waitFile(t, pidFile)
	r.stopDevice() // the phone goes away mid-call
	select {
	case b := <-ch:
		var x rpc
		json.Unmarshal(b, &x)
		if x.Error == nil || !strings.Contains(x.Error.Message, "connection to device lost") {
			t.Fatalf("pending call should fail fast, got %s", b)
		}
	case <-time.After(8 * time.Second):
		t.Fatal("pending call hung after the device dropped")
	}
	// while it is away: a clear error, not a hang
	if x := c.request("tools/list", nil); x.Error == nil || !strings.Contains(x.Error.Message, "offline") {
		t.Errorf("offline error: %+v", x.Error)
	}
	// it comes back with the same identity: the same address works again, no client action needed
	r.startDevice(false)
	deadline := time.Now().Add(8 * time.Second)
	for {
		x := c.request("tools/list", nil)
		if x.Error == nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("never reconnected: %+v", x.Error)
		}
		time.Sleep(200 * time.Millisecond)
	}
	if out, _ := c.tool("shell_exec", map[string]any{"command": "echo back"}); !strings.Contains(out, "back") {
		t.Fatal(out)
	}
}

func waitFile(t *testing.T, path string) int {
	t.Helper()
	for i := 0; i < 200; i++ {
		if b, err := os.ReadFile(path); err == nil {
			if pid, _ := strconv.Atoi(strings.TrimSpace(string(b))); pid > 0 {
				return pid
			}
		}
		time.Sleep(30 * time.Millisecond)
	}
	t.Fatalf("%s never appeared", path)
	return 0
}

func waitDead(t *testing.T, pid int, what string) {
	t.Helper()
	for i := 0; i < 150; i++ {
		if errors.Is(syscall.Kill(pid, 0), syscall.ESRCH) {
			return
		}
		time.Sleep(30 * time.Millisecond)
	}
	t.Fatalf("process %d survived %s", pid, what)
}

func TestRotateInvalidatesTheOldAddress(t *testing.T) {
	r := newSRig(t)
	old := r.info.E2EAddress
	newStdio(t, old).init()

	r.stopDevice()
	r.startDevice(true)
	if r.info.E2EAddress == old {
		t.Fatal("rotate kept the address")
	}
	newStdio(t, r.info.E2EAddress).init()
	if x := newStdio(t, old).request("initialize", map[string]any{}); x.Error == nil {
		t.Fatal("the rotated-away address still works")
	}
	// a plain restart (no rotate) keeps the address stable
	cur := r.info.E2EAddress
	r.stopDevice()
	r.startDevice(false)
	if r.info.E2EAddress != cur {
		t.Fatalf("address changed on a normal restart:\n%s\n%s", cur, r.info.E2EAddress)
	}
}

func TestCancellationAndDisconnectKillWorkOnTheDevice(t *testing.T) {
	r := newSRig(t)
	for _, how := range []string{"notifications/cancelled", "bridge exits"} {
		c := newStdio(t, r.info.E2EAddress)
		c.init()
		pidFile := filepath.Join(t.TempDir(), "pid")
		id, ch := c.begin("tools/call", map[string]any{"name": "shell_exec", "arguments": map[string]any{
			"command": fmt.Sprintf("echo $$ > %s; exec sleep 60", pidFile), "timeout_sec": 120}})
		pid := waitFile(t, pidFile)
		if how == "bridge exits" {
			c.close()
		} else {
			c.notify("notifications/cancelled", map[string]any{"requestId": id})
			select {
			case b := <-ch:
				if !strings.Contains(string(b), "cancelled by client") {
					t.Errorf("cancelled call answered with %s", b)
				}
			case <-time.After(5 * time.Second):
				t.Fatal("cancelled call never answered")
			}
		}
		waitDead(t, pid, how)
	}
}

func TestManyBridgesInParallel(t *testing.T) {
	r := newSRig(t)
	var wg sync.WaitGroup
	errs := make(chan error, 200)
	for b := 0; b < 4; b++ {
		c := newStdio(t, r.info.E2EAddress)
		c.init()
		for i := 0; i < 20; i++ {
			wg.Add(1)
			go func(b, i int) {
				defer wg.Done()
				tok := fmt.Sprintf("b%d-c%d", b, i)
				out, isErr := c.tool("shell_exec", map[string]any{"command": "sleep 0.0" + strconv.Itoa(i%4) + "; echo " + tok})
				if isErr || !strings.Contains(out, tok) {
					errs <- fmt.Errorf("bridge %d call %d: %q", b, i, out)
				}
			}(b, i)
		}
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Error(err)
	}
}

func TestHandshakeFloodIsThrottledAtTheRelay(t *testing.T) {
	r := newSRig(t)
	p, _ := secure.ParseToken(r.info.E2EAddress[strings.LastIndex(r.info.E2EAddress, "/")+1:])
	url := "ws://" + r.ts.Listener.Addr().String() + "/wms/client/" + p.Route()

	blocked := false
	for i := 0; i < 40 && !blocked; i++ {
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		c, resp, err := websocket.Dial(ctx, url, &websocket.DialOptions{Subprotocols: []string{"wms1"}})
		if err != nil {
			if resp != nil && resp.StatusCode == http.StatusTooManyRequests {
				blocked = true
			}
			cancel()
			continue
		}
		junk := make([]byte, 80) // someone who knows the route but not the pairing secret
		rand.Read(junk)
		c.Write(ctx, websocket.MessageBinary, junk)
		c.Read(ctx) // the device refuses; the relay closes
		c.CloseNow()
		cancel()
	}
	if !blocked {
		t.Fatal("40 failed handshakes from one address were never throttled")
	}
}

// The relay's identity and every address must survive a relay restart: if its
// key changed, every pinned device would refuse it and every address would die.
func TestSecureRelayRestartKeepsKeyAndAddress(t *testing.T) {
	data := filepath.Join(t.TempDir(), "relay.json")
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	start := func(ln net.Listener) (*relay.Server, *httptest.Server) {
		srv, err := relay.New(relay.Config{DataFile: data, EnrollKey: enrollKey, Logger: quiet})
		if err != nil {
			t.Fatal(err)
		}
		ts := httptest.NewUnstartedServer(srv.Handler())
		ts.Listener = ln
		ts.Start()
		return srv, ts
	}
	srv1, ts1 := start(ln)
	key1 := append([]byte(nil), srv1.PublicKey()...)

	reg := mcp.NewRegistry()
	env := tools.Register(reg, tools.Config{})
	defer env.Shutdown()
	ready := make(chan device.Info, 4)
	cl, _ := device.New(device.Options{Server: "wms://" + addr, RelayKey: key1, EnrollKey: enrollKey, Name: "phone",
		StatePath: filepath.Join(t.TempDir(), "s.json"), Handler: &mcp.Server{Name: "test-device", Tools: reg}, Log: quiet,
		OnReady: func(i device.Info) { ready <- i }})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go cl.Run(ctx)
	info := <-ready

	c := newStdio(t, info.E2EAddress)
	c.init()
	if out, _ := c.tool("shell_exec", map[string]any{"command": "echo one"}); !strings.Contains(out, "one") {
		t.Fatal(out)
	}

	srv1.Close() // the relay process dies…
	ts1.Close()
	var ln2 net.Listener
	for i := 0; i < 50 && ln2 == nil; i++ {
		if ln2, err = net.Listen("tcp", addr); err != nil {
			ln2 = nil
			time.Sleep(50 * time.Millisecond)
		}
	}
	if ln2 == nil {
		t.Fatalf("cannot re-listen on %s", addr)
	}
	srv2, ts2 := start(ln2) // …and comes back from its data file
	defer ts2.Close()
	defer srv2.Close()
	if !bytes.Equal(srv2.PublicKey(), key1) {
		t.Fatal("relay identity changed across a restart: every pinned device would now refuse it")
	}

	select {
	case again := <-ready:
		if again.E2EAddress != info.E2EAddress {
			t.Fatalf("address changed:\n%s\n%s", info.E2EAddress, again.E2EAddress)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("device did not reconnect")
	}
	// the very same bridge keeps working: it re-handshakes on its next request
	deadline := time.Now().Add(8 * time.Second)
	for {
		out, isErr := c.tool("shell_exec", map[string]any{"command": "echo two"})
		if !isErr && strings.Contains(out, "two") {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("bridge never recovered: %q", out)
		}
		time.Sleep(200 * time.Millisecond)
	}
}
