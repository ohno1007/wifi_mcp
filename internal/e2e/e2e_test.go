// Package e2e exercises the whole stack in-process: relay + device client +
// an HTTP MCP client, over real sockets.
package e2e

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/coder/websocket"

	"github.com/ohno1007/wifi_mcp/internal/device"
	"github.com/ohno1007/wifi_mcp/internal/mcp"
	"github.com/ohno1007/wifi_mcp/internal/relay"
	"github.com/ohno1007/wifi_mcp/internal/tools"
)

const enrollKey = "ek_test"

var quiet = slog.New(slog.NewTextHandler(io.Discard, nil))

type rig struct {
	t        *testing.T
	relay    *relay.Server
	ts       *httptest.Server
	state    string
	info     device.Info
	stopDev  context.CancelFunc
	devDone  chan error
	readonly bool
	env      *tools.Env
}

func newRig(t *testing.T, readonly bool) *rig { return newRigRec(t, readonly, nil) }

func newRigRec(t *testing.T, readonly bool, rec *recorder) *rig {
	t.Helper()
	srv, err := relay.New(relay.Config{AllowPlain: true, EnrollKey: enrollKey, Compression: websocket.CompressionContextTakeover, Logger: quiet})
	if err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewUnstartedServer(srv.Handler())
	if rec != nil {
		ts.Listener = recListener{ts.Listener, rec}
	}
	ts.Start()
	r := &rig{t: t, relay: srv, ts: ts, state: filepath.Join(t.TempDir(), "state.json"), readonly: readonly}
	t.Cleanup(func() { r.stopDevice(); r.ts.Close(); srv.Close() })
	r.startDevice(false)
	return r
}

func (r *rig) startDevice(rotate bool) {
	r.t.Helper()
	reg := mcp.NewRegistry()
	r.env = tools.Register(reg, tools.Config{ReadOnly: r.readonly, MaxOutput: 64 << 10})
	srv := &mcp.Server{Name: "test-device", Version: "t", Tools: reg}
	ready := make(chan device.Info, 4)
	cl, err := device.New(device.Options{AllowPlain: true,
		Server: r.ts.URL, EnrollKey: enrollKey, Name: "unit", StatePath: r.state, Rotate: rotate,
		Compression: websocket.CompressionContextTakeover, Handler: srv, Log: quiet,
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

func (r *rig) stopDevice() {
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

func (r *rig) waitOnline(want bool) {
	r.t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		resp, err := http.Get(r.ts.URL + "/healthz")
		if err == nil {
			var h struct {
				Online int `json:"devices_online"`
			}
			json.NewDecoder(resp.Body).Decode(&h)
			resp.Body.Close()
			if (h.Online > 0) == want {
				return
			}
		}
		time.Sleep(20 * time.Millisecond)
	}
	r.t.Fatalf("device online != %v", want)
}

type rpc struct {
	ID     json.RawMessage `json:"id"`
	Result json.RawMessage `json:"result"`
	Error  *struct {
		Code    int    `json:"code"`
		Message string `json:"message"`
	} `json:"error"`
}

func (r *rig) post(url, sid string, body string, hdr map[string]string) (*http.Response, []byte) {
	r.t.Helper()
	req, _ := http.NewRequest("POST", url, strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json, text/event-stream")
	if sid != "" {
		req.Header.Set("Mcp-Session-Id", sid)
	}
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		r.t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp, b
}

func (r *rig) initialize() (sid string) {
	r.t.Helper()
	resp, body := r.post(r.info.MCPURL, "", `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"t","version":"1"}}}`, nil)
	if resp.StatusCode != 200 {
		r.t.Fatalf("initialize: %d %s", resp.StatusCode, body)
	}
	sid = resp.Header.Get("Mcp-Session-Id")
	if sid == "" {
		r.t.Fatal("no Mcp-Session-Id")
	}
	var x rpc
	json.Unmarshal(body, &x)
	if !strings.Contains(string(x.Result), `"test-device"`) || !strings.Contains(string(x.Result), `"2025-06-18"`) {
		r.t.Fatalf("bad initialize result: %s", body)
	}
	if r2, _ := r.post(r.info.MCPURL, sid, `{"jsonrpc":"2.0","method":"notifications/initialized"}`, nil); r2.StatusCode != 202 {
		r.t.Fatalf("initialized notification: %d", r2.StatusCode)
	}
	return sid
}

// call invokes a tool and returns the first text block and isError.
func (r *rig) call(sid, name string, args map[string]any) (string, bool) {
	r.t.Helper()
	ab, _ := json.Marshal(args)
	_, body := r.post(r.info.MCPURL, sid, fmt.Sprintf(`{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":%q,"arguments":%s}}`, name, ab),
		map[string]string{"Accept": "application/json"})
	var x rpc
	if err := json.Unmarshal(body, &x); err != nil {
		r.t.Fatalf("bad response %q: %v", body, err)
	}
	if x.Error != nil {
		r.t.Fatalf("rpc error: %+v", x.Error)
	}
	var res mcp.Result
	json.Unmarshal(x.Result, &res)
	if len(res.Content) == 0 {
		r.t.Fatalf("no content: %s", body)
	}
	return res.Content[0].Text, res.IsError
}

func TestFullFlow(t *testing.T) {
	r := newRig(t, false)
	sid := r.initialize()

	// tools/list
	_, body := r.post(r.info.MCPURL, sid, `{"jsonrpc":"2.0","id":2,"method":"tools/list"}`, nil)
	for _, n := range []string{"shell_exec", "proc_start", "fs_write", "fs_read", "fs_list", "fs_stat", "fs_delete"} {
		if !strings.Contains(string(body), `"`+n+`"`) {
			t.Errorf("tools/list missing %s", n)
		}
	}

	// shell_exec
	out, isErr := r.call(sid, "shell_exec", map[string]any{"command": "echo hello; echo oops >&2; exit 3"})
	if isErr || !strings.Contains(out, "exit_code: 3") || !strings.Contains(out, "hello") || !strings.Contains(out, "oops") {
		t.Fatalf("shell_exec: %q", out)
	}

	// file push in two chunks + verification
	dir := t.TempDir()
	f := filepath.Join(dir, "sub", "blob.bin")
	r.call(sid, "fs_write", map[string]any{"path": f, "content": "aGVsbG8g", "encoding": "base64", "mkdirs": true, "mode": "0755"})
	r.call(sid, "fs_write", map[string]any{"path": f, "content": "d29ybGQ=", "encoding": "base64", "append": true})
	got, _ := os.ReadFile(f)
	if string(got) != "hello world" {
		t.Fatalf("pushed file = %q", got)
	}
	if st, _ := os.Stat(f); st.Mode().Perm() != 0o755 {
		t.Errorf("mode = %v", st.Mode())
	}
	out, _ = r.call(sid, "fs_stat", map[string]any{"path": f, "sha256": true})
	if !strings.Contains(out, "b94d27b9934d3e08a52e52d7da7dabfac484efe37a5380ee9088f7ace2efcde9") {
		t.Errorf("fs_stat sha256: %s", out)
	}
	out, _ = r.call(sid, "fs_read", map[string]any{"path": f, "offset": -5})
	if !strings.HasSuffix(out, "\nworld") {
		t.Errorf("fs_read tail: %q", out)
	}
	out, _ = r.call(sid, "fs_list", map[string]any{"path": dir, "recursive": true})
	if !strings.Contains(out, "blob.bin") {
		t.Errorf("fs_list: %q", out)
	}
	out, isErr = r.call(sid, "fs_delete", map[string]any{"path": "/"})
	if !isErr || !strings.Contains(out, "protected") {
		t.Errorf("fs_delete / should be refused: %q", out)
	}

	// background process: start, feed stdin, read incrementally, kill
	out, _ = r.call(sid, "proc_start", map[string]any{"command": "while read l; do echo got:$l; done"})
	if !strings.Contains(out, "id=p") {
		t.Fatalf("proc_start: %q", out)
	}
	id := strings.Fields(strings.TrimPrefix(out, "started "))[0][len("id="):]
	r.call(sid, "proc_write", map[string]any{"id": id, "data": "ping\n"})
	out, _ = r.call(sid, "proc_read", map[string]any{"id": id, "wait_ms": 3000})
	if !strings.Contains(out, "got:ping") || !strings.Contains(out, "running") {
		t.Errorf("proc_read: %q", out)
	}
	r.call(sid, "proc_kill", map[string]any{"id": id})

	// big output is gzip-compressed towards the AI client and truncated sanely
	resp, body := r.post(r.info.MCPURL, sid,
		`{"jsonrpc":"2.0","id":9,"method":"tools/call","params":{"name":"shell_exec","arguments":{"command":"head -c 500000 /dev/zero | tr '\\0' a"}}}`,
		map[string]string{"Accept-Encoding": "gzip", "Accept": "application/json"})
	if resp.Header.Get("Content-Encoding") != "gzip" {
		t.Fatalf("expected gzip, got %q", resp.Header.Get("Content-Encoding"))
	}
	zr, err := gzip.NewReader(bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	plain, _ := io.ReadAll(zr)
	if len(body)*20 > len(plain) || !strings.Contains(string(plain), "bytes truncated") {
		t.Errorf("gzip %d → %d bytes, truncated=%v", len(body), len(plain), strings.Contains(string(plain), "bytes truncated"))
	}

	// DELETE ends the session
	req, _ := http.NewRequest("DELETE", r.info.MCPURL, nil)
	req.Header.Set("Mcp-Session-Id", sid)
	dr, _ := http.DefaultClient.Do(req)
	if dr.StatusCode != 204 {
		t.Errorf("DELETE = %d", dr.StatusCode)
	}
	if rr, _ := r.post(r.info.MCPURL, sid, `{"jsonrpc":"2.0","id":3,"method":"ping"}`, nil); rr.StatusCode != 404 {
		t.Errorf("deleted session should 404, got %d", rr.StatusCode)
	}
}

func TestBatchAndErrors(t *testing.T) {
	r := newRig(t, false)
	sid := r.initialize()
	_, body := r.post(r.info.MCPURL, sid, `[{"jsonrpc":"2.0","id":"a","method":"ping"},{"jsonrpc":"2.0","id":"b","method":"nope"},{"jsonrpc":"2.0","method":"notifications/initialized"}]`, nil)
	var arr []rpc
	if err := json.Unmarshal(body, &arr); err != nil || len(arr) != 2 {
		t.Fatalf("batch response: %s (%v)", body, err)
	}
	if string(arr[0].ID) != `"a"` || arr[0].Error != nil || string(arr[1].ID) != `"b"` || arr[1].Error == nil || arr[1].Error.Code != -32601 {
		t.Errorf("batch contents: %s", body)
	}
	if resp, _ := r.post(r.info.MCPURL, "", `{"jsonrpc":"2.0","id":1,"method":"ping"}`, nil); resp.StatusCode != 400 {
		t.Errorf("missing session header → %d", resp.StatusCode)
	}
	if resp, _ := r.post(r.info.MCPURL, "deadbeef", `{"jsonrpc":"2.0","id":1,"method":"ping"}`, nil); resp.StatusCode != 404 {
		t.Errorf("unknown session → %d", resp.StatusCode)
	}
	if resp, _ := r.post(r.info.MCPURL, sid, `{not json`, nil); resp.StatusCode != 400 {
		t.Errorf("bad json → %d", resp.StatusCode)
	}
	bad := strings.Replace(r.info.MCPURL, "/mcp/", "/mcp/x", 1)
	if resp, _ := r.post(bad, sid, `{"jsonrpc":"2.0","id":1,"method":"ping"}`, nil); resp.StatusCode != 401 {
		t.Errorf("bad token → %d", resp.StatusCode)
	}
	// Bearer-token form on the bare /mcp path
	base := strings.TrimSuffix(r.info.MCPURL, r.info.MCPURL[strings.LastIndex(r.info.MCPURL, "/mcp/")+4:])
	tok := r.info.MCPURL[strings.LastIndex(r.info.MCPURL, "/")+1:]
	if resp, _ := r.post(base, sid, `{"jsonrpc":"2.0","id":1,"method":"ping"}`, map[string]string{"Authorization": "Bearer " + tok}); resp.StatusCode != 200 {
		t.Errorf("bearer auth → %d (url %s)", resp.StatusCode, base)
	}
}

func TestCancelKillsProcessGroup(t *testing.T) {
	r := newRig(t, false)
	sid := r.initialize()
	pidFile := filepath.Join(t.TempDir(), "pid")
	cmd := fmt.Sprintf("sh -c 'echo $$ > %s; exec sleep 60' & wait", pidFile)
	body := fmt.Sprintf(`{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"shell_exec","arguments":{"command":%q,"timeout_sec":120}}}`, cmd)

	ctx, cancel := context.WithCancel(context.Background())
	req, _ := http.NewRequestWithContext(ctx, "POST", r.info.MCPURL, strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	req.Header.Set("Mcp-Session-Id", sid)
	errc := make(chan error, 1)
	go func() { _, err := http.DefaultClient.Do(req); errc <- err }()

	var pid int
	for i := 0; i < 100 && pid == 0; i++ {
		if b, err := os.ReadFile(pidFile); err == nil {
			pid, _ = strconv.Atoi(strings.TrimSpace(string(b)))
		}
		time.Sleep(30 * time.Millisecond)
	}
	if pid == 0 {
		t.Fatal("command never started")
	}
	cancel() // the AI client hangs up
	if err := <-errc; !errors.Is(err, context.Canceled) {
		t.Fatalf("client err = %v", err)
	}
	for i := 0; i < 100; i++ {
		if err := syscall.Kill(pid, 0); errors.Is(err, syscall.ESRCH) {
			return
		}
		time.Sleep(30 * time.Millisecond)
	}
	t.Fatalf("process %d survived the client disconnect", pid)
}

func readSSE(sc *bufio.Scanner) (event, data string) {
	for sc.Scan() {
		line := sc.Text()
		switch {
		case line == "":
			if event != "" || data != "" {
				return
			}
		case strings.HasPrefix(line, "event: "):
			event = line[7:]
		case strings.HasPrefix(line, "data: "):
			data += line[6:]
		}
	}
	return
}

func TestToolCallOverSSE(t *testing.T) {
	r := newRig(t, false)
	sid := r.initialize()
	resp, body := r.post(r.info.MCPURL, sid,
		`{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"shell_exec","arguments":{"command":"echo streamed"}}}`, nil)
	if ct := resp.Header.Get("Content-Type"); !strings.HasPrefix(ct, "text/event-stream") {
		t.Fatalf("content-type %q", ct)
	}
	sc := bufio.NewScanner(bytes.NewReader(body))
	ev, data := readSSE(sc)
	if ev != "message" || !strings.Contains(data, "streamed") {
		t.Fatalf("event=%q data=%q", ev, data)
	}
}

func TestLegacySSE(t *testing.T) {
	r := newRig(t, false)
	resp, err := http.Get(r.info.SSEURL)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	sc := bufio.NewScanner(resp.Body)
	ev, endpoint := readSSE(sc)
	if ev != "endpoint" || !strings.Contains(endpoint, "sessionId=") {
		t.Fatalf("endpoint event: %q %q", ev, endpoint)
	}
	pr, err := http.Post(r.ts.URL+endpoint, "application/json", strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2024-11-05"}}`))
	if err != nil || pr.StatusCode != 202 {
		t.Fatalf("POST /messages: %v %v", pr, err)
	}
	ev, data := readSSE(sc)
	if ev != "message" || !strings.Contains(data, `"protocolVersion":"2024-11-05"`) {
		t.Fatalf("message event: %q %q", ev, data)
	}
	http.Post(r.ts.URL+endpoint, "application/json", strings.NewReader(`{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"shell_exec","arguments":{"command":"echo legacy-ok"}}}`))
	_, data = readSSE(sc)
	if !strings.Contains(data, "legacy-ok") {
		t.Fatalf("tool result over legacy SSE: %q", data)
	}
}

func TestReadOnlyMode(t *testing.T) {
	r := newRig(t, true)
	sid := r.initialize()
	_, body := r.post(r.info.MCPURL, sid, `{"jsonrpc":"2.0","id":2,"method":"tools/list"}`, nil)
	if strings.Contains(string(body), "shell_exec") || strings.Contains(string(body), "fs_write") || !strings.Contains(string(body), "fs_read") {
		t.Fatalf("readonly tool list wrong: %s", body)
	}
	_, body = r.post(r.info.MCPURL, sid, `{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"shell_exec","arguments":{"command":"id"}}}`, nil)
	if !strings.Contains(string(body), `"error"`) {
		t.Fatalf("shell_exec must be refused in readonly mode: %s", body)
	}
}

func TestOfflineAndResumeAndRotate(t *testing.T) {
	r := newRig(t, false)
	first := r.info
	r.initialize()

	r.stopDevice()
	r.waitOnline(false)
	resp, _ := r.post(first.MCPURL, "", `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}`, nil)
	if resp.StatusCode != 503 {
		t.Fatalf("offline device → %d, want 503", resp.StatusCode)
	}

	// restart with the same state file: identical URL, token not re-issued
	r.startDevice(false)
	if r.info.MCPURL != first.MCPURL || r.info.Reissued || !r.info.Resumed {
		t.Fatalf("URL changed on resume: %+v vs %+v", r.info, first)
	}
	r.waitOnline(true)
	r.initialize()

	// rotate: new URL works, old one is dead
	r.stopDevice()
	r.waitOnline(false)
	r.startDevice(true)
	if r.info.MCPURL == first.MCPURL || !r.info.Reissued {
		t.Fatalf("rotate did not change the URL")
	}
	if resp, _ := r.post(first.MCPURL, "", `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}`, nil); resp.StatusCode != 401 {
		t.Errorf("old token → %d, want 401", resp.StatusCode)
	}
	r.initialize()
}

func TestBadEnrollKeyIsFatal(t *testing.T) {
	srv, _ := relay.New(relay.Config{AllowPlain: true, EnrollKey: enrollKey, Logger: quiet})
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()
	cl, _ := device.New(device.Options{AllowPlain: true, Server: ts.URL, EnrollKey: "wrong", StatePath: filepath.Join(t.TempDir(), "s.json"),
		Handler: &mcp.Server{Tools: mcp.NewRegistry()}, Log: quiet})
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	var fe *device.FatalError
	if err := cl.Run(ctx); !errors.As(err, &fe) || fe.Code != "bad_enroll_key" {
		t.Fatalf("Run = %v, want bad_enroll_key fatal error", err)
	}
}

func TestCompressionNegotiated(t *testing.T) {
	srv, _ := relay.New(relay.Config{AllowPlain: true, EnrollKey: enrollKey, Compression: websocket.CompressionContextTakeover, Logger: quiet})
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	c, resp, err := websocket.Dial(ctx, "ws"+strings.TrimPrefix(ts.URL, "http")+"/ws/device", &websocket.DialOptions{
		Subprotocols: []string{"wifimcp.v1"}, CompressionMode: websocket.CompressionContextTakeover})
	if err != nil {
		t.Fatal(err)
	}
	defer c.CloseNow()
	if ext := resp.Header.Get("Sec-WebSocket-Extensions"); !strings.Contains(ext, "permessage-deflate") {
		t.Fatalf("permessage-deflate not negotiated: %q", ext)
	}
	if c.Subprotocol() != "wifimcp.v1" {
		t.Fatalf("subprotocol %q", c.Subprotocol())
	}
}

func TestAdminListsDevices(t *testing.T) {
	r := newRig(t, false)
	req, _ := http.NewRequest("GET", r.ts.URL+"/admin/devices", nil)
	req.Header.Set("Authorization", "Bearer "+enrollKey)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != 200 || !strings.Contains(string(b), `"online":true`) || !strings.Contains(string(b), `"unit"`) {
		t.Fatalf("admin: %d %s", resp.StatusCode, b)
	}
	if strings.Contains(string(b), r.info.MCPURL[strings.LastIndex(r.info.MCPURL, "/")+1:]) {
		t.Fatal("admin listing leaks the MCP token")
	}
	req.Header.Set("Authorization", "Bearer nope")
	if resp, _ := http.DefaultClient.Do(req); resp.StatusCode != 401 {
		t.Errorf("admin with bad key → %d", resp.StatusCode)
	}
}

// countingListener counts the bytes crossing every accepted connection.
type countingListener struct {
	net.Listener
	n *atomic.Int64
}

func (l countingListener) Accept() (net.Conn, error) {
	c, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}
	return countingConn{c, l.n}, nil
}

type countingConn struct {
	net.Conn
	n *atomic.Int64
}

func (c countingConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	c.n.Add(int64(n))
	return n, err
}
func (c countingConn) Write(p []byte) (int, error) {
	n, err := c.Conn.Write(p)
	c.n.Add(int64(n))
	return n, err
}

// wireBytes runs the same logcat-like workload and returns how many bytes the
// relay<->device link carried.
func wireBytes(t *testing.T, mode websocket.CompressionMode) int64 {
	srv, err := relay.New(relay.Config{AllowPlain: true, EnrollKey: enrollKey, Compression: mode, Logger: quiet})
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()
	var n atomic.Int64
	devTS := httptest.NewUnstartedServer(srv.Handler()) // device side: counted
	devTS.Listener = countingListener{devTS.Listener, &n}
	devTS.Start()
	defer devTS.Close()
	aiTS := httptest.NewServer(srv.Handler()) // AI side: not counted
	defer aiTS.Close()

	reg := mcp.NewRegistry()
	env := tools.Register(reg, tools.Config{MaxOutput: 64 << 10})
	defer env.Shutdown()
	ready := make(chan device.Info, 1)
	cl, _ := device.New(device.Options{AllowPlain: true, Server: devTS.URL, EnrollKey: enrollKey, StatePath: filepath.Join(t.TempDir(), "s.json"),
		Compression: mode, Handler: &mcp.Server{Name: "d", Tools: reg}, Log: quiet, OnReady: func(i device.Info) { ready <- i }})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go cl.Run(ctx)
	info := <-ready
	url := strings.Replace(info.MCPURL, devTS.URL, aiTS.URL, 1)

	post := func(sid, body string) (*http.Response, []byte) {
		req, _ := http.NewRequest("POST", url, strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Accept", "application/json")
		if sid != "" {
			req.Header.Set("Mcp-Session-Id", sid)
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		return resp, b
	}
	resp, _ := post("", `{"jsonrpc":"2.0","id":0,"method":"initialize","params":{}}`)
	sid := resp.Header.Get("Mcp-Session-Id")
	n.Store(0) // measure steady state only
	for i := 0; i < 30; i++ {
		// ~4 KB of repetitive, logcat-looking text per call
		cmd := fmt.Sprintf(`i=0; while [ $i -lt 40 ]; do echo "11-27 12:00:%02d.123  1234  1250 I ActivityManager: Start proc com.example.app%d for service {cmp=com.example/.Svc} pid=%d"; i=$((i+1)); done`, i%60, i, 4000+i)
		_, body := post(sid, fmt.Sprintf(`{"jsonrpc":"2.0","id":%d,"method":"tools/call","params":{"name":"shell_exec","arguments":{"command":%q}}}`, i+1, cmd))
		if !strings.Contains(string(body), "ActivityManager") {
			t.Fatalf("bad result: %s", body)
		}
	}
	return n.Load()
}

func TestCompressionSavesBytes(t *testing.T) {
	plain := wireBytes(t, websocket.CompressionDisabled)
	deflated := wireBytes(t, websocket.CompressionContextTakeover)
	t.Logf("device link, 30 logcat-style tool calls: uncompressed=%d B  permessage-deflate=%d B  (%.1f%% of original)",
		plain, deflated, 100*float64(deflated)/float64(plain))
	if deflated*2 > plain {
		t.Errorf("compression should at least halve repetitive log traffic: %d vs %d", deflated, plain)
	}
}

func TestSessionSurvivesDeviceReconnect(t *testing.T) {
	r := newRig(t, false)
	sid := r.initialize()
	if out, _ := r.call(sid, "shell_exec", map[string]any{"command": "echo before"}); !strings.Contains(out, "before") {
		t.Fatal(out)
	}
	r.stopDevice()
	r.waitOnline(false)
	r.startDevice(false) // same identity, same URL
	r.waitOnline(true)
	// the AI client keeps using its old Mcp-Session-Id; the device re-creates state lazily
	if out, _ := r.call(sid, "shell_exec", map[string]any{"command": "echo after"}); !strings.Contains(out, "after") {
		t.Fatalf("old session unusable after reconnect: %q", out)
	}
}

func TestInflightRequestFailsFastWhenDeviceDrops(t *testing.T) {
	r := newRig(t, false)
	sid := r.initialize()
	pidFile := filepath.Join(t.TempDir(), "pid")
	body := fmt.Sprintf(`{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"shell_exec","arguments":{"command":%q,"timeout_sec":120}}}`,
		fmt.Sprintf("echo $$ > %s; exec sleep 60", pidFile))
	type result struct {
		body []byte
		took time.Duration
	}
	done := make(chan result, 1)
	start := time.Now()
	go func() {
		req, _ := http.NewRequest("POST", r.info.MCPURL, strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Accept", "application/json")
		req.Header.Set("Mcp-Session-Id", sid)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			done <- result{[]byte(err.Error()), time.Since(start)}
			return
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		done <- result{b, time.Since(start)}
	}()
	for i := 0; i < 100; i++ {
		if _, err := os.Stat(pidFile); err == nil {
			break
		}
		time.Sleep(30 * time.Millisecond)
	}
	r.stopDevice() // the phone drops off the network mid-call
	select {
	case res := <-done:
		var x rpc
		if json.Unmarshal(res.body, &x) != nil || x.Error == nil || x.Error.Code != -32001 {
			t.Fatalf("want JSON-RPC error -32001, got %s", res.body)
		}
		if res.took > 5*time.Second {
			t.Errorf("took %s", res.took)
		}
	case <-time.After(8 * time.Second):
		t.Fatal("in-flight request hung after device dropped")
	}
}
