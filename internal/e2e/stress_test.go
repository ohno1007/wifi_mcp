package e2e

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/coder/websocket"

	"github.com/ohno1007/wifi_mcp/internal/device"
	"github.com/ohno1007/wifi_mcp/internal/mcp"
	"github.com/ohno1007/wifi_mcp/internal/relay"
	"github.com/ohno1007/wifi_mcp/internal/tools"
)

// Push and pull 6 MiB through the whole stack in 1 MiB chunks and verify the hash.
func TestLargeFileRoundTrip(t *testing.T) {
	r := newRig(t, false)
	sid := r.initialize()
	data := make([]byte, 6<<20)
	rand.Read(data)
	want := fmt.Sprintf("%x", sha256.Sum256(data))
	dst := filepath.Join(t.TempDir(), "big.bin")

	const chunk = 1 << 20
	for off := 0; off < len(data); off += chunk {
		r.call(sid, "fs_write", map[string]any{
			"path": dst, "content": base64.StdEncoding.EncodeToString(data[off : off+chunk]),
			"encoding": "base64", "append": off > 0,
		})
	}
	if out, _ := r.call(sid, "fs_stat", map[string]any{"path": dst, "sha256": true}); !strings.Contains(out, want) {
		t.Fatalf("pushed file hash mismatch:\n%s\nwant %s", out, want)
	}
	var back []byte
	for off := 0; off < len(data); off += chunk {
		out, _ := r.call(sid, "fs_read", map[string]any{"path": dst, "offset": off, "length": chunk, "encoding": "base64"})
		_, b64, _ := strings.Cut(out, "]\n")
		part, err := base64.StdEncoding.DecodeString(b64)
		if err != nil {
			t.Fatalf("chunk at %d: %v", off, err)
		}
		back = append(back, part...)
	}
	if fmt.Sprintf("%x", sha256.Sum256(back)) != want {
		t.Fatal("pulled data differs from pushed data")
	}
}

// Many sessions × many parallel calls: every answer must reach the right caller.
func TestConcurrentSessionsRouteCorrectly(t *testing.T) {
	r := newRig(t, false)
	const sessions, perSession = 6, 25
	var wg sync.WaitGroup
	errs := make(chan error, sessions*perSession)
	for s := 0; s < sessions; s++ {
		sid := r.initialize()
		for i := 0; i < perSession; i++ {
			wg.Add(1)
			go func(s, i int) {
				defer wg.Done()
				token := fmt.Sprintf("tok-%d-%d", s, i)
				cmd := fmt.Sprintf("sleep 0.0%d; echo %s", i%5, token)
				ab, _ := json.Marshal(map[string]any{"command": cmd})
				_, body := r.post(r.info.MCPURL, sid,
					fmt.Sprintf(`{"jsonrpc":"2.0","id":%d,"method":"tools/call","params":{"name":"shell_exec","arguments":%s}}`, i, ab),
					map[string]string{"Accept": "application/json"})
				var x rpc
				if err := json.Unmarshal(body, &x); err != nil || string(x.ID) != fmt.Sprint(i) || !strings.Contains(string(x.Result), token) {
					errs <- fmt.Errorf("session %d call %d got %s", s, i, body)
				}
			}(s, i)
		}
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Error(err)
	}
}

func TestNoGoroutineLeakAfterShutdown(t *testing.T) {
	http.DefaultTransport.(*http.Transport).CloseIdleConnections()
	time.Sleep(200 * time.Millisecond)
	before := runtime.NumGoroutine()
	func() {
		r := newRig(t, false)
		sid := r.initialize()
		for i := 0; i < 20; i++ {
			r.call(sid, "shell_exec", map[string]any{"command": "true"})
		}
		r.call(sid, "proc_start", map[string]any{"command": "sleep 60"})
		r.stopDevice()
		r.ts.Close()
		r.relay.Close()
	}()
	http.DefaultTransport.(*http.Transport).CloseIdleConnections()
	var after int
	for i := 0; i < 50; i++ {
		after = runtime.NumGoroutine()
		if after <= before+2 {
			return
		}
		time.Sleep(100 * time.Millisecond)
	}
	buf := make([]byte, 1<<16)
	t.Fatalf("goroutines %d → %d after shutdown:\n%s", before, after, buf[:runtime.Stack(buf, true)])
}

// The relay process dies and comes back on the same address: the device must
// reconnect by itself and the very same MCP URL must keep working.
func TestRelayRestartKeepsURLs(t *testing.T) {
	data := filepath.Join(t.TempDir(), "relay.json")
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	startRelay := func(ln net.Listener) (*relay.Server, *httptest.Server) {
		srv, err := relay.New(relay.Config{AllowPlain: true, DataFile: data, EnrollKey: enrollKey, Compression: websocket.CompressionContextTakeover, Logger: quiet})
		if err != nil {
			t.Fatal(err)
		}
		ts := httptest.NewUnstartedServer(srv.Handler())
		ts.Listener = ln
		ts.Start()
		return srv, ts
	}
	srv1, ts1 := startRelay(ln)

	reg := mcp.NewRegistry()
	env := tools.Register(reg, tools.Config{})
	defer env.Shutdown()
	ready := make(chan device.Info, 4)
	cl, _ := device.New(device.Options{AllowPlain: true, Server: "http://" + addr, EnrollKey: enrollKey, StatePath: filepath.Join(t.TempDir(), "s.json"),
		Compression: websocket.CompressionContextTakeover, Handler: &mcp.Server{Name: "test-device", Tools: reg}, Log: quiet,
		OnReady: func(i device.Info) { ready <- i }})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go cl.Run(ctx)
	info := <-ready

	r := &rig{t: t, info: info}
	sid := r.initialize()
	if out, _ := r.call(sid, "shell_exec", map[string]any{"command": "echo one"}); !strings.Contains(out, "one") {
		t.Fatal(out)
	}

	srv1.Close() // kill the relay
	ts1.Close()
	var ln2 net.Listener
	for i := 0; i < 50; i++ {
		if ln2, err = net.Listen("tcp", addr); err == nil {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if ln2 == nil {
		t.Fatalf("cannot re-listen on %s: %v", addr, err)
	}
	srv2, ts2 := startRelay(ln2)
	defer ts2.Close()
	defer srv2.Close()

	select {
	case again := <-ready:
		if again.MCPURL != info.MCPURL || again.Reissued || !again.Resumed {
			t.Fatalf("URL/identity changed across relay restart: %+v vs %+v", again, info)
		}
	case <-time.After(8 * time.Second):
		t.Fatal("device did not reconnect to the restarted relay")
	}
	sid = r.initialize() // the old Mcp-Session-Id died with the old relay process, a fresh one must work
	if out, _ := r.call(sid, "shell_exec", map[string]any{"command": "echo two"}); !strings.Contains(out, "two") {
		t.Fatal(out)
	}
	if _, err := os.Stat(data); err != nil {
		t.Fatal("relay data file missing")
	}
}

// A burst far above the device's concurrency limit must queue, not fail.
func TestBurstBeyondConcurrencyLimitQueues(t *testing.T) {
	srv, _ := relay.New(relay.Config{AllowPlain: true, EnrollKey: enrollKey, Logger: quiet})
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()
	defer srv.Close()
	reg := mcp.NewRegistry()
	env := tools.Register(reg, tools.Config{})
	defer env.Shutdown()
	ready := make(chan device.Info, 1)
	cl, _ := device.New(device.Options{AllowPlain: true, Server: ts.URL, EnrollKey: enrollKey, StatePath: filepath.Join(t.TempDir(), "s.json"),
		MaxInflight: 4, Handler: &mcp.Server{Name: "test-device", Tools: reg}, Log: quiet, OnReady: func(i device.Info) { ready <- i }})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go cl.Run(ctx)
	r := &rig{t: t, info: <-ready}
	sid := r.initialize()

	var wg sync.WaitGroup
	var bad atomic.Int32
	start := time.Now()
	for i := 0; i < 40; i++ { // 40 calls of 100 ms through 4 slots ≈ 1 s, none may be refused
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			ab, _ := json.Marshal(map[string]any{"command": fmt.Sprintf("sleep 0.1; echo job-%d", i)})
			_, body := r.post(r.info.MCPURL, sid, fmt.Sprintf(`{"jsonrpc":"2.0","id":%d,"method":"tools/call","params":{"name":"shell_exec","arguments":%s}}`, i, ab),
				map[string]string{"Accept": "application/json"})
			if !strings.Contains(string(body), fmt.Sprintf("job-%d", i)) {
				bad.Add(1)
				t.Errorf("call %d: %s", i, body)
			}
		}(i)
	}
	wg.Wait()
	if bad.Load() == 0 && time.Since(start) < 800*time.Millisecond {
		t.Errorf("finished in %s: the concurrency limit was not applied", time.Since(start))
	}
}
