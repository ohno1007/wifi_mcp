package tools

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ohno1007/wifi_mcp/internal/mcp"
)

func newEnv(t *testing.T, max int) (*Env, func(name string, args map[string]any) (string, bool)) {
	t.Helper()
	reg := mcp.NewRegistry()
	e := Register(reg, Config{MaxOutput: max})
	t.Cleanup(e.Shutdown)
	return e, func(name string, args map[string]any) (string, bool) {
		t.Helper()
		tool, ok := reg.Get(name)
		if !ok {
			t.Fatalf("no tool %s", name)
		}
		raw, _ := json.Marshal(args)
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()
		res, err := tool.Handler(ctx, raw)
		if err != nil {
			return err.Error(), true
		}
		return res.Content[0].Text, res.IsError
	}
}

func TestShellTimeoutKillsWholeGroup(t *testing.T) {
	_, call := newEnv(t, 4096)
	marker := filepath.Join(t.TempDir(), "survived")
	start := time.Now()
	out, isErr := call("shell_exec", map[string]any{
		"command":     "(sleep 2; touch " + marker + ") & sleep 30",
		"timeout_sec": 1,
	})
	if !isErr || !strings.Contains(out, "TIMED OUT") {
		t.Fatalf("want timeout, got %q", out)
	}
	if d := time.Since(start); d > 4*time.Second {
		t.Fatalf("timeout took %s", d)
	}
	time.Sleep(2500 * time.Millisecond)
	if _, err := os.Stat(marker); err == nil {
		t.Fatal("background child outlived the timeout: process group was not killed")
	}
}

func TestShellOutputIsBoundedHeadAndTail(t *testing.T) {
	_, call := newEnv(t, 2000)
	out, _ := call("shell_exec", map[string]any{"command": "echo START; head -c 3000000 /dev/zero | tr '\\0' x; echo END"})
	if len(out) > 6000 {
		t.Fatalf("output not bounded: %d bytes", len(out))
	}
	if !strings.Contains(out, "START") || !strings.Contains(out, "END") || !strings.Contains(out, "bytes truncated") {
		t.Fatalf("head/tail/marker missing: %.200q … %.100q", out, out[len(out)-100:])
	}
}

func TestShellStdinCwdEnv(t *testing.T) {
	_, call := newEnv(t, 4096)
	dir := t.TempDir()
	out, _ := call("shell_exec", map[string]any{"command": "cat; pwd; echo $FOO", "stdin": "from-stdin\n", "cwd": dir, "env": map[string]string{"FOO": "bar"}})
	if !strings.Contains(out, "from-stdin") || !strings.Contains(out, dir) || !strings.Contains(out, "bar") {
		t.Fatalf("got %q", out)
	}
	if out, isErr := call("shell_exec", map[string]any{"command": "   "}); !isErr {
		t.Fatalf("blank command accepted: %q", out)
	}
	// without stdin the command must see EOF, not hang waiting on our terminal
	if out, _ := call("shell_exec", map[string]any{"command": "cat; echo done"}); !strings.Contains(out, "done") {
		t.Fatalf("cat hung or failed: %q", out)
	}
}

func TestFSReadWriteEdgeCases(t *testing.T) {
	_, call := newEnv(t, 4096)
	dir := t.TempDir()
	bin := filepath.Join(dir, "bin")
	os.WriteFile(bin, []byte{0xff, 0xfe, 0x00, 0x01}, 0o644)
	if out, _ := call("fs_read", map[string]any{"path": bin}); !strings.Contains(out, "encoding=base64") || !strings.HasSuffix(out, "//4AAQ==") {
		t.Errorf("binary file should come back as base64: %q", out)
	}
	// a multi-byte rune cut by `length` must not flip the file to base64
	txt := filepath.Join(dir, "t.txt")
	os.WriteFile(txt, []byte("héllo wörld"), 0o644)
	if out, _ := call("fs_read", map[string]any{"path": txt, "length": 2}); !strings.Contains(out, "encoding=utf8") {
		t.Errorf("cut rune should still be utf8: %q", out)
	}
	if out, _ := call("fs_read", map[string]any{"path": txt, "offset": 1000}); !strings.Contains(out, "read=0") || !strings.Contains(out, "eof=true") {
		t.Errorf("offset past EOF: %q", out)
	}
	if out, _ := call("fs_read", map[string]any{"path": "/proc/self/status"}); !strings.Contains(out, "Name:") {
		t.Errorf("/proc read (size 0 files): %q", out)
	}
	if _, isErr := call("fs_read", map[string]any{"path": dir}); !isErr {
		t.Error("reading a directory should fail")
	}
	if _, isErr := call("fs_write", map[string]any{"path": txt, "content": "x", "mode": "rwx"}); !isErr {
		t.Error("bad mode accepted")
	}
	if _, isErr := call("fs_write", map[string]any{"path": txt, "content": "!!!", "encoding": "base64"}); !isErr {
		t.Error("bad base64 accepted")
	}
	if _, isErr := call("fs_write", map[string]any{"path": filepath.Join(dir, "no", "parent"), "content": "x"}); !isErr {
		t.Error("missing parent without mkdirs should fail")
	}
	// chmod on an existing file is honoured
	call("fs_write", map[string]any{"path": txt, "content": "x", "mode": "0600"})
	if st, _ := os.Stat(txt); st.Mode().Perm() != 0o600 {
		t.Errorf("mode = %v", st.Mode())
	}
	for _, p := range []string{"/", "/system", "/data/", "//", "/data/../data"} {
		if out, isErr := call("fs_delete", map[string]any{"path": p, "recursive": true}); !isErr || !strings.Contains(out, "protected") {
			t.Errorf("fs_delete %q must be refused, got %q", p, out)
		}
	}
}

func TestProcLifecycle(t *testing.T) {
	_, call := newEnv(t, 4096)
	out, _ := call("proc_start", map[string]any{"command": "echo one; sleep 0.3; echo two; sleep 30"})
	id := strings.Fields(strings.TrimPrefix(out, "started "))[0][len("id="):]
	out, _ = call("proc_read", map[string]any{"id": id, "wait_ms": 2000})
	if !strings.Contains(out, "one") {
		t.Fatalf("first read: %q", out)
	}
	out, _ = call("proc_read", map[string]any{"id": id, "wait_ms": 3000})
	if !strings.Contains(out, "two") || strings.Contains(out, "one") {
		t.Fatalf("incremental read should only return new output: %q", out)
	}
	if out, _ = call("proc_read", map[string]any{"id": id, "since": 0}); !strings.Contains(out, "one") || !strings.Contains(out, "two") {
		t.Fatalf("since=0 should replay everything: %q", out)
	}
	call("proc_kill", map[string]any{"id": id})
	out, _ = call("proc_read", map[string]any{"id": id, "wait_ms": 3000})
	if !strings.Contains(out, "exited(") {
		t.Fatalf("killed process should report exit: %q", out)
	}
	call("proc_kill", map[string]any{"id": id}) // forgets it
	if _, isErr := call("proc_read", map[string]any{"id": id}); !isErr {
		t.Error("forgotten process still readable")
	}
	if _, isErr := call("proc_kill", map[string]any{"id": "p999"}); !isErr {
		t.Error("unknown id accepted")
	}
	if _, isErr := call("proc_kill", map[string]any{"id": id, "signal": "BOGUS"}); !isErr {
		t.Error("bogus signal accepted")
	}
}

func TestRingKeepsCursorsAcrossCompaction(t *testing.T) {
	var r ring
	chunk := []byte(strings.Repeat("a", 1000))
	var total int64
	for total < 5*procRingMax {
		r.write(chunk)
		total += int64(len(chunk))
	}
	if r.end() != total {
		t.Fatalf("end = %d, want %d", r.end(), total)
	}
	if len(r.buf) > 2*procRingMax+len(chunk) {
		t.Fatalf("ring grew unbounded: %d", len(r.buf))
	}
	data, next, dropped := r.read(0, 1<<30)
	if dropped != r.base || next != total || int64(len(data)) != total-r.base {
		t.Fatalf("dropped=%d base=%d next=%d len=%d", dropped, r.base, next, len(data))
	}
	if d, n, dr := r.read(total, 10); len(d) != 0 || n != total || dr != 0 {
		t.Fatalf("read at end: %d %d %d", len(d), n, dr)
	}
	if d, n, _ := r.read(total+500, 10); len(d) != 0 || n != total { // cursor from the future
		t.Fatalf("future cursor: %d %d", len(d), n)
	}
}

func TestReadOnlyRegistryHidesMutatingTools(t *testing.T) {
	reg := mcp.NewRegistry()
	e := Register(reg, Config{ReadOnly: true})
	defer e.Shutdown()
	for _, n := range []string{"shell_exec", "proc_start", "proc_write", "proc_kill", "fs_write", "fs_delete"} {
		if _, ok := reg.Get(n); ok {
			t.Errorf("%s reachable in read-only mode", n)
		}
	}
	for _, n := range []string{"proc_read", "proc_list", "fs_read", "fs_list", "fs_stat"} {
		if _, ok := reg.Get(n); !ok {
			t.Errorf("%s missing in read-only mode", n)
		}
	}
}
