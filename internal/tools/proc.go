package tools

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os/exec"
	"sort"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/ohno1007/wifi_mcp/internal/mcp"
)

const (
	procRingMax = 1 << 20
	procMax     = 32
)

// ring is an append-only byte log that only retains the newest bytes while
// keeping absolute offsets, so readers can resume from a cursor.
type ring struct {
	buf  []byte
	base int64 // absolute offset of buf[0]
}

func (r *ring) write(p []byte) {
	r.buf = append(r.buf, p...)
	if len(r.buf) > 2*procRingMax { // lazy compaction
		d := len(r.buf) - procRingMax
		r.buf = append(r.buf[:0], r.buf[d:]...)
		r.base += int64(d)
	}
}

func (r *ring) end() int64 { return r.base + int64(len(r.buf)) }

func (r *ring) read(since int64, max int) (data []byte, next, dropped int64) {
	if since < r.base {
		dropped = r.base - since
		since = r.base
	}
	if since > r.end() {
		since = r.end()
	}
	d := r.buf[since-r.base:]
	if len(d) > max {
		d = d[:max]
	}
	return append([]byte(nil), d...), since + int64(len(d)), dropped
}

type bgProc struct {
	id, command string
	started     time.Time
	cmd         *exec.Cmd
	stdin       io.WriteCloser

	mu       sync.Mutex
	out      ring
	readPos  int64
	changed  chan struct{} // closed & replaced on every change
	exited   bool
	exitCode int
	exitedAt time.Time
}

func (p *bgProc) Write(b []byte) (int, error) {
	p.mu.Lock()
	p.out.write(b)
	p.broadcast()
	p.mu.Unlock()
	return len(b), nil
}

func (p *bgProc) broadcast() { close(p.changed); p.changed = make(chan struct{}) }

type procMgr struct {
	mu    sync.Mutex
	procs map[string]*bgProc
	seq   int
}

func newProcMgr() *procMgr { return &procMgr{procs: map[string]*bgProc{}} }

func (m *procMgr) reap() { // callers hold m.mu
	for id, p := range m.procs {
		p.mu.Lock()
		old := p.exited && time.Since(p.exitedAt) > 30*time.Minute
		p.mu.Unlock()
		if old {
			delete(m.procs, id)
		}
	}
}

func (m *procMgr) get(id string) (*bgProc, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	p := m.procs[id]
	if p == nil {
		return nil, fmt.Errorf("no such process %q (see proc_list)", id)
	}
	return p, nil
}

func (m *procMgr) killAll() {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, p := range m.procs {
		if p.cmd.Process != nil {
			_ = syscall.Kill(-p.cmd.Process.Pid, syscall.SIGKILL)
		}
	}
}

func (p *bgProc) status() string {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.exited {
		return fmt.Sprintf("exited(%d)", p.exitCode)
	}
	return "running"
}

func (e *Env) procTools() []*mcp.Tool {
	type startArgs struct {
		Command string            `json:"command"`
		Cwd     string            `json:"cwd"`
		Env     map[string]string `json:"env"`
	}
	type readArgs struct {
		ID       string `json:"id"`
		Since    *int64 `json:"since"`
		WaitMS   int    `json:"wait_ms"`
		MaxBytes int    `json:"max_bytes"`
	}
	type writeArgs struct {
		ID   string `json:"id"`
		Data string `json:"data"`
		EOF  bool   `json:"eof"`
	}
	type killArgs struct {
		ID     string `json:"id"`
		Signal string `json:"signal"`
	}
	m := e.procs

	start := mcp.New("proc_start",
		"Start a long-running background command (logcat -f, tcpdump, a server, a REPL...) and return its id immediately. "+
			"stdout+stderr are captured in a 1 MiB ring buffer; read them with proc_read, feed stdin with proc_write, stop with proc_kill. "+
			"Processes die when mcpd exits.",
		mcp.Obj(map[string]any{
			"command": mcp.Str("Shell command line"),
			"cwd":     mcp.Str("Working directory"),
			"env":     mcp.StrMap("Extra environment variables"),
		}, "command"),
		func(ctx context.Context, a startArgs) (*mcp.Result, error) {
			if strings.TrimSpace(a.Command) == "" {
				return nil, errors.New("command is empty")
			}
			m.mu.Lock()
			defer m.mu.Unlock()
			m.reap()
			if len(m.procs) >= procMax {
				return nil, fmt.Errorf("too many background processes (%d); proc_kill some", procMax)
			}
			p := &bgProc{command: a.Command, started: time.Now(), changed: make(chan struct{})}
			cmd := exec.Command(e.shell, "-c", a.Command)
			cmd.Dir, cmd.Env = a.Cwd, e.environ(a.Env)
			cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
			cmd.Stdout, cmd.Stderr = p, p
			in, err := cmd.StdinPipe()
			if err != nil {
				return nil, err
			}
			if err := cmd.Start(); err != nil {
				return nil, err
			}
			p.cmd, p.stdin = cmd, in
			m.seq++
			p.id = fmt.Sprintf("p%d", m.seq)
			m.procs[p.id] = p
			go func() {
				err := cmd.Wait()
				p.mu.Lock()
				p.exited, p.exitedAt = true, time.Now()
				p.exitCode = cmd.ProcessState.ExitCode()
				if err != nil && p.exitCode < 0 {
					p.exitCode = 137
				}
				p.broadcast()
				p.mu.Unlock()
			}()
			return mcp.Textf("started id=%s pid=%d", p.id, cmd.Process.Pid), nil
		}).Danger()

	read := mcp.New("proc_read",
		"Read output of a background process. Without `since`, returns only output not yet returned by a previous proc_read (tail -f style). "+
			"`next` in the header is the cursor to pass as `since` to re-read. Use wait_ms to block until new output or exit.",
		mcp.Obj(map[string]any{
			"id":        mcp.Str("Process id from proc_start"),
			"since":     mcp.Int("Absolute byte cursor to read from (optional)"),
			"wait_ms":   mcp.Int("Block up to this long (max 30000) for new output or exit"),
			"max_bytes": mcp.Int("Max bytes to return (default: max output)"),
		}, "id"),
		func(ctx context.Context, a readArgs) (*mcp.Result, error) {
			p, err := m.get(a.ID)
			if err != nil {
				return nil, err
			}
			max := clamp(a.MaxBytes, e.cfg.MaxOutput, 1, 4<<20)
			deadline := time.NewTimer(time.Duration(clamp(a.WaitMS, 0, 0, 30000)) * time.Millisecond)
			defer deadline.Stop()
			for {
				p.mu.Lock()
				pos := p.readPos
				if a.Since != nil {
					pos = *a.Since
				}
				if p.out.end() > pos || p.exited || a.WaitMS <= 0 {
					data, next, dropped := p.out.read(pos, max)
					if a.Since == nil {
						p.readPos = next
					}
					state := "running"
					if p.exited {
						state = fmt.Sprintf("exited(%d)", p.exitCode)
					}
					p.mu.Unlock()
					hdr := fmt.Sprintf("[proc %s %s next=%d", p.id, state, next)
					if dropped > 0 {
						hdr += fmt.Sprintf(" dropped=%d", dropped)
					}
					return mcp.Text(hdr + "]\n" + strings.ToValidUTF8(string(data), "�")), nil
				}
				ch := p.changed
				p.mu.Unlock()
				select {
				case <-ch:
				case <-deadline.C:
					a.WaitMS = 0
				case <-ctx.Done():
					return nil, ctx.Err()
				}
			}
		}).RO()

	write := mcp.New("proc_write", "Write text to a background process's stdin (include \\n yourself), optionally closing stdin afterwards.",
		mcp.Obj(map[string]any{
			"id":   mcp.Str("Process id"),
			"data": mcp.Str("Text to write"),
			"eof":  mcp.Bool("Close stdin after writing"),
		}, "id"),
		func(ctx context.Context, a writeArgs) (*mcp.Result, error) {
			p, err := m.get(a.ID)
			if err != nil {
				return nil, err
			}
			if a.Data != "" {
				if _, err := io.WriteString(p.stdin, a.Data); err != nil {
					return nil, err
				}
			}
			if a.EOF {
				_ = p.stdin.Close()
			}
			return mcp.Textf("wrote %d bytes", len(a.Data)), nil
		}).Danger()

	kill := mcp.New("proc_kill",
		"Signal a background process group (default SIGKILL). On an already exited process this just forgets it.",
		mcp.Obj(map[string]any{
			"id":     mcp.Str("Process id"),
			"signal": mcp.Enum("Signal", "KILL", "TERM", "INT", "HUP"),
		}, "id"),
		func(ctx context.Context, a killArgs) (*mcp.Result, error) {
			p, err := m.get(a.ID)
			if err != nil {
				return nil, err
			}
			name := strings.TrimPrefix(strings.ToUpper(a.Signal), "SIG")
			if name == "" {
				name = "KILL"
			}
			sigs := map[string]syscall.Signal{"KILL": syscall.SIGKILL, "TERM": syscall.SIGTERM, "INT": syscall.SIGINT, "HUP": syscall.SIGHUP}
			s, ok := sigs[name]
			if !ok {
				return nil, fmt.Errorf("unknown signal %q", a.Signal)
			}
			if st := p.status(); st != "running" {
				m.mu.Lock()
				delete(m.procs, p.id)
				m.mu.Unlock()
				return mcp.Textf("%s already %s; removed", p.id, st), nil
			}
			if err := syscall.Kill(-p.cmd.Process.Pid, s); err != nil {
				return nil, err
			}
			return mcp.Textf("sent SIG%s to %s", name, p.id), nil
		}).Danger()

	list := mcp.New("proc_list", "List background processes started with proc_start.", mcp.Obj(map[string]any{}),
		func(ctx context.Context, _ struct{}) (*mcp.Result, error) {
			m.mu.Lock()
			defer m.mu.Unlock()
			m.reap()
			ids := make([]string, 0, len(m.procs))
			for id := range m.procs {
				ids = append(ids, id)
			}
			sort.Slice(ids, func(i, j int) bool {
				return len(ids[i]) < len(ids[j]) || (len(ids[i]) == len(ids[j]) && ids[i] < ids[j])
			})
			if len(ids) == 0 {
				return mcp.Text("no background processes"), nil
			}
			var b strings.Builder
			for _, id := range ids {
				p := m.procs[id]
				p.mu.Lock()
				fmt.Fprintf(&b, "%s\t%s\tpid=%d\tbytes=%d\tstarted=%s\t%s\n", id, map[bool]string{true: fmt.Sprintf("exited(%d)", p.exitCode), false: "running"}[p.exited],
					p.cmd.Process.Pid, p.out.end(), p.started.Format(time.RFC3339), p.command)
				p.mu.Unlock()
			}
			return mcp.Text(b.String()), nil
		}).RO()

	return []*mcp.Tool{start, read, write, kill, list}
}
