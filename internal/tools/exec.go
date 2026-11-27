package tools

import (
	"context"
	"errors"
	"fmt"
	"os/exec"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/ohno1007/wifi_mcp/internal/mcp"
)

// headTail keeps the first head and last tail bytes written to it so a runaway
// command can neither exhaust memory nor hide its beginning and its end.
type headTail struct {
	mu               sync.Mutex
	head, tail       []byte
	headMax, tailMax int
	dropped          int64
}

func newHeadTail(max int) *headTail {
	return &headTail{headMax: max / 2, tailMax: max - max/2}
}

func (h *headTail) Write(p []byte) (int, error) {
	n := len(p)
	h.mu.Lock()
	defer h.mu.Unlock()
	if len(h.head) < h.headMax {
		k := min(h.headMax-len(h.head), len(p))
		h.head = append(h.head, p[:k]...)
		p = p[k:]
	}
	if len(p) > 0 {
		h.tail = append(h.tail, p...)
		if len(h.tail) > 2*h.tailMax {
			d := len(h.tail) - h.tailMax
			h.dropped += int64(d)
			h.tail = append(h.tail[:0], h.tail[d:]...)
		}
	}
	return n, nil
}

func (h *headTail) String() string {
	h.mu.Lock()
	defer h.mu.Unlock()
	tail, dropped := h.tail, h.dropped
	if len(tail) > h.tailMax {
		dropped += int64(len(tail) - h.tailMax)
		tail = tail[len(tail)-h.tailMax:]
	}
	s := string(h.head)
	if dropped > 0 {
		s += fmt.Sprintf("\n…[%d bytes truncated]…\n", dropped)
	}
	return strings.ToValidUTF8(s+string(tail), "�")
}

type execSpec struct {
	argv    []string
	dir     string
	env     []string
	stdin   string
	timeout time.Duration
}

type execResult struct {
	stdout, stderr string
	code           int
	timedOut       bool
	dur            time.Duration
}

// run executes spec in its own process group and kills the whole group on
// timeout or cancellation (so `sh -c "sleep 100 & wait"` really dies).
func (e *Env) run(ctx context.Context, s execSpec) (execResult, error) {
	var res execResult
	if s.timeout <= 0 {
		s.timeout = 60 * time.Second
	}
	cctx, cancel := context.WithTimeout(ctx, s.timeout)
	defer cancel()
	cmd := exec.CommandContext(cctx, s.argv[0], s.argv[1:]...)
	cmd.Dir = s.dir
	cmd.Env = s.env
	if cmd.Env == nil {
		cmd.Env = e.environ(nil)
	}
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.Cancel = func() error { return syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL) }
	cmd.WaitDelay = 3 * time.Second
	if s.stdin != "" {
		cmd.Stdin = strings.NewReader(s.stdin)
	}
	so, se := newHeadTail(e.cfg.MaxOutput), newHeadTail(e.cfg.MaxOutput/2)
	cmd.Stdout, cmd.Stderr = so, se

	start := time.Now()
	err := cmd.Run()
	res.dur = time.Since(start)
	res.stdout, res.stderr = so.String(), se.String()
	if cctx.Err() == context.DeadlineExceeded {
		res.timedOut = true
		res.code = -1
		return res, nil
	}
	if ctx.Err() != nil {
		return res, ctx.Err()
	}
	var ee *exec.ExitError
	switch {
	case err == nil:
	case errors.As(err, &ee):
		res.code = ee.ExitCode()
		if res.code < 0 { // killed by signal
			if ws, ok := ee.Sys().(syscall.WaitStatus); ok && ws.Signaled() {
				res.code = 128 + int(ws.Signal())
			}
		}
	default:
		return res, err
	}
	return res, nil
}

// output runs argv (no shell) and returns trimmed combined output.
func (e *Env) output(ctx context.Context, timeout time.Duration, argv ...string) (string, int, error) {
	r, err := e.run(ctx, execSpec{argv: argv, timeout: timeout})
	if err != nil {
		return "", -1, err
	}
	out := r.stdout
	if r.stderr != "" {
		if out != "" {
			out += "\n"
		}
		out += r.stderr
	}
	if r.timedOut {
		return out, -1, fmt.Errorf("%s timed out after %s", argv[0], timeout)
	}
	return strings.TrimRight(out, "\n"), r.code, nil
}

func (e *Env) execTools() []*mcp.Tool {
	type args struct {
		Command    string            `json:"command"`
		Cwd        string            `json:"cwd"`
		TimeoutSec int               `json:"timeout_sec"`
		Env        map[string]string `json:"env"`
		Stdin      string            `json:"stdin"`
	}
	return []*mcp.Tool{mcp.New("shell_exec",
		"Run a shell command on the device (as the user mcpd runs as — root on a rooted Android) and wait for it to finish. "+
			"Returns exit code, stdout and stderr. Use for anything not covered by a dedicated tool (getprop, dumpsys, pm, am, ip, iptables, ...). "+
			"For long-running or interactive processes use proc_start instead.",
		mcp.Obj(map[string]any{
			"command":     mcp.Str("Shell command line, interpreted by sh -c"),
			"cwd":         mcp.Str("Working directory (default: mcpd's cwd)"),
			"timeout_sec": mcp.Int("Kill the whole process group after this many seconds (default 60, max 3600)"),
			"env":         mcp.StrMap("Extra environment variables"),
			"stdin":       mcp.Str("Text fed to the command's stdin (default: empty)"),
		}, "command"),
		func(ctx context.Context, a args) (*mcp.Result, error) {
			if strings.TrimSpace(a.Command) == "" {
				return nil, errors.New("command is empty")
			}
			t := time.Duration(clamp(a.TimeoutSec, 60, 1, 3600)) * time.Second
			r, err := e.run(ctx, execSpec{
				argv: []string{e.shell, "-c", a.Command}, dir: a.Cwd,
				env: e.environ(a.Env), stdin: a.Stdin, timeout: t,
			})
			if err != nil {
				return nil, err
			}
			var b strings.Builder
			fmt.Fprintf(&b, "exit_code: %d\nduration_ms: %d\n", r.code, r.dur.Milliseconds())
			if r.timedOut {
				fmt.Fprintf(&b, "TIMED OUT after %s (process group killed)\n", t)
			}
			if r.stdout != "" {
				b.WriteString("--- stdout ---\n" + r.stdout)
				if !strings.HasSuffix(r.stdout, "\n") {
					b.WriteByte('\n')
				}
			}
			if r.stderr != "" {
				b.WriteString("--- stderr ---\n" + r.stderr)
				if !strings.HasSuffix(r.stderr, "\n") {
					b.WriteByte('\n')
				}
			}
			res := mcp.Text(b.String())
			res.IsError = r.timedOut
			return res, nil
		}).Danger()}
}
