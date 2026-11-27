// Package tools implements the device-side debugging tools exposed over MCP.
// Deliberately small: command execution, background processes and file
// transfer cover practically everything (logcat, dumpsys, pm, am, screencap,
// ip, tcpdump ... are all just commands). Written for Android (run as root
// through `su`) but works on any Linux host.
package tools

import (
	"fmt"
	"os"
	"strings"

	"github.com/ohno1007/wifi_mcp/internal/mcp"
)

// Config tunes the tool set.
type Config struct {
	ReadOnly  bool   // only expose read-only tools
	MaxOutput int    // max bytes of text a single tool returns (default 256 KiB)
	Shell     string // shell binary; auto-detected when empty
}

// Env is the shared state behind the tools.
type Env struct {
	cfg   Config
	shell string
	path  string
	procs *procMgr
}

// Register adds every tool to reg and returns the Env (call Shutdown on exit).
func Register(reg *mcp.Registry, cfg Config) *Env {
	if cfg.MaxOutput <= 0 {
		cfg.MaxOutput = 256 << 10
	}
	e := &Env{cfg: cfg, shell: cfg.Shell, procs: newProcMgr()}
	if e.shell == "" {
		e.shell = detectShell()
	}
	e.path = fixPath(os.Getenv("PATH"))
	reg.ReadOnly = cfg.ReadOnly

	reg.Add(e.execTools()...)
	reg.Add(e.procTools()...)
	reg.Add(e.fsTools()...)
	return e
}

// Shutdown kills background processes started through proc_start.
func (e *Env) Shutdown() { e.procs.killAll() }

func detectShell() string {
	for _, p := range []string{"/system/bin/sh", "/bin/sh", "/usr/bin/sh"} {
		if st, err := os.Stat(p); err == nil && !st.IsDir() {
			return p
		}
	}
	return "sh"
}

// fixPath guarantees Android's binary directories are reachable even when
// `su` hands us an empty or minimal PATH.
func fixPath(p string) string {
	if p == "" {
		p = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
	}
	if st, err := os.Stat("/system/bin"); err == nil && st.IsDir() {
		for _, d := range []string{"/system/bin", "/system/xbin", "/vendor/bin", "/apex/com.android.runtime/bin", "/data/local/tmp"} {
			if !strings.Contains(":"+p+":", ":"+d+":") {
				p += ":" + d
			}
		}
	}
	return p
}

// environ builds the environment for child processes.
func (e *Env) environ(extra map[string]string) []string {
	env := make([]string, 0, len(os.Environ())+len(extra)+1)
	for _, kv := range os.Environ() {
		if strings.HasPrefix(kv, "PATH=") {
			continue
		}
		if k, _, ok := strings.Cut(kv, "="); ok {
			if _, over := extra[k]; over {
				continue
			}
		}
		env = append(env, kv)
	}
	env = append(env, "PATH="+e.path)
	if extra != nil {
		if p, ok := extra["PATH"]; ok {
			env[len(env)-1] = "PATH=" + p
			delete(extra, "PATH")
		}
		for k, v := range extra {
			env = append(env, k+"="+v)
		}
	}
	return env
}

func clamp(v, def, lo, hi int) int {
	if v == 0 {
		v = def
	}
	return min(max(v, lo), hi)
}

func human(n int64) string {
	const u = "KMGT"
	if n < 1024 {
		return fmt.Sprintf("%dB", n)
	}
	f, i := float64(n)/1024, 0
	for f >= 1024 && i < len(u)-1 {
		f /= 1024
		i++
	}
	return fmt.Sprintf("%.1f%ciB", f, u[i])
}
