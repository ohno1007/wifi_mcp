// mcpd is the device-side program: an MCP server that runs ON the device
// (as root on a rooted Android), reaches out to the relay over WebSocket and
// prints the address remote AI clients use to debug this device.
package main

import (
	"context"
	"flag"
	"fmt"
	"log/slog"
	"os"
	"os/exec"
	"os/signal"
	"runtime"
	"strings"
	"syscall"
	"time"

	"github.com/coder/websocket"

	"github.com/ohno1007/wifi_mcp/internal/device"
	"github.com/ohno1007/wifi_mcp/internal/mcp"
	"github.com/ohno1007/wifi_mcp/internal/secure"
	"github.com/ohno1007/wifi_mcp/internal/tools"
)

var version = "dev"

func envOr(k, def string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return def
}

func prop(k string) string {
	b, err := exec.Command("getprop", k).Output()
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(b))
}

func main() {
	var (
		server   = flag.String("server", envOr("MCPD_SERVER", ""), "relay address: wms://host:port (WMS1 encryption), wmss://… or https://…  [env MCPD_SERVER]")
		relayKey = flag.String("relay-key", envOr("MCPD_RELAY_KEY", ""), "relay's public key, printed by the relay at startup: authenticates and encrypts the link  [env MCPD_RELAY_KEY]")
		enroll   = flag.String("enroll-key", envOr("MCPD_ENROLL_KEY", ""), "relay enroll key, needed on first run  [env MCPD_ENROLL_KEY]")
		name     = flag.String("name", "", "device name shown on the relay (default: model or hostname)")
		state    = flag.String("state", "", "state file keeping the device identity (default: /data/local/tmp/mcpd-state.json on Android)")
		ttl      = flag.Duration("ttl", 0, "requested lifetime of the plain-HTTP MCP URL, e.g. 24h (only relevant when the relay serves plain HTTP)")
		rotate   = flag.Bool("rotate", false, "issue brand-new addresses (invalidates the old E2E address and plain URL)")
		readonly = flag.Bool("readonly", false, "expose only read-only tools (no shell, no writes)")
		maxOut   = flag.Int("max-output", 256<<10, "max bytes of text returned by one tool call")
		dns      = flag.String("dns", "", "comma separated DNS servers to use first (Android has no resolv.conf)")
		caFile   = flag.String("ca-file", "", "extra PEM CA bundle to trust for the relay's TLS")
		compress = flag.String("compression", "takeover", "WebSocket compression of plain links: takeover | nocontext | off")
		noZ      = flag.Bool("no-compress", false, "never deflate before encrypting (slightly more traffic, no compression side channel)")
		plain    = flag.Bool("allow-plain", false, "permit an UNENCRYPTED link to the relay (no --relay-key, http/ws): only for trusted networks")
		stdio    = flag.Bool("stdio", false, "serve MCP on stdin/stdout instead of connecting to a relay (local testing)")
		show     = flag.Bool("show", false, "print the saved addresses and exit")
		verbose  = flag.Bool("v", false, "debug logging")
		ver      = flag.Bool("version", false, "print version")
	)
	flag.Parse()
	if *ver {
		fmt.Println("mcpd", version, runtime.GOOS+"/"+runtime.GOARCH)
		return
	}
	statePath := *state
	if statePath == "" {
		statePath = device.DefaultStatePath()
	}
	if *show {
		info, ok := device.LoadInfo(statePath)
		if !ok {
			fmt.Fprintln(os.Stderr, "no saved address in", statePath, "(run mcpd once to enroll)")
			os.Exit(1)
		}
		printBanner(info, "", *readonly)
		return
	}

	lvl := slog.LevelInfo
	if *verbose {
		lvl = slog.LevelDebug
	}
	log := slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: lvl}))

	var cm websocket.CompressionMode
	switch *compress {
	case "takeover":
		cm = websocket.CompressionContextTakeover
	case "nocontext":
		cm = websocket.CompressionNoContextTakeover
	case "off":
		cm = websocket.CompressionDisabled
	default:
		fatal("bad --compression %q", *compress)
	}
	var rk []byte
	if *relayKey != "" {
		var err error
		if rk, err = secure.DecodeKey(*relayKey); err != nil {
			fatal("bad --relay-key: %v", err)
		}
	}

	if servers := device.FixNetwork(splitList(*dns)); servers != nil {
		log.Info("using built-in DNS resolver", "servers", servers)
	}

	model := prop("ro.product.model")
	host, _ := os.Hostname()
	devName := *name
	if devName == "" {
		if devName = model; devName == "" {
			devName = host
		}
	}
	meta := map[string]string{
		"os": runtime.GOOS, "arch": runtime.GOARCH, "uid": fmt.Sprint(os.Geteuid()),
		"host": host, "mcpd": version,
	}
	if model != "" {
		meta["model"] = model
		meta["android"] = prop("ro.build.version.release")
	}
	if os.Geteuid() != 0 {
		log.Warn("not running as root; many debugging tools will be limited. On Android start it with: su -c /data/local/tmp/mcpd ...")
	}

	reg := mcp.NewRegistry()
	env := tools.Register(reg, tools.Config{ReadOnly: *readonly, MaxOutput: *maxOut})
	defer env.Shutdown()
	srv := &mcp.Server{Name: "wifi-mcp-device", Version: version, Tools: reg, Instructions: func() string {
		return instructions(devName, meta, *readonly)
	}}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	if *stdio {
		if err := srv.ServeStdio(ctx, os.Stdin, os.Stdout); err != nil {
			fatal("stdio: %v", err)
		}
		return
	}

	cl, err := device.New(device.Options{
		Server: *server, EnrollKey: *enroll, Name: devName, StatePath: statePath, TTL: *ttl, Rotate: *rotate,
		RelayKey: rk, AllowPlain: *plain, NoCompress: *noZ,
		Compression: cm, CAFile: *caFile, Meta: meta, Handler: srv, Log: log,
		OnReady: func(i device.Info) { printBanner(i, devName, *readonly) },
	})
	if err != nil {
		fatal("%v", err)
	}
	if err := cl.Run(ctx); err != nil {
		env.Shutdown()
		fatal("%v", err)
	}
	log.Info("bye")
}

func printBanner(i device.Info, name string, readonly bool) {
	mode := "FULL ACCESS (shell + files)"
	if readonly {
		mode = "read-only"
	}
	fmt.Println()
	fmt.Println("==================== wifi-mcp device online ====================")
	if name != "" {
		fmt.Printf(" device : %s (id %s, uid=%d)\n", name, i.DeviceID, os.Geteuid())
	}
	fmt.Printf(" mode   : %s\n", mode)
	switch {
	case i.RelayFP != "":
		fmt.Printf(" link   : WMS1 encrypted, relay key %s\n", i.RelayFP)
	case name != "":
		fmt.Println(" link   : NOT encrypted by WMS1 (TLS or a trusted network only)")
	}
	if i.E2EAddress != "" {
		fmt.Println()
		fmt.Println(" End-to-end encrypted address (use with mcpc on the AI machine):")
		fmt.Printf("   %s\n", i.E2EAddress)
		fmt.Printf("   claude mcp add my-device -- mcpc %s\n", i.E2EAddress)
	}
	if i.MCPURL != "" {
		fmt.Println()
		fmt.Println(" Plain HTTP endpoints (visible to the relay and to anyone on the path unless the relay is behind HTTPS):")
		fmt.Printf("   MCP URL: %s\n   SSE URL: %s\n", i.MCPURL, i.SSEURL)
	}
	if !i.Expires.IsZero() {
		fmt.Printf("\n plain URL expires: %s\n", i.Expires.Format(time.RFC3339))
	}
	fmt.Println("\n Anyone holding an address can control this device. Do not share it.")
	fmt.Println("================================================================")
	fmt.Println()
}

func instructions(name string, meta map[string]string, readonly bool) string {
	var b strings.Builder
	fmt.Fprintf(&b, "You are connected to the debugging MCP server running ON the device %q (%s/%s, uid=%s", name, meta["os"], meta["arch"], meta["uid"])
	if m := meta["model"]; m != "" {
		fmt.Fprintf(&b, ", Android %s %s", meta["android"], m)
	}
	b.WriteString("). Every tool executes locally on that device")
	if meta["uid"] == "0" {
		b.WriteString(" as root")
	}
	b.WriteString(".\n")
	if readonly {
		b.WriteString("The server is in read-only mode: only inspection tools are available.\n")
		return b.String()
	}
	b.WriteString("- shell_exec: run any command and get exit code/stdout/stderr (logcat -d, dumpsys, getprop, pm, am, cmd, ip, screencap, ...).\n" +
		"- proc_start/proc_read/proc_write/proc_kill: long-running or interactive commands.\n" +
		"- fs_write (utf8 or base64; use append=true to push big files in chunks) / fs_read / fs_list / fs_stat(sha256) / fs_delete: file transfer.\n" +
		"Prefer small, targeted commands; outputs are truncated to keep responses small.\n")
	return b.String()
}

func splitList(s string) []string {
	var out []string
	for _, p := range strings.Split(s, ",") {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}

func fatal(format string, a ...any) {
	fmt.Fprintf(os.Stderr, "mcpd: "+format+"\n", a...)
	os.Exit(1)
}
