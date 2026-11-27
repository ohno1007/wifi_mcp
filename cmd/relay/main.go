// relay is the public server: it issues MCP token URLs to devices that dial in
// and forwards AI clients' MCP traffic to them over a compressed WebSocket.
package main

import (
	"context"
	"crypto/tls"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/coder/websocket"

	"github.com/ohno1007/wifi_mcp/internal/relay"
)

var version = "dev"

func envOr(k, def string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return def
}

func main() {
	var (
		listen   = flag.String("listen", envOr("RELAY_LISTEN", ":8080"), "listen address")
		public   = flag.String("public-url", envOr("RELAY_PUBLIC_URL", ""), "public base URL printed to devices, e.g. https://mcp.example.com (default: derived from requests)")
		data     = flag.String("data", envOr("RELAY_DATA", "relay-data.json"), "state file (device records + enroll key); empty = memory only")
		enroll   = flag.String("enroll-key", envOr("RELAY_ENROLL_KEY", ""), "secret devices must present to register (generated and saved if unset)")
		certFile = flag.String("tls-cert", "", "TLS certificate (omit to serve plain HTTP behind a TLS-terminating proxy)")
		keyFile  = flag.String("tls-key", "", "TLS private key")
		trust    = flag.Bool("trust-proxy", false, "trust X-Forwarded-For/Proto (set when behind nginx/Caddy/Cloudflare)")
		maxTTL   = flag.Duration("max-ttl", 0, "cap on MCP URL lifetime (0 = unlimited)")
		defTTL   = flag.Duration("default-ttl", 0, "MCP URL lifetime when the device asks for none (0 = unlimited)")
		compress = flag.String("ws-compression", "takeover", "device link compression: takeover | nocontext | off  (takeover ≈1.2 MiB RAM per device)")
		reqTO    = flag.Duration("request-timeout", 20*time.Minute, "max time for one MCP request")
		idle     = flag.Duration("session-idle", 30*time.Minute, "drop MCP sessions idle this long")
		maxSess  = flag.Int("max-sessions", 32, "max concurrent MCP sessions per device")
		verbose  = flag.Bool("v", false, "debug logging")
		ver      = flag.Bool("version", false, "print version")
	)
	flag.Parse()
	if *ver {
		fmt.Println("relay", version)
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
		fmt.Fprintf(os.Stderr, "relay: bad --ws-compression %q\n", *compress)
		os.Exit(2)
	}

	srv, err := relay.New(relay.Config{
		PublicURL: *public, DataFile: *data, EnrollKey: *enroll, TrustProxy: *trust,
		MaxTTL: *maxTTL, DefaultTTL: *defTTL, Compression: cm,
		RequestTimeout: *reqTO, SessionIdle: *idle, MaxSessions: *maxSess, Logger: log,
	})
	if err != nil {
		fmt.Fprintln(os.Stderr, "relay:", err)
		os.Exit(1)
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	go srv.Run(ctx)

	hs := &http.Server{
		Addr: *listen, Handler: srv.Handler(),
		ReadHeaderTimeout: 10 * time.Second, IdleTimeout: 2 * time.Minute,
		TLSConfig: &tls.Config{MinVersion: tls.VersionTLS12},
	}
	go func() {
		<-ctx.Done()
		sctx, c := context.WithTimeout(context.Background(), 5*time.Second)
		defer c()
		_ = hs.Shutdown(sctx)
	}()

	log.Info("relay listening", "addr", *listen, "tls", *certFile != "", "compression", *compress, "version", version)
	if *certFile != "" {
		err = hs.ListenAndServeTLS(*certFile, *keyFile)
	} else {
		log.Warn("serving plain HTTP: put a TLS terminator in front, MCP URLs carry secrets")
		err = hs.ListenAndServe()
	}
	if err != nil && !errors.Is(err, http.ErrServerClosed) {
		fmt.Fprintln(os.Stderr, "relay:", err)
		os.Exit(1)
	}
}
