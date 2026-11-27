// mcpc is the AI-side bridge. Register it with any MCP client as a stdio
// server; it tunnels to your device through the relay with end-to-end
// encryption, so no HTTPS is needed anywhere.
//
//	claude mcp add my-phone -- mcpc wms://relay.example.com:8080/wms1_…
package main

import (
	"context"
	"flag"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"syscall"

	"github.com/ohno1007/wifi_mcp/internal/bridge"
)

var version = "dev"

func main() {
	var (
		noZ  = flag.Bool("no-compress", false, "never compress before encrypting")
		verb = flag.Bool("v", false, "debug logging (stderr)")
		ver  = flag.Bool("version", false, "print version")
	)
	flag.Usage = func() {
		fmt.Fprintf(os.Stderr, "usage: mcpc [flags] <wms://host[:port]/wms1_…>   (or set MCPC_ADDRESS)\n")
		flag.PrintDefaults()
	}
	flag.Parse()
	if *ver {
		fmt.Println("mcpc", version)
		return
	}
	addr := os.Getenv("MCPC_ADDRESS")
	if flag.NArg() == 1 {
		addr = flag.Arg(0)
	}
	if addr == "" {
		flag.Usage()
		os.Exit(2)
	}
	lvl := slog.LevelInfo
	if *verb {
		lvl = slog.LevelDebug
	}
	// stdout carries the MCP protocol: logs must go to stderr
	log := slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: lvl}))

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := bridge.Run(ctx, bridge.Options{Address: addr, NoCompress: *noZ, Version: version, Log: log}, os.Stdin, os.Stdout); err != nil {
		fmt.Fprintln(os.Stderr, "mcpc:", err)
		os.Exit(1)
	}
}
