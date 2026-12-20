// Command pve-agent is an MCP server (Streamable HTTP) that lets an AI agent
// operate Proxmox VE guests: through the Proxmox API for guest-level
// operations and over SSH (as the agent user) for work inside guests.
package main

import (
	"context"
	"flag"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"syscall"

	"github.com/yh2237/pve-agent/internal/config"
	"github.com/yh2237/pve-agent/internal/server"
)

var version = "dev"

func main() {
	cfgPath := flag.String("config", "config.json", "path to the config file (JSON; holds no secrets)")
	check := flag.Bool("check", false, "load and validate the config, then exit")
	showVersion := flag.Bool("version", false, "print the version and exit")
	flag.Parse()

	if *showVersion {
		fmt.Println(version)
		return
	}
	log := slog.New(slog.NewJSONHandler(os.Stderr, nil))

	cfg, err := config.Load(*cfgPath)
	if err != nil {
		log.Error("config", "error", err)
		os.Exit(2)
	}
	for _, w := range cfg.Warnings {
		log.Warn(w)
	}
	srv, err := server.New(cfg, version, log, nil)
	if err != nil {
		log.Error("startup", "error", err)
		os.Exit(1)
	}
	if *check {
		fmt.Println("config OK")
		return
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := srv.Run(ctx); err != nil {
		log.Error("server", "error", err)
		os.Exit(1)
	}
}
