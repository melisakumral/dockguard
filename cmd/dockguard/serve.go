package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/signal"
	"syscall"

	"github.com/melisakumral/dockguard/internal/logging"
	"github.com/melisakumral/dockguard/internal/scan"
	"github.com/melisakumral/dockguard/internal/server"
)

func init() {
	register(command{
		name:    "serve",
		usage:   "serve [flags] path...",
		summary: "open the dashboard on 127.0.0.1 with live reload",
		run:     runServe,
	})
}

// serveCtx lets tests stop the server; it is a signal context otherwise.
var serveCtx = func() (context.Context, context.CancelFunc) {
	return signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
}

// serveListening is called with the listener address once serving starts.
var serveListening = func(string) {}

func runServe(args []string, stdout, stderr io.Writer) error {
	fs := newFlagSet("serve", stderr)
	addr := fs.String("addr", "127.0.0.1:7979", "listen address")
	token := fs.String("token", os.Getenv("DOCKGUARD_TOKEN"), "access token (default: $DOCKGUARD_TOKEN, else random and printed at start)")
	allowRemote := fs.Bool("allow-remote", false, "allow listening on a non-loopback address")
	kindFlag := fs.String("type", "auto", "file type: auto, dockerfile or compose")
	disable := fs.String("disable", "", "comma-separated rule IDs or names to skip")
	level := fs.String("log-level", "info", "log level: debug, info, warn, error")
	asJSON := fs.Bool("log-json", false, "write logs as JSON")
	pos, err := parseArgs(fs, args)
	if err != nil {
		return err
	}
	if len(pos) == 0 {
		return errors.New("name at least one Dockerfile, compose file or directory to watch")
	}
	kind, err := scan.ParseKind(*kindFlag)
	if err != nil {
		return err
	}
	opts, err := ruleOptions(*disable)
	if err != nil {
		return err
	}
	paths, err := scan.Expand(pos)
	if err != nil {
		return err
	}
	log, err := logging.New(stderr, *level, *asJSON)
	if err != nil {
		return err
	}
	srv, err := server.New(server.Config{
		Addr:        *addr,
		Token:       *token,
		AllowRemote: *allowRemote,
		Paths:       paths,
		Kind:        kind,
		Rules:       opts,
		Logger:      log,
	})
	if err != nil {
		return err
	}
	ln, err := net.Listen("tcp", *addr)
	if err != nil {
		return err
	}
	url := fmt.Sprintf("http://%s/?token=%s#/overview", ln.Addr(), srv.Token())
	_, _ = fmt.Fprintf(stdout, "dockguard dashboard: %s\n", url)
	log.Info("serving", "addr", ln.Addr().String(), "files", len(paths))
	serveListening(ln.Addr().String())
	ctx, stop := serveCtx()
	defer stop()
	return srv.Serve(ctx, ln)
}
