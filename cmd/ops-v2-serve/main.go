// Command ops-v2-serve is the SQL-linked operational serving binary. The
// separate ops-v2 command remains the pure validation/authoring CLI.
package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/signal"
	"syscall"

	"privacy-proxy/internal/operational/v2server"
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	os.Exit(run(ctx, os.Args[1:], os.Stderr))
}
func run(ctx context.Context, args []string, stderr io.Writer) int {
	fs := flag.NewFlagSet("ops-v2-serve", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	path := fs.String("config", "", "pinned operational runtime JSON")
	sum := fs.String("sha256", "", "expected sha256: digest")
	reloadDirectory := fs.String("reload-directory", "", "private deployment directory for SIGHUP activation")
	err := fs.Parse(args)
	if err == flag.ErrHelp {
		fmt.Fprintln(stderr, "ops-v2-serve --config FILE --sha256 sha256:HEX [--reload-directory DIR] (SQL-linked operational TLS server; no migrations)")
		return 0
	}
	if err != nil || fs.NArg() != 0 || *path == "" || *sum == "" {
		fmt.Fprintln(stderr, "ops-v2-serve requires --config FILE --sha256 sha256:HEX")
		return 2
	}
	var server *v2server.Server
	if *reloadDirectory == "" {
		config, err := v2server.ReadConfig(*path, *sum)
		if err != nil {
			fmt.Fprintln(stderr, "invalid pinned serving configuration")
			return 2
		}
		server, err = v2server.Open(ctx, config)
		if err != nil {
			fmt.Fprintln(stderr, err)
			return 1
		}
	} else {
		server, err = v2server.OpenReloadable(ctx, v2server.File{Path: *path, Digest: *sum}, *reloadDirectory)
	}
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	defer server.Close()
	if *reloadDirectory != "" {
		reloadContext, stopReload := context.WithCancel(ctx)
		signals := make(chan os.Signal, 1)
		signal.Notify(signals, syscall.SIGHUP)
		done := make(chan struct{})
		go runReloads(reloadContext, signals, server, done)
		defer func() {
			signal.Stop(signals)
			stopReload()
			<-done
		}()
	}
	if err = server.Serve(ctx); err != nil {
		fmt.Fprintln(stderr, "operational listener failed")
		return 1
	}
	return 0
}

func runReloads(ctx context.Context, signals <-chan os.Signal, server *v2server.Server, done chan<- struct{}) {
	defer close(done)
	for {
		select {
		case <-ctx.Done():
			return
		case <-signals:
			if err := server.Reload(ctx); err != nil && ctx.Err() == nil {
				slog.Error("policy activation failed", "error", err)
			}
		}
	}
}
