// Command linkchain is the linkchain server. This is the skeleton: it serves
// only GET /healthz.
package main

import (
	"context"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"syscall"

	"github.com/catalystcommunity/linkchain/internal/rpc"
)

const defaultListen = ":8080"

func main() {
	log := slog.New(slog.NewJSONHandler(os.Stdout, nil))
	ctx, stop := signalContext()
	defer stop()
	if err := run(ctx, os.Getenv, log); err != nil {
		log.Error("linkchain stopped", "err", err)
		os.Exit(1)
	}
}

// signalContext ends when the process gets SIGTERM or SIGINT.
func signalContext() (context.Context, context.CancelFunc) {
	return signal.NotifyContext(context.Background(), syscall.SIGTERM, os.Interrupt)
}

// listenAddr is LINKCHAIN_LISTEN, or :8080 when it is empty.
func listenAddr(getenv func(string) string) string {
	if a := getenv("LINKCHAIN_LISTEN"); a != "" {
		return a
	}
	return defaultListen
}

func run(ctx context.Context, getenv func(string) string, log *slog.Logger) error {
	l, err := net.Listen("tcp", listenAddr(getenv))
	if err != nil {
		return err
	}
	return serve(ctx, l, log)
}

// serve serves the linkchain routes on l until ctx ends. Then it drains open
// requests and returns.
func serve(ctx context.Context, l net.Listener, log *slog.Logger) error {
	log.Info("linkchain listening", "addr", l.Addr().String())
	err := rpc.Serve(ctx, l, newHandler())
	if err == nil {
		log.Info("linkchain stopped cleanly")
	}
	return err
}

// newHandler gives the HTTP routes of linkchain.
func newHandler() http.Handler {
	m := http.NewServeMux()
	m.HandleFunc("GET /healthz", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.Write([]byte("ok"))
	})
	return m
}
