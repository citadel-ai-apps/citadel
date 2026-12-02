// Command smtprelay is the platform's outbound mail relay (design §9.7). It runs
// as a platform container on the egress network; the logic is in
// internal/smtprelay.
//
// It reads relay.json (and the upstream password beside it) from one mounted
// directory, re-reads both on SIGHUP, and keeps the previous config if a new
// one does not load: a bad render must not turn into an open relay or a
// relay that refuses everyone. It logs JSON lines to stdout.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/signal"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/citadel-ai-apps/citadel/internal/smtprelay"
)

func main() {

	if err := run(); err != nil {

		fmt.Fprintln(os.Stderr, "smtprelay:", err)
		os.Exit(1)
	}
}

func run() error {

	dir := flag.String("config-dir", "/etc/citadel-smtp", "directory holding relay.json and upstream.secret")
	flag.Parse()

	log := slog.New(slog.NewJSONHandler(os.Stdout, nil))
	l, err := smtprelay.Load(*dir)
	if err != nil {

		return err
	}
	var loadedAt atomic.Int64
	loadedAt.Store(time.Now().Unix())

	srv := smtprelay.NewServer(l, smtprelay.NetSender{}, log)
	ln, err := net.Listen("tcp", l.Listen)
	if err != nil {

		return err
	}
	log.Info("listening", "addr", l.Listen, "tenants", len(l.Tenants), "sha256", l.SHA256)

	var mgr *http.Server
	if l.ManagerListen != "" {

		allow, _ := netip.ParseAddr(l.ManagerAllow)
		mgr = &http.Server{
			Addr:              l.ManagerListen,
			Handler:           smtprelay.NewManager(srv, allow, func() time.Time { return time.Unix(loadedAt.Load(), 0) }),
			ReadHeaderTimeout: 5 * time.Second,
		}
		go func() {

			if err := mgr.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {

				log.Error("manager", "err", err)
				os.Exit(1)
			}
		}()
	}

	sig := make(chan os.Signal, 4)
	signal.Notify(sig, syscall.SIGHUP, syscall.SIGTERM, syscall.SIGINT)
	go func() {

		for s := range sig {

			if s != syscall.SIGHUP {

				log.Info("stopping", "signal", s.String())
				if mgr != nil {

					ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
					_ = mgr.Shutdown(ctx)
					cancel()
				}
				_ = ln.Close()
				return
			}
			next, err := smtprelay.Load(*dir)
			if err != nil {

				log.Error("reload refused; keeping the previous config", "err", err)
				continue
			}
			if next.Listen != srv.Loaded().Listen || next.ManagerListen != srv.Loaded().ManagerListen {

				log.Warn("listen addresses changed; they take effect on restart")
			}
			srv.Reload(next)
			loadedAt.Store(time.Now().Unix())
			log.Info("reloaded", "tenants", len(next.Tenants), "sha256", next.SHA256)
		}
	}()

	return srv.Serve(ln)
}
