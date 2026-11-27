// Command allwebproxy is a self-hosted, encryption-in-transit web proxy.
package main

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"allwebproxy/internal/api"
	"allwebproxy/internal/config"
	"allwebproxy/internal/logx"
	"allwebproxy/internal/proxy"
	"allwebproxy/internal/session"
	"allwebproxy/internal/share"
	"allwebproxy/web"
)

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, "fatal:", err)
		os.Exit(1)
	}
}

func run() error {
	cfg, err := config.Load(os.Args[1:])
	if err != nil {
		return err
	}
	log := logx.New(os.Stdout, cfg.LogLevel)
	log.Info("starting allwebproxy", "version", config.Version, "listen", cfg.Listen)

	store := session.NewStore(cfg.SessionTTL, cfg.MaxSessions)
	if cfg.PersistFile != "" {
		if n, err := store.LoadFile(cfg.PersistFile); err != nil {
			log.Warn("session state not restored", "file", cfg.PersistFile, "err", err)
		} else if n > 0 {
			log.Info("session state restored", "sessions", n, "file", cfg.PersistFile)
		}
	}
	p := proxy.New(cfg, store, log)
	shares := share.NewRegistry(filepath.Join(cfg.StateDir, "shares-revoked.json"))
	apiSrv := api.New(cfg, store, p, log, shares)

	mux := http.NewServeMux()
	apiSrv.Register(mux)
	mux.Handle("/p/", p)
	mux.Handle("/", web.Handler())

	srv := &http.Server{
		Addr:              cfg.Listen,
		Handler:           withRequestLog(log, mux),
		ReadHeaderTimeout: 20 * time.Second,
		IdleTimeout:       120 * time.Second,
	}

	ln, err := net.Listen("tcp", cfg.Listen)
	if err != nil {
		return err
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	go store.SweepLoop(ctx, 5*time.Minute)
	go store.PersistLoop(ctx, cfg.PersistFile, cfg.PersistInterval)

	errCh := make(chan error, 1)
	go func() {
		if err := srv.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
			errCh <- err
		}
		close(errCh)
	}()

	printBanner(cfg, ln.Addr().String())

	select {
	case err := <-errCh:
		if err != nil {
			return err
		}
	case <-ctx.Done():
		log.Info("shutting down")
	}

	shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	return srv.Shutdown(shutdownCtx)
}

func printBanner(cfg *config.Config, addr string) {
	w := os.Stdout
	fmt.Fprintln(w, "")
	fmt.Fprintln(w, "  allwebproxy "+config.Version)
	fmt.Fprintln(w, "  ------------------------------------------")
	fmt.Fprintf(w, "  listen      : http://%s\n", addr)
	if cfg.PublicBase != "" {
		fmt.Fprintf(w, "  public base : %s\n", cfg.PublicBase)
	}
	keys := cfg.APIKeys
	if len(keys) > 0 {
		fmt.Fprintf(w, "  api key     : %s\n", keys[0])
		if len(keys) > 1 {
			fmt.Fprintf(w, "  api keys    : %d configured\n", len(keys))
		}
	}
	fmt.Fprintf(w, "  state dir   : %s\n", cfg.StateDir)
	fmt.Fprintf(w, "  allow local : %v\n", cfg.AllowPrivate)
	fmt.Fprintln(w, "  ------------------------------------------")
	fmt.Fprintln(w, "")
}

func withRequestLog(log *logx.Logger, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/api/health") {
			next.ServeHTTP(w, r)
			return
		}
		start := time.Now()
		rec := &statusRecorder{ResponseWriter: w, status: http.StatusOK}
		next.ServeHTTP(rec, r)
		if r.URL.Path == "/p/" || strings.HasPrefix(r.URL.Path, "/p/") {
			log.Debug("request", "method", r.Method, "path", r.URL.Path, "status", rec.status, "ms", time.Since(start).Milliseconds())
			return
		}
		log.Info("request", "method", r.Method, "path", r.URL.Path, "status", rec.status, "ms", time.Since(start).Milliseconds())
	})
}

type statusRecorder struct {
	http.ResponseWriter
	status int
}

func (s *statusRecorder) WriteHeader(code int) {
	s.status = code
	s.ResponseWriter.WriteHeader(code)
}

func (s *statusRecorder) Write(b []byte) (int, error) {
	return s.ResponseWriter.Write(b)
}

func (s *statusRecorder) Flush() {
	if f, ok := s.ResponseWriter.(http.Flusher); ok {
		f.Flush()
	}
}

// Hijack keeps websocket upgrades working through the logging wrapper.
func (s *statusRecorder) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	if h, ok := s.ResponseWriter.(http.Hijacker); ok {
		s.status = http.StatusSwitchingProtocols
		return h.Hijack()
	}
	return nil, nil, http.ErrNotSupported
}

// Unwrap lets http.ResponseController reach the real writer.
func (s *statusRecorder) Unwrap() http.ResponseWriter { return s.ResponseWriter }
