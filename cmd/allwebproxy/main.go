// Command allwebproxy is a self-hosted, encryption-in-transit web proxy.
package main

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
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
	"allwebproxy/internal/secure"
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

	certFile, keyFile, err := setupTLS(cfg, log)
	if err != nil {
		return err
	}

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
	if cfg.ServeProxy() {
		apiSrv.Register(mux)
		mux.Handle("/p/", p)
		// Proxied documents reference the bootstrap script, so a backend-only
		// deployment still has to serve it.
		mux.Handle(web.BootPath, web.BootHandler())
		mux.Handle(web.PluginsPath, web.PluginsHandler())
		// Direct mode relies on the worker to pull runtime URLs that escape the
		// /p/ path space back in. Without it YouTube and reCAPTCHA render a shell.
		mux.Handle(web.SWPath, web.SWHandler())
	}
	if certFile != "" {
		// A self-signed deployment is only usable once the client trusts the
		// certificate, so hand out the public half over plain HTTP too.
		mux.HandleFunc("/tls.crt", func(w http.ResponseWriter, r *http.Request) {
			if r.Method != http.MethodGet && r.Method != http.MethodHead {
				w.Header().Set("Allow", "GET, HEAD")
				http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
				return
			}
			b, err := os.ReadFile(certFile)
			if err != nil {
				http.Error(w, "certificate unavailable", http.StatusInternalServerError)
				return
			}
			w.Header().Set("Content-Type", "application/x-pem-file")
			w.Header().Set("Content-Disposition", "attachment; filename=allwebproxy.crt")
			w.Header().Set("Cache-Control", "public, max-age=300")
			w.Write(b)
		})
	}
	if cfg.ServeUI() {
		mux.Handle("/", web.Handler())
	} else {
		mux.Handle("/", backendOnly(cfg))
	}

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

	if cfg.ServeProxy() {
		// Sweep abandoned share links and flush the visit counters.
		go apiSrv.StartReaper(ctx, 10*time.Minute)
	}

	go store.SweepLoop(ctx, 5*time.Minute)
	go store.PersistLoop(ctx, cfg.PersistFile, cfg.PersistInterval)

	errCh := make(chan error, 1)
	go func() {
		var err error
		if certFile != "" {
			err = srv.ServeTLS(ln, certFile, keyFile)
		} else {
			err = srv.Serve(ln)
		}
		if err != nil && !errors.Is(err, http.ErrServerClosed) {
			errCh <- err
		}
		close(errCh)
	}()

	scheme := "http"
	if certFile != "" {
		scheme = "https"
	}
	printBanner(cfg, ln.Addr().String(), scheme)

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
	// Long-lived proxied connections (SSE, websockets, stalled downloads) can
	// outlive the grace period. That is not a startup failure: log it, force the
	// remaining connections closed and exit cleanly, otherwise process
	// supervisors (OpenRC) record a crash and leave a stale pidfile behind.
	if err := srv.Shutdown(shutdownCtx); err != nil {
		log.Warn("shutdown grace period expired, closing connections", "err", err.Error())
		_ = srv.Close()
	}
	log.Info("stopped")
	return nil
}

// setupTLS resolves the certificate the server should use. Empty strings mean
// plain HTTP.
func setupTLS(cfg *config.Config, log *logx.Logger) (string, string, error) {
	certFile := strings.TrimSpace(cfg.TLSCert)
	keyFile := strings.TrimSpace(cfg.TLSKey)
	if (certFile == "") != (keyFile == "") {
		return "", "", errors.New("tls: --tls-cert and --tls-key must be given together")
	}
	if certFile == "" && cfg.TLSAuto {
		cert, err := secure.EnsureSelfSigned(cfg.StateDir, tlsHosts(cfg))
		if err != nil {
			return "", "", err
		}
		certFile, keyFile = cert.CertPath, cert.KeyPath
		log.Info("self-signed certificate ready",
			"cert", cert.CertPath,
			"hosts", strings.Join(cert.Hosts, ","),
			"notAfter", cert.NotAfter.Format(time.RFC3339),
			"sha256", cert.Fingerprint,
			"created", cert.Created)
	}
	if certFile == "" {
		return "", "", nil
	}
	// Proxy links and share links are absolute: advertising http:// while
	// serving https:// would break every generated link.
	if strings.HasPrefix(strings.ToLower(cfg.PublicBase), "http://") {
		cfg.PublicBase = "https://" + cfg.PublicBase[len("http://"):]
		log.Warn("public base switched to https because TLS is enabled", "publicBase", cfg.PublicBase)
	}
	return certFile, keyFile, nil
}

// tlsHosts lists the names the self-signed certificate must cover.
func tlsHosts(cfg *config.Config) []string {
	var hosts []string
	if u, err := url.Parse(cfg.PublicBase); err == nil && u.Host != "" {
		if h := u.Hostname(); h != "" {
			hosts = append(hosts, h)
		}
	}
	if h, _, err := net.SplitHostPort(cfg.Listen); err == nil && h != "" && h != "0.0.0.0" && h != "::" {
		hosts = append(hosts, h)
	}
	if hn, err := os.Hostname(); err == nil {
		hosts = append(hosts, hn)
	}
	return hosts
}

func serveLabel(cfg *config.Config) string {
	serve := cfg.Serve
	switch serve {
	case "all":
		serve = "frontend + backend"
	case "frontend":
		serve = "frontend only"
	case "backend":
		serve = "backend only (no UI)"
	}
	docs := cfg.Documents
	switch docs {
	case "both":
		docs = "envelope + direct"
	case "direct":
		docs = "direct only"
	case "envelope":
		docs = "envelope only"
	}
	return serve + ", documents: " + docs
}

// backendOnly is the root handler of a --serve=backend deployment: no UI, just
// a short note telling an operator what this port is for.
func backendOnly(cfg *config.Config) http.Handler {
	body := []byte("allwebproxy " + config.Version + " (backend only)\n" +
		"\n" +
		"no web UI is served here.\n" +
		"create a session: POST /api/session with {\"uid\":\"...\",\"url\":\"...\"}\n" +
		"then open the returned entry URL, or open a share link under /s/.\n")
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/" {
			http.NotFound(w, r)
			return
		}
		h := w.Header()
		h.Set("Content-Type", "text/plain; charset=utf-8")
		h.Set("Cache-Control", "no-store")
		h.Set("X-Content-Type-Options", "nosniff")
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			h.Set("Allow", "GET, HEAD")
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		w.Write(body)
	})
}

func printBanner(cfg *config.Config, addr string, scheme string) {
	w := os.Stdout
	fmt.Fprintln(w, "")
	fmt.Fprintln(w, "  allwebproxy "+config.Version)
	fmt.Fprintln(w, "  ------------------------------------------")
	fmt.Fprintf(w, "  listen      : %s://%s\n", scheme, addr)
	fmt.Fprintf(w, "  mode        : %s\n", serveLabel(cfg))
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
	if cfg.TLSCert != "" || cfg.TLSAuto {
		fmt.Fprintf(w, "  certificate : %s://%s/tls.crt\n", scheme, addr)
	}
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
