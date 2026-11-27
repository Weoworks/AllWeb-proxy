// Package config holds runtime configuration for allwebproxy.
package config

import (
	"crypto/rand"
	"encoding/base64"
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"
)

const Version = "0.1.0"

// Config is the full runtime configuration.
type Config struct {
	Listen           string
	PublicBase       string
	APIKeys          []string
	Secret           []byte
	AllowPrivate     bool
	StrictHosts      bool
	SessionTTL       time.Duration
	MaxSessions      int
	UpstreamTimeout  time.Duration
	MaxDocumentBytes int64
	MaxAssetBytes    int64
	CORSOrigin       string
	RawDocuments     bool
	StateDir         string
	LogLevel         string
	UserAgent        string
	TrustProxyHeader bool
	PersistFile      string
	PersistInterval  time.Duration
	TLSAuto          bool
	TLSCert          string
	TLSKey           string

	GeneratedAPIKey bool
	GeneratedSecret bool
}

func envStr(k, def string) string {
	if v, ok := os.LookupEnv(k); ok && strings.TrimSpace(v) != "" {
		return v
	}
	return def
}

func envBool(k string, def bool) bool {
	v, ok := os.LookupEnv(k)
	if !ok || strings.TrimSpace(v) == "" {
		return def
	}
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "1", "true", "yes", "on":
		return true
	case "0", "false", "no", "off":
		return false
	}
	return def
}

func envInt(k string, def int) int {
	v, ok := os.LookupEnv(k)
	if !ok || strings.TrimSpace(v) == "" {
		return def
	}
	var n int
	if _, err := fmt.Sscanf(strings.TrimSpace(v), "%d", &n); err != nil {
		return def
	}
	return n
}

func envDur(k string, def time.Duration) time.Duration {
	v, ok := os.LookupEnv(k)
	if !ok || strings.TrimSpace(v) == "" {
		return def
	}
	d, err := time.ParseDuration(strings.TrimSpace(v))
	if err != nil {
		return def
	}
	return d
}

// Load parses flags (with AWP_* environment defaults) and resolves secrets.
func Load(args []string) (*Config, error) {
	c := &Config{
		Listen:           envStr("AWP_LISTEN", ":8080"),
		PublicBase:       envStr("AWP_PUBLIC_BASE", ""),
		AllowPrivate:     envBool("AWP_ALLOW_PRIVATE", false),
		StrictHosts:      envBool("AWP_STRICT_HOSTS", false),
		SessionTTL:       envDur("AWP_SESSION_TTL", 12*time.Hour),
		MaxSessions:      envInt("AWP_MAX_SESSIONS", 5000),
		UpstreamTimeout:  envDur("AWP_UPSTREAM_TIMEOUT", 30*time.Second),
		MaxDocumentBytes: int64(envInt("AWP_MAX_DOCUMENT_MB", 12)) << 20,
		MaxAssetBytes:    int64(envInt("AWP_MAX_ASSET_MB", 256)) << 20,
		CORSOrigin:       envStr("AWP_CORS_ORIGIN", "*"),
		RawDocuments:     envBool("AWP_RAW_DOCUMENTS", true),
		StateDir:         envStr("AWP_STATE_DIR", "state"),
		LogLevel:         envStr("AWP_LOG_LEVEL", "info"),
		UserAgent:        envStr("AWP_USER_AGENT", ""),
		TrustProxyHeader: envBool("AWP_TRUST_PROXY", false),
		PersistFile:      envStr("AWP_PERSIST_FILE", ""),
		PersistInterval:  envDur("AWP_PERSIST_INTERVAL", 30*time.Second),
		TLSAuto:          envBool("AWP_TLS_AUTO", false),
		TLSCert:          envStr("AWP_TLS_CERT", ""),
		TLSKey:           envStr("AWP_TLS_KEY", ""),
	}

	fs := flag.NewFlagSet("allwebproxy", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	fs.StringVar(&c.Listen, "listen", c.Listen, "listen address, e.g. :8080")
	fs.StringVar(&c.PublicBase, "public-base", c.PublicBase, "public base URL used when building proxy links, e.g. https://proxy.example.com")
	fs.BoolVar(&c.AllowPrivate, "allow-private", c.AllowPrivate, "allow proxying to private / loopback addresses (SSRF guard off)")
	fs.BoolVar(&c.StrictHosts, "strict-hosts", c.StrictHosts, "only allow hosts already known to the session (default: any public host)")
	fs.DurationVar(&c.SessionTTL, "session-ttl", c.SessionTTL, "idle lifetime of a proxy session")
	fs.IntVar(&c.MaxSessions, "max-sessions", c.MaxSessions, "maximum number of live sessions")
	fs.DurationVar(&c.UpstreamTimeout, "upstream-timeout", c.UpstreamTimeout, "upstream request timeout")
	fs.Int64Var(&c.MaxDocumentBytes, "max-document-bytes", c.MaxDocumentBytes, "max bytes of a text document handled through the encrypted channel")
	fs.Int64Var(&c.MaxAssetBytes, "max-asset-bytes", c.MaxAssetBytes, "max bytes streamed for a single static asset")
	fs.StringVar(&c.CORSOrigin, "cors-origin", c.CORSOrigin, "Access-Control-Allow-Origin value for /api and /p")
	fs.BoolVar(&c.RawDocuments, "raw-documents", c.RawDocuments, "serve plain HTML when a document is requested without the envelope header")
	fs.StringVar(&c.StateDir, "state-dir", c.StateDir, "directory for generated secrets")
	fs.StringVar(&c.LogLevel, "log-level", c.LogLevel, "debug|info|warn|error")
	fs.StringVar(&c.UserAgent, "user-agent", c.UserAgent, "override the upstream User-Agent")
	fs.BoolVar(&c.TrustProxyHeader, "trust-proxy", c.TrustProxyHeader, "honour X-Forwarded-Proto/Host when building links")
	fs.StringVar(&c.PersistFile, "persist-file", c.PersistFile, "session state file (default <state-dir>/sessions.json, \"off\" disables)")
	fs.DurationVar(&c.PersistInterval, "persist-interval", c.PersistInterval, "how often the session state is flushed to disk")
	fs.BoolVar(&c.TLSAuto, "tls-auto", c.TLSAuto, "serve HTTPS using a self-signed certificate kept in the state dir")
	fs.StringVar(&c.TLSCert, "tls-cert", c.TLSCert, "PEM certificate file (with --tls-key) to serve HTTPS")
	fs.StringVar(&c.TLSKey, "tls-key", c.TLSKey, "PEM private key file (with --tls-cert) to serve HTTPS")

	apiKey := fs.String("api-key", envStr("AWP_API_KEY", ""), "shared key required by the frontend (comma separated list for rotation)")
	secret := fs.String("secret", envStr("AWP_SECRET", ""), "server secret used to derive session hashes and envelope keys")
	showVersion := fs.Bool("version", false, "print version and exit")

	if err := fs.Parse(args); err != nil {
		return nil, err
	}
	if *showVersion {
		fmt.Println("allwebproxy " + Version)
		os.Exit(0)
	}

	for _, k := range strings.Split(*apiKey, ",") {
		k = strings.TrimSpace(k)
		if k != "" {
			c.APIKeys = append(c.APIKeys, k)
		}
	}

	if c.MaxSessions <= 0 {
		c.MaxSessions = 5000
	}
	if c.MaxDocumentBytes <= 0 {
		c.MaxDocumentBytes = 12 << 20
	}
	if c.MaxAssetBytes <= 0 {
		c.MaxAssetBytes = 256 << 20
	}
	if c.SessionTTL <= 0 {
		c.SessionTTL = 12 * time.Hour
	}
	if c.UpstreamTimeout <= 0 {
		c.UpstreamTimeout = 30 * time.Second
	}
	c.PublicBase = strings.TrimRight(strings.TrimSpace(c.PublicBase), "/")

	// Persistence defaults to <state-dir>/sessions.json; "off"/"none" disables it.
	c.PersistFile = strings.TrimSpace(c.PersistFile)
	switch strings.ToLower(c.PersistFile) {
	case "off", "none", "-":
		c.PersistFile = ""
	case "":
		c.PersistFile = filepath.Join(c.StateDir, "sessions.json")
	}
	if c.PersistInterval <= 0 {
		c.PersistInterval = 30 * time.Second
	}

	if err := os.MkdirAll(c.StateDir, 0o700); err != nil {
		return nil, fmt.Errorf("state dir: %w", err)
	}

	// Server secret: flag > file > generated.
	if s := strings.TrimSpace(*secret); s != "" {
		c.Secret = []byte(s)
	} else {
		p := filepath.Join(c.StateDir, "secret.key")
		b, err := os.ReadFile(p)
		if err == nil && len(strings.TrimSpace(string(b))) > 0 {
			c.Secret = []byte(strings.TrimSpace(string(b)))
		} else {
			buf := make([]byte, 32)
			if _, err := rand.Read(buf); err != nil {
				return nil, err
			}
			c.Secret = []byte(base64.RawURLEncoding.EncodeToString(buf))
			if err := os.WriteFile(p, c.Secret, 0o600); err != nil {
				return nil, fmt.Errorf("write secret: %w", err)
			}
			c.GeneratedSecret = true
		}
	}

	// API key: flag > file > generated.
	if len(c.APIKeys) == 0 {
		p := filepath.Join(c.StateDir, "api.key")
		b, err := os.ReadFile(p)
		if err == nil && len(strings.TrimSpace(string(b))) > 0 {
			c.APIKeys = []string{strings.TrimSpace(string(b))}
		} else {
			buf := make([]byte, 24)
			if _, err := rand.Read(buf); err != nil {
				return nil, err
			}
			key := "awp_" + base64.RawURLEncoding.EncodeToString(buf)
			c.APIKeys = []string{key}
			if err := os.WriteFile(p, []byte(key), 0o600); err != nil {
				return nil, fmt.Errorf("write api key: %w", err)
			}
			c.GeneratedAPIKey = true
		}
	}

	if len(c.Secret) < 16 {
		return nil, errors.New("secret must be at least 16 bytes")
	}
	return c, nil
}
