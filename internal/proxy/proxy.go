// Package proxy implements the reverse proxy core: request forwarding, URL
// rewriting and the encrypted envelope channel used by the frontend.
package proxy

import (
	"bytes"
	"compress/flate"
	"compress/gzip"
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"allwebproxy/internal/config"
	"allwebproxy/internal/logx"
	"allwebproxy/internal/netguard"
	"allwebproxy/internal/secure"
	"allwebproxy/internal/session"
)

// Header names understood by the proxy.
const (
	HeaderMode   = "X-Awp-Mode"
	HeaderUID    = "X-Awp-Uid"
	HeaderAPIKey = "X-Api-Key"
	HeaderShare  = "X-Awp-Share"
	// HeaderFp carries the browser fingerprint when the client can send headers
	// (envelope mode, API calls); direct-mode requests have no headers, so their
	// only binding is the fingerprinted hash itself.
	HeaderFp     = "X-Awp-Fp"
	ModeEnvelope = "envelope"

	// headerFetchDest / headerFetchMode are the browser's own labels for what a
	// request is for; share links use them to tell a CDN subresource from a page.
	headerFetchDest = "Sec-Fetch-Dest"
	headerFetchMode = "Sec-Fetch-Mode"
)

type ctxKey int

const apiKeyCtxKey ctxKey = iota

// WithAPIKey stores the presented API key so the proxy can derive envelope keys.
func WithAPIKey(ctx context.Context, key string) context.Context {
	return context.WithValue(ctx, apiKeyCtxKey, key)
}

func apiKeyFrom(ctx context.Context) string {
	if v, ok := ctx.Value(apiKeyCtxKey).(string); ok {
		return v
	}
	return ""
}

// PresentedKey extracts the API key a client sent, in order of preference.
func PresentedKey(r *http.Request) string {
	if v := strings.TrimSpace(r.Header.Get(HeaderAPIKey)); v != "" {
		return v
	}
	if v := strings.TrimSpace(r.Header.Get("Authorization")); v != "" {
		if len(v) > 7 && strings.EqualFold(v[:7], "bearer ") {
			return strings.TrimSpace(v[7:])
		}
		return v
	}
	if v := strings.TrimSpace(r.Header.Get("X-Awp-Key")); v != "" {
		return v
	}
	return strings.TrimSpace(r.URL.Query().Get("key"))
}

func (p *Proxy) keyValid(key string) bool {
	if key == "" {
		return false
	}
	for _, candidate := range p.cfg.APIKeys {
		if subtle.ConstantTimeCompare([]byte(candidate), []byte(key)) == 1 {
			return true
		}
	}
	return false
}

// Envelope is the JSON document returned for text responses.
type Envelope struct {
	V        int               `json:"v"`
	OK       bool              `json:"ok"`
	Hash     string            `json:"hash,omitempty"`
	Kind     string            `json:"kind"`
	Status   int               `json:"status"`
	URL      string            `json:"url,omitempty"`
	Target   string            `json:"target,omitempty"`
	Redirect string            `json:"redirect,omitempty"`
	Headers  map[string]string `json:"headers,omitempty"`
	Nonce    string            `json:"nonce,omitempty"`
	CT       string            `json:"ct,omitempty"`
	TS       int64             `json:"ts"`
	Size     int64             `json:"size,omitempty"`
	Error    string            `json:"error,omitempty"`
}

// Proxy serves /p/{hash}/{host}/{path...}.
type Proxy struct {
	cfg    *config.Config
	store  *session.Store
	client *http.Client
	guard  *netguard.Guard
	log    *logx.Logger
	// guestAllowed reports whether share visitors may read outside the shared
	// host. The admin owns this switch, so it is a callback, not a copy.
	guestAllowed func() bool
}

// SetGuestPolicy installs the callback that decides whether share visitors may
// navigate away from the shared host.
func (p *Proxy) SetGuestPolicy(fn func() bool) { p.guestAllowed = fn }

func (p *Proxy) guestOn() bool { return p.guestAllowed != nil && p.guestAllowed() }

// New builds the proxy and its upstream HTTP client.
func New(cfg *config.Config, store *session.Store, log *logx.Logger) *Proxy {
	g := netguard.New(cfg.AllowPrivate)
	tr := &http.Transport{
		DialContext:           g.DialContext,
		ForceAttemptHTTP2:     true,
		MaxIdleConns:          256,
		MaxIdleConnsPerHost:   16,
		IdleConnTimeout:       90 * time.Second,
		TLSHandshakeTimeout:   15 * time.Second,
		ExpectContinueTimeout: 2 * time.Second,
		ResponseHeaderTimeout: 45 * time.Second,
		DisableCompression:    true,
	}
	return &Proxy{
		cfg:   cfg,
		store: store,
		log:   log,
		guard: g,
		client: &http.Client{
			Transport: tr,
			CheckRedirect: func(req *http.Request, via []*http.Request) error {
				return http.ErrUseLastResponse
			},
		},
	}
}

// BaseURL returns the absolute prefix used for generated links.
func (p *Proxy) BaseURL(r *http.Request) string {
	if p.cfg.PublicBase != "" {
		return p.cfg.PublicBase
	}
	scheme := "http"
	if r.TLS != nil {
		scheme = "https"
	}
	host := r.Host
	if p.cfg.TrustProxyHeader {
		if v := firstHeaderValue(r.Header.Get("X-Forwarded-Proto")); v != "" {
			scheme = v
		}
		if v := firstHeaderValue(r.Header.Get("X-Forwarded-Host")); v != "" {
			host = v
		} else if v := r.Header.Get("X-Forwarded-Port"); v != "" && !strings.Contains(host, ":") {
			if !(scheme == "http" && v == "80") && !(scheme == "https" && v == "443") {
				host = host + ":" + v
			}
		}
	}
	return scheme + "://" + host
}

func firstHeaderValue(v string) string {
	if i := strings.IndexByte(v, ','); i >= 0 {
		v = v[:i]
	}
	return strings.TrimSpace(v)
}

// ProxyBase builds the per-session proxy prefix.
func (p *Proxy) ProxyBase(r *http.Request, hash, host string) string {
	return p.BaseURL(r) + "/p/" + hash + "/" + host + "/"
}

func (p *Proxy) wrapFunc(sess *session.Session, base string) WrapFunc {
	return func(u *url.URL) string {
		sess.SetScheme(u.Host, u.Scheme)
		path := u.EscapedPath()
		if path == "" {
			path = "/"
		}
		var b strings.Builder
		b.Grow(len(base) + len(u.Host) + len(path) + 8)
		b.WriteString(base)
		b.WriteString("/p/")
		b.WriteString(sess.Hash)
		b.WriteString("/")
		b.WriteString(u.Host)
		b.WriteString(path)
		if u.RawQuery != "" {
			b.WriteString("?")
			b.WriteString(u.RawQuery)
		}
		if u.Fragment != "" {
			b.WriteString("#")
			b.WriteString(u.EscapedFragment())
		}
		return b.String()
	}
}

// splitProxyPath parses /p/{hash}/{host}/{path}.
func splitProxyPath(escapedPath string) (hash, host, upPath string, err error) {
	if !strings.HasPrefix(escapedPath, "/p/") {
		return "", "", "", errors.New("not a proxy path")
	}
	rest := escapedPath[3:]
	i := strings.IndexByte(rest, '/')
	if i < 0 {
		return "", "", "", errors.New("malformed proxy path")
	}
	hash = rest[:i]
	rest = rest[i+1:]
	if hash == "" {
		return "", "", "", errors.New("empty session hash")
	}
	j := strings.IndexByte(rest, '/')
	if j < 0 {
		if rest == "" {
			return "", "", "", errors.New("missing host")
		}
		return hash, rest, "/", nil
	}
	host = rest[:j]
	if host == "" {
		return "", "", "", errors.New("missing host")
	}
	upPath = "/" + rest[j+1:]
	return hash, host, upPath, nil
}

func (p *Proxy) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	start := time.Now()
	if r.Method == http.MethodOptions {
		writeCORS(w, p.cfg.CORSOrigin)
		w.Header().Set("Access-Control-Allow-Methods", "GET, HEAD, POST, PUT, PATCH, DELETE, OPTIONS")
		w.Header().Set("Access-Control-Allow-Headers", "*")
		w.Header().Set("Access-Control-Max-Age", "600")
		w.WriteHeader(http.StatusNoContent)
		return
	}
	writeCORS(w, p.cfg.CORSOrigin)

	hash, host, upPath, err := splitProxyPath(r.URL.EscapedPath())
	if err != nil {
		p.fail(w, r, http.StatusBadRequest, err.Error())
		return
	}
	sess := p.store.Get(hash)
	if sess == nil {
		p.fail(w, r, http.StatusNotFound, "session unknown or expired")
		return
	}
	// Day-bucket rotation: a link stays usable for one grace day, then it is
	// gone even if someone kept a copy of the URL.
	if sess.Rotated(time.Now(), 1) {
		p.fail(w, r, http.StatusGone, "link expired (day bucket rotated), open the site again")
		return
	}
	// Soft fingerprint check, only when the client can actually tell us who it
	// is; direct-mode requests cannot, and their hash already encodes the fp.
	if fp := strings.ToLower(strings.TrimSpace(r.Header.Get(HeaderFp))); fp != "" {
		if bound, _ := sess.Fingerprint(); bound != "" && bound != fp {
			p.fail(w, r, http.StatusForbidden, "fingerprint mismatch (this link belongs to another browser profile)")
			return
		}
	}
	if uid := strings.TrimSpace(r.Header.Get(HeaderUID)); uid != "" && sess.UID != "" && uid != sess.UID {
		// A share link is opened by many people: the session belongs to the
		// sharer, so a visitor's own uid is recorded instead of being refused.
		if sess.Shared {
			sess.NoteVisitor(uid)
		} else {
			p.fail(w, r, http.StatusForbidden, "uid mismatch")
			return
		}
	}
	if p.cfg.StrictHosts && !sess.KnowsHost(host) {
		p.fail(w, r, http.StatusForbidden, "host not allowed in this session")
		return
	}
	// A share link is a narrow capability: the shared site and its subdomains,
	// until the grant expires. Everything else is refused here, before any
	// upstream traffic happens.
	if sess.ShareHost != "" {
		if sess.ShareExpired(time.Now()) {
			p.log.Warn("share expired", "hash", hash, "host", sess.ShareHost)
			p.fail(w, r, http.StatusForbidden, "share link expired")
			return
		}
		if !sess.AllowsHost(host) {
			// A shared page still needs its third-party CDN: stylesheets, scripts,
			// images, fonts, media segments and XHR/fetch calls may leave the
			// scope, but a document navigation or a write may not — otherwise the
			// link would become a general purpose proxy.
			// When the admin allows guests to leave the link, any read is fine;
			// writes stay inside the shared scope either way.
			read := r.Method == http.MethodGet || r.Method == http.MethodHead
			if !shareSubresource(r) && !(read && p.guestOn()) {
				p.log.Warn("share scope blocked", "hash", hash, "host", host, "scope", sess.ShareHost,
					"dest", r.Header.Get(headerFetchDest), "accept", r.Header.Get("Accept"))
				p.fail(w, r, http.StatusForbidden, "share link only allows "+sess.ShareHost+" and its subdomains")
				return
			}
			p.log.Debug("share subresource allowed", "hash", hash, "host", host, "scope", sess.ShareHost)
		}
	}
	knownScheme := sess.Scheme(host) != ""
	scheme := sess.Scheme(host)
	if scheme == "" {
		scheme = guessScheme(host)
	}
	rawURL := scheme + "://" + host + upPath
	upURL, err := url.Parse(rawURL)
	if err != nil {
		p.fail(w, r, http.StatusBadRequest, "bad target url")
		return
	}
	upURL.RawQuery = r.URL.RawQuery
	// ?key=… is accepted as a credential, so it must not be forwarded upstream.
	if v := upURL.Query().Get("key"); v != "" && p.keyValid(v) {
		q := upURL.Query()
		q.Del("key")
		upURL.RawQuery = q.Encode()
	}
	if err := p.guard.CheckURL(upURL); err != nil {
		p.log.Warn("blocked target", "url", upURL.String(), "err", err)
		p.fail(w, r, http.StatusForbidden, err.Error())
		return
	}
	sess.SetScheme(upURL.Host, upURL.Scheme)

	envelope := strings.EqualFold(strings.TrimSpace(r.Header.Get(HeaderMode)), ModeEnvelope)
	if envelope && !p.cfg.EnvelopeDocuments() {
		p.fail(w, r, http.StatusBadRequest, "envelope mode is disabled on this server (--documents=direct)")
		return
	}
	if envelope {
		// Envelope responses are encrypted with a key derived from the credential
		// the client presented, so it must be valid before we do any work. A
		// share visitor holds the per-link secret instead of the backend key.
		key := PresentedKey(r)
		if sess.ShareKey != "" {
			presented := strings.TrimSpace(r.Header.Get(HeaderShare))
			if subtle.ConstantTimeCompare([]byte(presented), []byte(sess.ShareKey)) != 1 {
				p.fail(w, r, http.StatusUnauthorized, "share token required")
				return
			}
			key = sess.ShareKey
		} else if !p.keyValid(key) {
			p.fail(w, r, http.StatusUnauthorized, "invalid api key")
			return
		}
		r = r.WithContext(WithAPIKey(r.Context(), key))
	}
	// A websocket cannot be enveloped: the browser speaks the protocol itself, so
	// the connection is spliced through instead of being encrypted as JSON.
	if isWebSocketUpgrade(r) {
		if envelope {
			p.fail(w, r, http.StatusBadRequest, "websocket requests cannot use the envelope mode")
			return
		}
		p.serveWebSocket(w, r, sess, upURL)
		return
	}
	base := p.BaseURL(r)
	wrap := p.wrapFunc(sess, base)

	ctx, cancel := context.WithTimeout(r.Context(), p.cfg.UpstreamTimeout)
	defer cancel()

	outReq, err := p.buildUpstreamRequest(ctx, r, upURL, sess, envelope)
	if err != nil {
		p.fail(w, r, http.StatusBadRequest, err.Error())
		return
	}

	resp, err := p.client.Do(outReq)
	if err != nil && !knownScheme && (r.Method == http.MethodGet || r.Method == http.MethodHead) {
		// The scheme of a host that only showed up in a link is a guess, so a
		// plain http site behind an https guess (or the reverse) gets one retry.
		if altResp, altURL, altErr := p.retryOtherScheme(ctx, r, host, upPath, scheme, sess, envelope); altErr == nil {
			resp, upURL, err = altResp, altURL, nil
			sess.SetScheme(altURL.Host, altURL.Scheme)
		}
	}
	if err != nil {
		p.log.Warn("upstream error", "url", upURL.String(), "err", err)
		p.fail(w, r, http.StatusBadGateway, "upstream request failed: "+err.Error())
		return
	}
	defer resp.Body.Close()

	// Cookies stay on the server, keyed by upstream host.
	if sc := resp.Cookies(); len(sc) > 0 {
		sess.Jar().SetCookies(upURL.Host, sc)
	}

	// Redirects are rewritten so the browser keeps talking to the proxy.
	if loc := resp.Header.Get("Location"); loc != "" && resp.StatusCode >= 300 && resp.StatusCode < 400 {
		if target, ok := resolveURL(upURL, loc); ok {
			sess.SetScheme(target.Host, target.Scheme)
			proxyLoc := wrap(target)
			if envelope {
				p.writeEnvelope(w, sess, apiKeyFrom(r.Context()), Envelope{
					Kind:     "redirect",
					Status:   resp.StatusCode,
					URL:      upURL.String(),
					Target:   target.String(),
					Redirect: proxyLoc,
				}, nil)
			} else {
				w.Header().Set("Location", proxyLoc)
				w.Header().Set("Cache-Control", "no-store")
				w.WriteHeader(resp.StatusCode)
			}
			p.log.Debug("redirect", "from", upURL.String(), "to", target.String(), "ms", time.Since(start).Milliseconds())
			return
		}
	}
	if ref := resp.Header.Get("Refresh"); ref != "" {
		if _, target := parseMetaRefresh(ref); target != "" {
			if abs, ok := resolveURL(upURL, target); ok {
				sess.SetScheme(abs.Host, abs.Scheme)
				proxyLoc := wrap(abs)
				if envelope {
					p.writeEnvelope(w, sess, apiKeyFrom(r.Context()), Envelope{
						Kind: "redirect", Status: resp.StatusCode, URL: upURL.String(),
						Target: abs.String(), Redirect: proxyLoc,
					}, nil)
				} else {
					w.Header().Set("Refresh", "0; url="+proxyLoc)
					w.Header().Set("Cache-Control", "no-store")
					w.WriteHeader(resp.StatusCode)
				}
				return
			}
		}
	}

	ct := resp.Header.Get("Content-Type")
	kind := kindOf(ct)
	// A playlist is never encrypted: the video element or hls.js fetches it
	// itself and cannot decrypt anything.
	if kind != "html" && IsPlaylist(upURL.Path, ct) {
		kind = "hls"
	}

	if envelope && kind != "hls" {
		p.serveEnvelope(w, r, sess, upURL, resp, kind, wrap, start)
		return
	}
	p.serveStatic(w, r, sess, upURL, resp, kind, wrap, start)
}

func guessScheme(host string) string {
	if strings.HasSuffix(host, ":443") {
		return "https"
	}
	if strings.HasSuffix(host, ":80") {
		return "http"
	}
	// An explicit non standard port is almost always plain http (dev servers,
	// internal panels); the retry in retryOtherScheme covers the exceptions.
	if i := strings.LastIndex(host, ":"); i > 0 && i < len(host)-1 {
		return "http"
	}
	return "https"
}

// retryOtherScheme replays a bodiless request with http and https swapped.
func (p *Proxy) retryOtherScheme(ctx context.Context, r *http.Request, host, upPath, scheme string, sess *session.Session, envelope bool) (*http.Response, *url.URL, error) {
	alt := "https"
	if scheme == "https" {
		alt = "http"
	}
	altURL, err := url.Parse(alt + "://" + host + upPath)
	if err != nil {
		return nil, nil, err
	}
	altURL.RawQuery = r.URL.RawQuery
	if v := altURL.Query().Get("key"); v != "" && p.keyValid(v) {
		q := altURL.Query()
		q.Del("key")
		altURL.RawQuery = q.Encode()
	}
	if err := p.guard.CheckURL(altURL); err != nil {
		return nil, nil, err
	}
	req, err := p.buildUpstreamRequest(ctx, r, altURL, sess, envelope)
	if err != nil {
		return nil, nil, err
	}
	resp, err := p.client.Do(req)
	if err != nil {
		return nil, nil, err
	}
	p.log.Debug("scheme fallback", "host", host, "scheme", alt)
	return resp, altURL, nil
}

func (p *Proxy) buildUpstreamRequest(ctx context.Context, r *http.Request, upURL *url.URL, sess *session.Session, envelope bool) (*http.Request, error) {
	var body io.Reader
	if r.Body != nil && r.ContentLength != 0 && r.Method != http.MethodGet && r.Method != http.MethodHead {
		// Buffer the body up front. A reader of unknown length makes Go fall
		// back to chunked transfer encoding, and some origins then stall
		// instead of answering: youtubei/v1/player used to sit there until the
		// 30s upstream deadline and come back as a 502.
		limit := p.cfg.MaxAssetBytes
		buf, rerr := io.ReadAll(io.LimitReader(r.Body, limit+1))
		if rerr != nil {
			return nil, fmt.Errorf("read request body: %w", rerr)
		}
		if int64(len(buf)) > limit {
			return nil, fmt.Errorf("request body larger than %d bytes", limit)
		}
		body = bytes.NewReader(buf)
	}
	req, err := http.NewRequestWithContext(ctx, r.Method, upURL.String(), body)
	if err != nil {
		return nil, err
	}
	req.URL = upURL
	req.Host = upURL.Host

	for k, vs := range r.Header {
		if isHopHeader(k) || strings.HasPrefix(strings.ToLower(k), "x-awp-") {
			continue
		}
		switch strings.ToLower(k) {
		case "host", "cookie", "content-length", "accept-encoding", "referer",
			// The shared key is a proxy credential: it must never reach upstream.
			"x-api-key", "x-awp-key":
			continue
		}
		for _, v := range vs {
			req.Header.Add(k, v)
		}
	}
	if ua := p.cfg.UserAgent; ua != "" {
		req.Header.Set("User-Agent", ua)
	}
	if req.Header.Get("User-Agent") == "" {
		req.Header.Set("User-Agent", "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0 Safari/537.36 AllWebProxy/"+config.Version)
	}
	if ref := r.Header.Get("Referer"); ref != "" {
		if u, err := p.unproxyReferer(ref); err == nil {
			req.Header.Set("Referer", u.String())
		}
	}
	if ck := sess.Jar().Cookies(upURL.Host, upURL.Path); len(ck) > 0 {
		var b strings.Builder
		for i, c := range ck {
			if i > 0 {
				b.WriteString("; ")
			}
			b.WriteString(c.Name)
			b.WriteString("=")
			b.WriteString(c.Value)
		}
		req.Header.Set("Cookie", b.String())
	}
	// Content that gets rewritten has to be readable, so ask for gzip only.
	// Everything else is streamed verbatim and keeps the client's encodings.
	if envelope || wantsRewrite(r, upURL) {
		req.Header.Set("Accept-Encoding", "gzip")
	} else if ae := r.Header.Get("Accept-Encoding"); ae != "" {
		req.Header.Set("Accept-Encoding", ae)
	}
	// A page served from the proxy is, as far as the origin is concerned, that
	// origin: replay Origin so CORS and CSRF checks on the far side still pass.
	if o := strings.TrimSpace(r.Header.Get("Origin")); o != "" && !strings.EqualFold(o, "null") {
		req.Header.Set("Origin", upURL.Scheme+"://"+upURL.Host)
	}
	return req, nil
}

func (p *Proxy) unproxyReferer(ref string) (*url.URL, error) {
	u, err := url.Parse(ref)
	if err != nil {
		return nil, err
	}
	idx := strings.Index(u.Path, "/p/")
	if idx < 0 {
		return nil, errors.New("not a proxy url")
	}
	rest := u.Path[idx+3:]
	i := strings.IndexByte(rest, '/')
	if i < 0 {
		return nil, errors.New("malformed proxy url")
	}
	rest = rest[i+1:]
	j := strings.IndexByte(rest, '/')
	host := rest
	path := "/"
	if j >= 0 {
		host = rest[:j]
		path = "/" + rest[j+1:]
	}
	out := &url.URL{Scheme: "https", Host: host, Path: path, RawQuery: u.RawQuery}
	if s := p.store.Get(u.Path[idx+3:][:strings.IndexByte(u.Path[idx+3:], '/')]); s != nil {
		if sch := s.Scheme(host); sch != "" {
			out.Scheme = sch
		}
	}
	return out, nil
}

func isHopHeader(k string) bool {
	switch strings.ToLower(k) {
	case "connection", "proxy-connection", "keep-alive", "proxy-authenticate",
		"proxy-authorization", "te", "trailer", "transfer-encoding", "upgrade":
		return true
	}
	return false
}

// wantsRewrite reports whether the response for this request is likely to be
// rewritten (and therefore must be readable rather than pre-compressed).
func wantsRewrite(r *http.Request, upURL *url.URL) bool {
	if strings.EqualFold(r.Header.Get("Sec-Fetch-Dest"), "document") {
		return true
	}
	if strings.Contains(strings.ToLower(r.Header.Get("Accept")), "text/html") {
		return true
	}
	p := strings.ToLower(upURL.Path)
	return strings.HasSuffix(p, ".css") || strings.HasSuffix(p, ".m3u8") || strings.HasSuffix(p, ".m3u")
}

func isTextual(accept string) bool {
	a := strings.ToLower(accept)
	return strings.Contains(a, "text/") || strings.Contains(a, "json") || strings.Contains(a, "xml") || a == "" || strings.Contains(a, "*/*")
}

func kindOf(ct string) string {
	c := strings.ToLower(strings.TrimSpace(ct))
	if i := strings.IndexByte(c, ';'); i >= 0 {
		c = strings.TrimSpace(c[:i])
	}
	switch {
	case c == "text/html" || c == "application/xhtml+xml":
		return "html"
	case c == "text/css":
		return "css"
	case c == "application/javascript" || c == "text/javascript" || c == "application/x-javascript" || c == "application/ecmascript":
		return "js"
	case c == "application/json" || strings.HasSuffix(c, "+json"):
		return "json"
	case c == "image/svg+xml":
		return "svg"
	case c == "application/xml" || c == "text/xml" || strings.HasSuffix(c, "+xml"):
		return "xml"
	case strings.HasPrefix(c, "text/"):
		return "text"
	}
	return "binary"
}

func isTextKind(kind string) bool {
	switch kind {
	case "html", "css", "js", "json", "svg", "xml", "text":
		return true
	}
	return false
}

func (p *Proxy) serveEnvelope(w http.ResponseWriter, r *http.Request, sess *session.Session, upURL *url.URL, resp *http.Response, kind string, wrap WrapFunc, start time.Time) {
	if !isTextKind(kind) {
		// Binary content is never encrypted: hand the client a static link.
		p.writeEnvelope(w, sess, apiKeyFrom(r.Context()), Envelope{
			Kind:    kind,
			Status:  resp.StatusCode,
			URL:     upURL.String(),
			Target:  wrap(upURL),
			Headers: map[string]string{"content-type": resp.Header.Get("Content-Type")},
		}, nil)
		return
	}
	body, err := readLimited(resp, p.cfg.MaxDocumentBytes)
	if err != nil {
		if errors.Is(err, errTooLarge) {
			p.writeEnvelope(w, sess, apiKeyFrom(r.Context()), Envelope{
				Kind:    kind,
				Status:  resp.StatusCode,
				URL:     upURL.String(),
				Target:  wrap(upURL),
				Headers: map[string]string{"content-type": resp.Header.Get("Content-Type")},
				Size:    -1,
			}, nil)
			return
		}
		p.fail(w, r, http.StatusBadGateway, "read upstream body: "+err.Error())
		return
	}
	switch kind {
	case "html":
		body = RewriteHTML(body, upURL, wrap)
		body = p.injectDoc(r, body, wrap(upURL), false)
	case "css":
		body = RewriteCSS(body, upURL, wrap)
	}
	key := secure.DeriveEnvelopeKey([]byte(apiKeyFrom(r.Context())), sess.Hash)
	ts := time.Now().Unix()
	aad := secure.EnvelopeAAD(secure.EnvelopeVersion, sess.Hash, kind, resp.StatusCode, ts)
	nonce, ct, err := secure.Seal(key, body, aad)
	if err != nil {
		p.fail(w, r, http.StatusInternalServerError, "encrypt failed")
		return
	}
	env := Envelope{
		Kind:   kind,
		Status: resp.StatusCode,
		URL:    upURL.String(),
		TS:     ts,
		Nonce:  secure.B64(nonce),
		CT:     secure.B64(ct),
		Size:   int64(len(body)),
		Headers: map[string]string{
			"content-type": resp.Header.Get("Content-Type"),
		},
	}
	p.writeEnvelope(w, sess, apiKeyFrom(r.Context()), env, nil)
	p.log.Debug("envelope", "url", upURL.String(), "kind", kind, "bytes", len(body), "ms", time.Since(start).Milliseconds())
}

func (p *Proxy) writeEnvelope(w http.ResponseWriter, sess *session.Session, apiKey string, env Envelope, extra map[string]string) {
	env.V = secure.EnvelopeVersion
	env.OK = true
	env.Hash = sess.Hash
	if env.Headers == nil {
		env.Headers = map[string]string{}
	}
	for k, v := range extra {
		env.Headers[k] = v
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(http.StatusOK)
	_ = json.NewEncoder(w).Encode(env)
}

func (p *Proxy) serveStatic(w http.ResponseWriter, r *http.Request, sess *session.Session, upURL *url.URL, resp *http.Response, kind string, wrap WrapFunc, start time.Time) {
	if kind == "html" && !p.cfg.DirectDocuments() {
		p.fail(w, r, http.StatusForbidden, "documents must be requested through the frontend (--documents=envelope)")
		return
	}
	for k, vs := range resp.Header {
		if isHopHeader(k) || isStrippedHeader(k) {
			continue
		}
		for _, v := range vs {
			w.Header().Add(k, v)
		}
	}
	w.Header().Set("Access-Control-Allow-Origin", p.cfg.CORSOrigin)
	w.Header().Set("X-Content-Type-Options", "nosniff")
	if kind == "html" {
		// The proxy path carries the session hash: never leak it to a third
		// party through Referer.
		w.Header().Set("Referrer-Policy", "same-origin")
	}

	needRewrite := kind == "html" || kind == "css" || kind == "hls"
	if !needRewrite {
		w.WriteHeader(resp.StatusCode)
		if r.Method != http.MethodHead {
			_, _ = io.Copy(w, resp.Body)
		}
		p.log.Debug("static", "url", upURL.String(), "status", resp.StatusCode, "ms", time.Since(start).Milliseconds())
		return
	}

	// Stylesheets and playlists may be much larger than a document: they are
	// rewritten the same way but the asset limit applies.
	limit := p.cfg.MaxDocumentBytes
	if kind != "html" && p.cfg.MaxAssetBytes > limit {
		limit = p.cfg.MaxAssetBytes
	}
	if resp.ContentLength > limit && kind != "html" {
		// Too big to rewrite in memory. Hand it over untouched instead of
		// failing: a 3MB stylesheet still has to reach the browser, and the
		// only cost is that its own url() references stay un-rewritten.
		w.WriteHeader(resp.StatusCode)
		if r.Method != http.MethodHead {
			_, _ = io.Copy(w, resp.Body)
		}
		p.log.Warn("passthrough", "url", upURL.String(), "kind", kind, "bytes", resp.ContentLength)
		return
	}
	body, err := readLimited(resp, limit)
	if err != nil {
		if errors.Is(err, errTooLarge) {
			// The body has already been partially consumed, so it cannot be
			// streamed on: say so instead of handing over a truncated document.
			p.fail(w, r, http.StatusBadGateway, "response too large to rewrite (limit "+strconv.FormatInt(limit, 10)+" bytes)")
			return
		}
		p.fail(w, r, http.StatusBadGateway, "read upstream body: "+err.Error())
		return
	}
	switch kind {
	case "html":
		body = RewriteHTML(body, upURL, wrap)
		body = p.injectDoc(r, body, wrap(upURL), true)
	case "css":
		body = RewriteCSS(body, upURL, wrap)
	case "hls":
		body = RewritePlaylist(body, upURL, wrap)
		if !IsPlaylist("", resp.Header.Get("Content-Type")) {
			w.Header().Set("Content-Type", "application/vnd.apple.mpegurl")
		}
	}
	w.Header().Del("Content-Length")
	w.Header().Del("Content-Encoding")
	w.Header().Set("Content-Length", strconv.Itoa(len(body)))
	w.WriteHeader(resp.StatusCode)
	if r.Method != http.MethodHead {
		_, _ = w.Write(body)
	}
	p.log.Debug("rewritten", "url", upURL.String(), "kind", kind, "bytes", len(body), "ms", time.Since(start).Milliseconds())
}

func isStrippedHeader(k string) bool {
	switch strings.ToLower(k) {
	case "content-security-policy", "content-security-policy-report-only", "x-frame-options",
		"strict-transport-security", "clear-site-data", "alt-svc", "report-to", "nel",
		"cross-origin-opener-policy", "cross-origin-embedder-policy", "cross-origin-resource-policy",
		"set-cookie", "set-cookie2", "public-key-pins", "expect-ct", "connection":
		return true
	}
	return false
}

var errTooLarge = errors.New("body too large")

func readLimited(resp *http.Response, limit int64) ([]byte, error) {
	rd, err := decodeBody(resp)
	if err != nil {
		return nil, err
	}
	if rc, ok := rd.(io.Closer); ok {
		defer rc.Close()
	}
	if limit <= 0 {
		limit = 12 << 20
	}
	var buf bytes.Buffer
	n, err := io.Copy(&buf, io.LimitReader(rd, limit+1))
	if err != nil {
		return nil, err
	}
	if n > limit {
		return nil, errTooLarge
	}
	return buf.Bytes(), nil
}

func decodeBody(resp *http.Response) (io.Reader, error) {
	switch strings.ToLower(strings.TrimSpace(resp.Header.Get("Content-Encoding"))) {
	case "gzip", "x-gzip":
		return gzip.NewReader(resp.Body)
	case "deflate":
		return flate.NewReader(resp.Body), nil
	case "br", "zstd":
		return nil, fmt.Errorf("unsupported content-encoding %q", resp.Header.Get("Content-Encoding"))
	}
	return resp.Body, nil
}

func writeCORS(w http.ResponseWriter, origin string) {
	if origin == "" {
		return
	}
	h := w.Header()
	h.Set("Access-Control-Allow-Origin", origin)
	h.Set("Vary", "Origin")
}

// shareSubresource reports whether a request from a share visitor may leave the
// shared host scope. A page in scope is allowed to pull its third-party
// resources (CSS, JS, images, fonts, media segments, XHR/fetch), because almost
// every real site needs a CDN and a strict host scope would break it. Page
// navigations and writes stay inside the scope, so a share link never becomes a
// general purpose proxy.
//
// The browser labels every request, and that label is the only signal we need;
// clients that send no hints at all are treated as navigations (refused).
func shareSubresource(r *http.Request) bool {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		return false
	}
	if strings.EqualFold(strings.TrimSpace(r.Header.Get(headerFetchMode)), "navigate") {
		return false
	}
	if dest := strings.ToLower(strings.TrimSpace(r.Header.Get(headerFetchDest))); dest != "" {
		switch dest {
		case "document", "iframe", "frame", "embed", "object", "fencedframe", "webidentity":
			return false
		}
		return true
	}
	// No Sec-Fetch-Dest at all: browsers always send it (Chrome 76+, Safari 16.4+),
	// so an unlabelled request is a script or a probe, not a page asset. Refuse it
	// rather than guess from Accept, which every Node/curl client sets to "*/*".
	return false
}

func (p *Proxy) fail(w http.ResponseWriter, r *http.Request, status int, msg string) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]any{"ok": false, "error": msg, "status": status})
}

// NewSession is used by the API layer to create a session for a validated URL.
func (p *Proxy) NewSession(hash, uid, startURL, scheme, host string) *session.Session {
	return p.store.Create(hash, uid, startURL, scheme, host)
}
