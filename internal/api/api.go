// Package api exposes the control-plane JSON API used by the frontend.
package api

import (
	"crypto/subtle"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"allwebproxy/internal/config"
	"allwebproxy/internal/logx"
	"allwebproxy/internal/netguard"
	"allwebproxy/internal/proxy"
	"allwebproxy/internal/secure"
	"allwebproxy/internal/session"
	"allwebproxy/internal/share"
	"allwebproxy/web"
)

// Server holds the dependencies of the control plane.
type Server struct {
	cfg        *config.Config
	store      *session.Store
	proxy      *proxy.Proxy
	guard      *netguard.Guard
	log        *logx.Logger
	shares     *share.Registry
	cookieBank *share.CookieBank
	catalog    catalogCache
	// shareStore tracks the links this server handed out, so they can be listed,
	// revoked and reaped; reaper holds the automatic clean up settings.
	shareStore *share.Store
	reaper     *share.Reaper
	guest      *share.GuestSettings
}

// New builds the API server.
func New(cfg *config.Config, store *session.Store, p *proxy.Proxy, log *logx.Logger, shares *share.Registry) *Server {
	if shares == nil {
		shares = share.NewRegistry("")
	}
	// An empty state dir keeps every store in memory: tests and a stateless run
	// must not drop shares.json into the working directory.
	stateFile := func(name string) string {
		if strings.TrimSpace(cfg.StateDir) == "" {
			return ""
		}
		return filepath.Join(cfg.StateDir, name)
	}
	return &Server{
		cfg: cfg, store: store, proxy: p, guard: netguard.New(cfg.AllowPrivate), log: log, shares: shares,
		cookieBank: share.NewCookieBank(stateFile("share-cookies.json")),
		shareStore: share.NewStore(stateFile("shares.json")),
		reaper:     share.NewReaper(stateFile("reaper.json")),
		guest:      share.NewGuestSettings(stateFile("guest.json")),
	}
}

// Register mounts all control-plane routes on mux.
//
// The routes live on a private mux so that the whole /api subtree can be wrapped
// with CORS: with --serve=frontend the UI is served from a different origin than
// the backend it talks to, and every call carries an X-Api-Key header, so the
// browser sends a preflight first.
func (s *Server) Register(mux *http.ServeMux) {
	// The proxy needs the live policy, so hand it a callback rather than a copy.
	if s.proxy != nil && s.guest != nil {
		s.proxy.SetGuestPolicy(func() bool { return s.guest.Get().Enabled })
	}
	inner := http.NewServeMux()
	inner.HandleFunc("GET /api/health", s.handleHealth)
	inner.HandleFunc("GET /api/info", s.authed(s.handleInfo))
	inner.HandleFunc("POST /api/session", s.authed(s.handleCreateSession))
	inner.HandleFunc("GET /api/session/{hash}", s.authed(s.handleGetSession))
	inner.HandleFunc("DELETE /api/session/{hash}", s.authed(s.handleDeleteSession))
	inner.HandleFunc("GET /api/sessions", s.authed(s.handleListSessions))
	inner.HandleFunc("GET /api/scripts", s.authed(s.handleScriptCatalog))
	inner.HandleFunc("POST /api/scripts/fetch", s.authed(s.handleScriptFetch))
	inner.HandleFunc("GET /api/session/{hash}/cookies", s.authed(s.handleGetCookies))
	inner.HandleFunc("PUT /api/session/{hash}/cookies", s.authed(s.handlePutCookies))
	inner.HandleFunc("DELETE /api/session/{hash}/cookies", s.authed(s.handleDeleteCookies))
	inner.HandleFunc("POST /api/verify", s.authed(s.handleVerify))
	inner.HandleFunc("POST /api/share", s.authed(s.handleCreateShare))
	inner.HandleFunc("GET /api/share/{token}", s.handleGetShare)
	inner.HandleFunc("DELETE /api/share/{token}", s.authed(s.handleDeleteShare))
	inner.HandleFunc("GET /s/{token}", s.handleSharePage)

	// Share management: the API key lists the caller's own links; the admin key
	// sees and deletes everything and configures the reaper.
	inner.HandleFunc("GET /api/shares", s.authed(s.handleListShares))
	inner.HandleFunc("DELETE /api/shares/{id}", s.authed(s.handleDeleteOwnShare))
	inner.HandleFunc("GET /api/admin/shares", s.admin(s.handleAdminListShares))
	inner.HandleFunc("DELETE /api/admin/shares/{id}", s.admin(s.handleAdminDeleteShare))
	inner.HandleFunc("GET /api/admin/guest", s.admin(s.handleGetGuestPolicy))
	inner.HandleFunc("PUT /api/admin/guest", s.admin(s.handlePutGuestPolicy))
	inner.HandleFunc("GET /api/share/{token}/cookies", s.handleShareCookies)
	inner.HandleFunc("PUT /api/share/{token}/cookies", s.handleShareCookies)
	inner.HandleFunc("GET /api/admin/reaper", s.admin(s.handleGetReaper))
	inner.HandleFunc("PUT /api/admin/reaper", s.admin(s.handlePutReaper))
	inner.HandleFunc("POST /api/admin/reap", s.admin(s.handleReapNow))

	mux.Handle("/api/", corsWrap(s.cfg.CORSOrigin, inner))
	mux.Handle("/s/", inner)
}

// corsWrap answers CORS preflights and stamps the allow-origin header on every
// control-plane response.
func corsWrap(origin string, next http.Handler) http.Handler {
	if strings.TrimSpace(origin) == "" {
		origin = "*"
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("Access-Control-Allow-Origin", origin)
		h.Set("Access-Control-Expose-Headers", "Content-Type")
		if r.Method == http.MethodOptions {
			h.Set("Access-Control-Allow-Methods", "GET, HEAD, POST, PUT, PATCH, DELETE, OPTIONS")
			if want := strings.TrimSpace(r.Header.Get("Access-Control-Request-Headers")); want != "" {
				h.Set("Access-Control-Allow-Headers", want)
			} else {
				h.Set("Access-Control-Allow-Headers", "Content-Type, Authorization, X-Api-Key, X-Awp-Key, X-Awp-Share, X-Awp-UID")
			}
			h.Set("Access-Control-Max-Age", "600")
			w.WriteHeader(http.StatusNoContent)
			return
		}
		next.ServeHTTP(w, r)
	})
}

// ---- auth -----------------------------------------------------------------

func (s *Server) presentedKey(r *http.Request) string {
	if v := strings.TrimSpace(r.Header.Get(proxy.HeaderAPIKey)); v != "" {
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
	if v := r.URL.Query().Get("key"); v != "" {
		return strings.TrimSpace(v)
	}
	return ""
}

func (s *Server) keyValid(key string) bool {
	if key == "" {
		return false
	}
	for _, candidate := range s.cfg.APIKeys {
		if subtle.ConstantTimeCompare([]byte(candidate), []byte(key)) == 1 {
			return true
		}
	}
	return false
}

type authedHandler func(w http.ResponseWriter, r *http.Request, key string)

func (s *Server) authed(h authedHandler) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		key := s.presentedKey(r)
		if !s.keyValid(key) {
			s.writeErr(w, http.StatusUnauthorized, "invalid or missing api key")
			return
		}
		// Make the key available to the proxy layer for envelope key derivation.
		r = r.WithContext(proxy.WithAPIKey(r.Context(), key))
		h(w, r, key)
	}
}

// ---- helpers --------------------------------------------------------------

func (s *Server) writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func (s *Server) writeErr(w http.ResponseWriter, status int, msg string) {
	s.writeJSON(w, status, map[string]any{"ok": false, "error": msg, "status": status})
}

func (s *Server) writeOK(w http.ResponseWriter, v map[string]any) {
	if v == nil {
		v = map[string]any{}
	}
	v["ok"] = true
	s.writeJSON(w, http.StatusOK, v)
}

// ---- handlers -------------------------------------------------------------

func (s *Server) handleHealth(w http.ResponseWriter, r *http.Request) {
	s.writeJSON(w, http.StatusOK, map[string]any{
		"ok":       true,
		"version":  config.Version,
		"uptime":   int64(time.Since(startedAt).Seconds()),
		"sessions": s.store.Len(),
	})
}

var startedAt = time.Now()

func (s *Server) handleInfo(w http.ResponseWriter, r *http.Request, key string) {
	s.writeOK(w, map[string]any{
		"version":         config.Version,
		"base":            s.proxy.BaseURL(r),
		"envelopeVersion": secure.EnvelopeVersion,
		"documents":       s.cfg.Documents,
		"serve":           s.cfg.Serve,
		"contentBase":     s.cfg.ContentBase,
		"rawDocuments":    s.cfg.RawDocuments,
		"allowPrivate":    s.cfg.AllowPrivate,
		"strictHosts":     s.cfg.StrictHosts,
		"sessionTTL":      int64(s.cfg.SessionTTL.Seconds()),
		"maxSessions":     s.cfg.MaxSessions,
		"maxDocument":     s.cfg.MaxDocumentBytes,
		"maxAsset":        s.cfg.MaxAssetBytes,
		"sessions":        s.store.Len(),
	})
}

type createSessionRequest struct {
	UID   string `json:"uid"`
	URL   string `json:"url"`
	Nonce string `json:"nonce"`
	// Fp is the quantised browser fingerprint (hex, no IP address). When it is
	// present the session hash binds to it and to the UTC day, which makes a
	// leaked link useless from another browser profile and after the grace day.
	Fp string `json:"fp"`
}

func (s *Server) handleCreateSession(w http.ResponseWriter, r *http.Request, key string) {
	var req createSessionRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&req); err != nil {
		s.writeErr(w, http.StatusBadRequest, "invalid json body")
		return
	}
	uid := strings.TrimSpace(req.UID)
	if uid == "" {
		s.writeErr(w, http.StatusBadRequest, "uid is required")
		return
	}
	if len(uid) > 256 {
		s.writeErr(w, http.StatusBadRequest, "uid too long")
		return
	}
	target, err := normalizeTarget(req.URL)
	if err != nil {
		s.writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	if err := s.guard.CheckURL(target); err != nil {
		s.writeErr(w, http.StatusForbidden, err.Error())
		return
	}
	nonce := strings.TrimSpace(req.Nonce)
	if nonce == "" {
		if v, err := secure.RandomToken(9); err == nil {
			nonce = v
		} else {
			nonce = strconv.FormatInt(time.Now().UnixNano(), 36)
		}
	}
	fp, err := normalizeFingerprint(req.Fp)
	if err != nil {
		s.writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	var hash string
	var bucket int64
	if fp != "" {
		bucket = secure.DayBucket(time.Now())
		hash = secure.SessionHashV2([]byte(s.cfg.Secret), fp, target.String(), nonce, bucket)
	} else {
		hash = secure.SessionHash([]byte(s.cfg.Secret), uid, target.String(), nonce)
	}
	sess := s.store.Create(hash, uid, target.String(), target.Scheme, target.Host)
	if fp != "" {
		sess.SetFingerprint(fp, bucket)
	}
	base := s.proxy.BaseURL(r)
	entry := proxyEntry(base, hash, target)
	s.log.Info("session created", "hash", hash, "uid", uid, "target", target.String())
	s.writeOK(w, map[string]any{
		"hash":      hash,
		"uid":       uid,
		"nonce":     nonce,
		"url":       target.String(),
		"host":      target.Host,
		"proxyBase": base + "/p/" + hash + "/",
		"entry":     entry,
		"expiresAt": sess.Expires.Unix(),
		"bucket":    bucket,
		"bound":     fp != "",
	})
}

// normalizeFingerprint validates the browser fingerprint a page sends: lower
// case hex, 16..128 characters. An empty value means the client does not send
// one, in which case the legacy (uid based) hash is used.
func normalizeFingerprint(raw string) (string, error) {
	fp := strings.ToLower(strings.TrimSpace(raw))
	if fp == "" {
		return "", nil
	}
	if len(fp) < 16 || len(fp) > 128 {
		return "", errString("fp must be 16..128 hex characters")
	}
	for _, c := range fp {
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return "", errString("fp must be hex")
		}
	}
	return fp, nil
}

func normalizeTarget(raw string) (*url.URL, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil, errString("url is required")
	}
	if !strings.Contains(raw, "://") {
		raw = "https://" + raw
	}
	u, err := url.Parse(raw)
	if err != nil {
		return nil, errString("invalid url")
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return nil, errString("only http and https are supported")
	}
	if u.Host == "" {
		return nil, errString("url has no host")
	}
	if u.Path == "" {
		u.Path = "/"
	}
	return u, nil
}

type errString string

func (e errString) Error() string { return string(e) }

func (s *Server) handleGetSession(w http.ResponseWriter, r *http.Request, key string) {
	hash := r.PathValue("hash")
	sess := s.store.Peek(hash)
	if sess == nil {
		s.writeErr(w, http.StatusNotFound, "session not found")
		return
	}
	s.writeOK(w, map[string]any{
		"hash":      sess.Hash,
		"uid":       sess.UID,
		"url":       sess.StartURL,
		"createdAt": sess.Created.Unix(),
		"expiresAt": sess.Expires.Unix(),
		"hits":      sess.Hits(),
		"hosts":     sess.Hosts(),
	})
}

func (s *Server) handleDeleteSession(w http.ResponseWriter, r *http.Request, key string) {
	hash := r.PathValue("hash")
	if s.store.Delete(hash) {
		s.writeOK(w, map[string]any{"deleted": hash})
		return
	}
	s.writeErr(w, http.StatusNotFound, "session not found")
}

func (s *Server) handleListSessions(w http.ResponseWriter, r *http.Request, key string) {
	uid := strings.TrimSpace(r.URL.Query().Get("uid"))
	list := s.store.List(uid)
	sort.Slice(list, func(i, j int) bool { return list[i].Created.After(list[j].Created) })
	out := make([]map[string]any, 0, len(list))
	for _, sess := range list {
		row := map[string]any{
			"hash":      sess.Hash,
			"uid":       sess.UID,
			"url":       sess.StartURL,
			"createdAt": sess.Created.Unix(),
			"expiresAt": sess.Expires.Unix(),
			"hits":      sess.Hits(),
		}
		if sess.Shared {
			row["shared"] = true
			row["shareHost"] = sess.ShareHost
			row["shareExpiresAt"] = sess.ShareExp.Unix()
		}
		out = append(out, row)
	}
	s.writeOK(w, map[string]any{"sessions": out, "count": len(out)})
}

func (s *Server) handleVerify(w http.ResponseWriter, r *http.Request, key string) {
	s.writeOK(w, map[string]any{"version": config.Version, "base": s.proxy.BaseURL(r)})
}

// ---- share links ---------------------------------------------------------

func toShareCookies(in []session.StoredCookie) []share.Cookie {
	out := make([]share.Cookie, 0, len(in))
	for _, c := range in {
		out = append(out, share.Cookie{
			Name: c.Name, Value: c.Value, Domain: c.Domain, Path: c.Path,
			Expires: c.Expires, MaxAge: c.MaxAge, Secure: c.Secure,
			HTTPOnly: c.HTTPOnly, HostOnly: c.HostOnly,
		})
	}
	return out
}

func fromShareCookies(in []share.Cookie) []session.StoredCookie {
	out := make([]session.StoredCookie, 0, len(in))
	for _, c := range in {
		out = append(out, session.StoredCookie{
			Name: c.Name, Value: c.Value, Domain: c.Domain, Path: c.Path,
			Expires: c.Expires, MaxAge: c.MaxAge, Secure: c.Secure,
			HTTPOnly: c.HTTPOnly, HostOnly: c.HostOnly,
		})
	}
	return out
}

type cookiePutRequest struct {
	Host    string                 `json:"host"`
	Cookies []session.StoredCookie `json:"cookies"`
}

// handleGetCookies exposes the session cookie jar to the owner of the API key.
// The browser-side vault uses it to show what a site stored and to carry those
// cookies to another backend or device.
func (s *Server) handleGetCookies(w http.ResponseWriter, r *http.Request, key string) {
	sess := s.store.Peek(r.PathValue("hash"))
	if sess == nil {
		s.writeErr(w, http.StatusNotFound, "session not found")
		return
	}
	jar := sess.Jar()
	s.writeOK(w, map[string]any{
		"hosts":   jar.Hosts(),
		"cookies": jar.Export(),
	})
}

func (s *Server) handlePutCookies(w http.ResponseWriter, r *http.Request, key string) {
	sess := s.store.Peek(r.PathValue("hash"))
	if sess == nil {
		s.writeErr(w, http.StatusNotFound, "session not found")
		return
	}
	var req cookiePutRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&req); err != nil {
		s.writeErr(w, http.StatusBadRequest, "invalid json body")
		return
	}
	host := strings.TrimSpace(req.Host)
	if host == "" {
		s.writeErr(w, http.StatusBadRequest, "host is required")
		return
	}
	if len(req.Cookies) > 200 {
		s.writeErr(w, http.StatusBadRequest, "too many cookies")
		return
	}
	sess.Jar().ReplaceHost(host, req.Cookies)
	s.writeOK(w, map[string]any{"host": host, "count": len(req.Cookies)})
}

func (s *Server) handleDeleteCookies(w http.ResponseWriter, r *http.Request, key string) {
	sess := s.store.Peek(r.PathValue("hash"))
	if sess == nil {
		s.writeErr(w, http.StatusNotFound, "session not found")
		return
	}
	host := strings.TrimSpace(r.URL.Query().Get("host"))
	if host == "" {
		sess.Jar().Clear()
		s.writeOK(w, map[string]any{"cleared": true})
		return
	}
	removed := sess.Jar().DeleteHost(host)
	s.writeOK(w, map[string]any{"host": host, "removed": removed})
}

// proxyEntry builds the first proxy URL of a session for a target.
func proxyEntry(base, hash string, target *url.URL) string {
	entry := base + "/p/" + hash + "/" + target.Host + target.EscapedPath()
	if target.RawQuery != "" {
		entry += "?" + target.RawQuery
	}
	return entry
}

type createShareRequest struct {
	UID   string `json:"uid"`
	URL   string `json:"url"`
	TTL   int64  `json:"ttl"`
	Nonce string `json:"nonce"`
	// Source is the sharer's live session hash; used to snapshot its cookies
	// when Carry is set.
	Source string `json:"source"`
	Carry  bool   `json:"carryCookies"`
}

func (s *Server) handleCreateShare(w http.ResponseWriter, r *http.Request, key string) {
	var req createShareRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&req); err != nil {
		s.writeErr(w, http.StatusBadRequest, "invalid json body")
		return
	}
	uid := strings.TrimSpace(req.UID)
	if uid == "" {
		s.writeErr(w, http.StatusBadRequest, "uid is required")
		return
	}
	if len(uid) > 256 {
		s.writeErr(w, http.StatusBadRequest, "uid too long")
		return
	}
	target, err := normalizeTarget(req.URL)
	if err != nil {
		s.writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	if err := s.guard.CheckURL(target); err != nil {
		s.writeErr(w, http.StatusForbidden, err.Error())
		return
	}
	// ttl == 0 is the explicit "never expires" request; a negative or missing
	// value falls back to the default lifetime. Anything else is clamped.
	var exp int64
	switch {
	case req.TTL == 0:
		exp = 0
	case req.TTL < 0:
		exp = time.Now().Add(share.DefaultTTL).Unix()
	default:
		ttl := time.Duration(req.TTL) * time.Second
		if ttl < share.MinTTL {
			ttl = share.MinTTL
		}
		if ttl > share.MaxTTL {
			ttl = share.MaxTTL
		}
		exp = time.Now().Add(ttl).Unix()
	}
	nonce := strings.TrimSpace(req.Nonce)
	if nonce == "" {
		if v, err := secure.RandomToken(9); err == nil {
			nonce = v
		} else {
			nonce = strconv.FormatInt(time.Now().UnixNano(), 36)
		}
	}
	linkKey, err := secure.RandomToken(32)
	if err != nil {
		s.writeErr(w, http.StatusInternalServerError, "cannot generate share secret")
		return
	}
	g := &share.Grant{
		V:      share.Version,
		UID:    uid,
		URL:    target.String(),
		Nonce:  nonce,
		Host:   target.Host,
		Exp:    exp,
		Key:    linkKey,
		Cookie: req.Carry,
	}
	token, err := g.Encode([]byte(s.cfg.Secret))
	if err != nil {
		s.writeErr(w, http.StatusInternalServerError, "cannot sign share link")
		return
	}
	if g.Cookie {
		source := strings.TrimSpace(req.Source)
		if source == "" {
			s.writeErr(w, http.StatusBadRequest, "carryCookies needs the source session hash")
			return
		}
		src := s.store.Peek(source)
		if src == nil {
			s.writeErr(w, http.StatusNotFound, "source session unknown or expired")
			return
		}
		snap := toShareCookies(src.Jar().SnapshotHost(g.Host))
		if len(snap) == 0 {
			s.writeErr(w, http.StatusBadRequest, "this session has no cookies for "+g.Host)
			return
		}
		if err := s.cookieBank.Save(share.ID(token), g.Host, snap, g.ExpiresAt()); err != nil {
			s.log.Warn("share cookie snapshot not persisted", "err", err.Error())
		}
	}
	// Track the link so it can be listed, revoked and reaped later.
	if err := s.shareStore.Put(share.Record{
		ID: share.ID(token), Token: token, UID: uid, URL: target.String(), Host: target.Host,
		Created: time.Now().Unix(), Exp: exp, LastSeen: time.Now().Unix(), Cookies: g.Cookie,
	}); err != nil {
		s.log.Warn("share record not persisted", "err", err.Error())
	}
	sess := s.ensureShareSession(g, token)
	s.log.Info("share created", "hash", sess.Hash, "uid", uid, "target", target.String(),
		"expires", g.ExpiresAt().Format(time.RFC3339))
	out := s.shareInfo(r, g, sess, token)
	out["token"] = token
	s.writeOK(w, out)
}

// shareInfo is the payload both the JSON API and the /s/{token} page return:
// everything a visitor needs to drive the proxy, and nothing else.
func (s *Server) shareInfo(r *http.Request, g *share.Grant, sess *session.Session, token string) map[string]any {
	base := s.proxy.BaseURL(r)
	entry := ""
	if target, err := url.Parse(g.URL); err == nil {
		entry = proxyEntry(base, sess.Hash, target)
	}
	return map[string]any{
		"hash":      sess.Hash,
		"uid":       g.UID,
		"url":       g.URL,
		"host":      g.Host,
		"proxyBase": base + "/p/" + sess.Hash + "/",
		"entry":     entry,
		"expiresAt": g.Exp,
		"never":     g.NeverExpires(),
		"cookies":   g.Cookie,
		"shareId":   share.ID(token),
		"guest":     s.guest.Get().Enabled,
		"link":      s.shareLink(r, token),
		"share": map[string]any{
			"token":     token,
			"secret":    g.Key,
			"expiresAt": g.Exp,
			"host":      g.Host,
			"url":       g.URL,
		},
	}
}

func (s *Server) shareLink(r *http.Request, token string) string {
	return s.proxy.BaseURL(r) + "/s/" + token
}

// ensureShareSession recreates the session behind a grant. The hash is derived
// from the grant, so every visitor of the same link lands on the same session.
func (s *Server) ensureShareSession(g *share.Grant, token string) *session.Session {
	// Every visit through /s/ or the share API counts as activity for the reaper.
	s.shareStore.Touch(share.ID(token))
	hash := secure.SessionHash([]byte(s.cfg.Secret), g.UID, g.URL, g.Nonce)
	scheme := "https"
	if u, err := url.Parse(g.URL); err == nil && u.Scheme != "" {
		scheme = u.Scheme
	}
	sessExp := g.ExpiresAt()
	if g.NeverExpires() {
		// An unlimited link must not die with the session TTL.
		sessExp = time.Now().Add(10 * 365 * 24 * time.Hour)
	}
	sess := s.store.CreateShared(hash, g.UID, g.URL, scheme, g.Host, g.Key, sessExp)
	if g.Cookie && len(sess.Jar().SnapshotHost(g.Host)) == 0 {
		if snap := s.cookieBank.Load(share.ID(token)); len(snap) > 0 {
			sess.Jar().ReplaceHost(g.Host, fromShareCookies(snap))
		}
	}
	return sess
}

func (s *Server) handleGetShare(w http.ResponseWriter, r *http.Request) {
	token := r.PathValue("token")
	g, err := share.Decode([]byte(s.cfg.Secret), token)
	if err != nil {
		s.writeShareErr(w, err)
		return
	}
	if s.shares.IsRevoked(share.ID(token)) {
		s.writeShareErr(w, share.ErrRevoked)
		return
	}
	sess := s.ensureShareSession(g, token)
	s.writeOK(w, s.shareInfo(r, g, sess, token))
}

func (s *Server) handleDeleteShare(w http.ResponseWriter, r *http.Request, key string) {
	token := r.PathValue("token")
	g, err := share.Parse([]byte(s.cfg.Secret), token)
	if err != nil {
		s.writeShareErr(w, err)
		return
	}
	if err := s.shares.Revoke(share.ID(token), g.Exp); err != nil {
		s.log.Warn("share revoke not persisted", "err", err.Error())
	}
	hash := secure.SessionHash([]byte(s.cfg.Secret), g.UID, g.URL, g.Nonce)
	s.store.Delete(hash)
	// A revoked link must not leave the sharer's cookies lying around.
	s.cookieBank.Delete(share.ID(token))
	s.shareStore.Delete(share.ID(token))
	s.log.Info("share revoked", "hash", hash, "uid", g.UID, "target", g.URL)
	s.writeOK(w, map[string]any{"revoked": share.ID(token), "hash": hash})
}

// handleSharePage serves the SPA shell with the grant baked in, so a visitor
// never has to paste a key.
func (s *Server) handleSharePage(w http.ResponseWriter, r *http.Request) {
	token := r.PathValue("token")
	g, err := share.Decode([]byte(s.cfg.Secret), token)
	if err != nil {
		title, detail, status := "分享链接无效", "链接格式不正确，或签名校验失败。", http.StatusForbidden
		if errors.Is(err, share.ErrExpired) {
			title, detail, status = "分享链接已过期", "该链接的有效期已经结束。", http.StatusGone
		}
		s.writeSharePage(w, status, web.ShareError(title, detail))
		return
	}
	if s.shares.IsRevoked(share.ID(token)) {
		s.writeSharePage(w, http.StatusGone, web.ShareError("分享链接已被撤销", "分享者收回了这个链接。"))
		return
	}
	sess := s.ensureShareSession(g, token)
	if !s.cfg.ServeUI() {
		// A backend-only deployment has no app shell: send the visitor
		// straight to the proxied entry document instead.
		http.Redirect(w, r, s.proxy.ProxyBase(r, sess.Hash, g.Host), http.StatusFound)
		return
	}
	payload, err := json.Marshal(s.shareInfo(r, g, sess, token))
	if err != nil {
		http.Error(w, "cannot build share payload", http.StatusInternalServerError)
		return
	}
	doc, err := web.ShareDocument(payload)
	if err != nil {
		http.Error(w, "share page unavailable", http.StatusInternalServerError)
		return
	}
	s.writeSharePage(w, http.StatusOK, doc)
}

func (s *Server) writeSharePage(w http.ResponseWriter, status int, body []byte) {
	h := w.Header()
	h.Set("Content-Type", "text/html; charset=utf-8")
	h.Set("Cache-Control", "no-store")
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("Referrer-Policy", "no-referrer")
	w.WriteHeader(status)
	_, _ = w.Write(body)
}

func (s *Server) writeShareErr(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, share.ErrExpired):
		s.writeErr(w, http.StatusGone, err.Error())
	case errors.Is(err, share.ErrRevoked):
		s.writeErr(w, http.StatusGone, err.Error())
	default:
		s.writeErr(w, http.StatusForbidden, "invalid share link")
	}
}
