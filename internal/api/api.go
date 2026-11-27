// Package api exposes the control-plane JSON API used by the frontend.
package api

import (
	"crypto/subtle"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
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
	cfg    *config.Config
	store  *session.Store
	proxy  *proxy.Proxy
	guard  *netguard.Guard
	log    *logx.Logger
	shares *share.Registry
}

// New builds the API server.
func New(cfg *config.Config, store *session.Store, p *proxy.Proxy, log *logx.Logger, shares *share.Registry) *Server {
	if shares == nil {
		shares = share.NewRegistry("")
	}
	return &Server{cfg: cfg, store: store, proxy: p, guard: netguard.New(cfg.AllowPrivate), log: log, shares: shares}
}

// Register mounts all control-plane routes on mux.
//
// The routes live on a private mux so that the whole /api subtree can be wrapped
// with CORS: with --serve=frontend the UI is served from a different origin than
// the backend it talks to, and every call carries an X-Api-Key header, so the
// browser sends a preflight first.
func (s *Server) Register(mux *http.ServeMux) {
	inner := http.NewServeMux()
	inner.HandleFunc("GET /api/health", s.handleHealth)
	inner.HandleFunc("GET /api/info", s.authed(s.handleInfo))
	inner.HandleFunc("POST /api/session", s.authed(s.handleCreateSession))
	inner.HandleFunc("GET /api/session/{hash}", s.authed(s.handleGetSession))
	inner.HandleFunc("DELETE /api/session/{hash}", s.authed(s.handleDeleteSession))
	inner.HandleFunc("GET /api/sessions", s.authed(s.handleListSessions))
	inner.HandleFunc("POST /api/verify", s.authed(s.handleVerify))
	inner.HandleFunc("POST /api/share", s.authed(s.handleCreateShare))
	inner.HandleFunc("GET /api/share/{token}", s.handleGetShare)
	inner.HandleFunc("DELETE /api/share/{token}", s.authed(s.handleDeleteShare))
	inner.HandleFunc("GET /s/{token}", s.handleSharePage)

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
	hash := secure.SessionHash([]byte(s.cfg.Secret), uid, target.String(), nonce)
	sess := s.store.Create(hash, uid, target.String(), target.Scheme, target.Host)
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
	})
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
	ttl := time.Duration(req.TTL) * time.Second
	if ttl <= 0 {
		ttl = share.DefaultTTL
	}
	if ttl < share.MinTTL {
		ttl = share.MinTTL
	}
	if ttl > share.MaxTTL {
		ttl = share.MaxTTL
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
		V:     share.Version,
		UID:   uid,
		URL:   target.String(),
		Nonce: nonce,
		Host:  target.Host,
		Exp:   time.Now().Add(ttl).Unix(),
		Key:   linkKey,
	}
	token, err := g.Encode([]byte(s.cfg.Secret))
	if err != nil {
		s.writeErr(w, http.StatusInternalServerError, "cannot sign share link")
		return
	}
	sess := s.ensureShareSession(g)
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
func (s *Server) ensureShareSession(g *share.Grant) *session.Session {
	hash := secure.SessionHash([]byte(s.cfg.Secret), g.UID, g.URL, g.Nonce)
	scheme := "https"
	if u, err := url.Parse(g.URL); err == nil && u.Scheme != "" {
		scheme = u.Scheme
	}
	return s.store.CreateShared(hash, g.UID, g.URL, scheme, g.Host, g.Key, g.ExpiresAt())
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
	sess := s.ensureShareSession(g)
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
	sess := s.ensureShareSession(g)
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
