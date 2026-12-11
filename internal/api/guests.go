package api

import (
	"crypto/hmac"
	"encoding/json"
	"net/http"
	"strings"

	"allwebproxy/internal/proxy"
	"allwebproxy/internal/session"
	"allwebproxy/internal/share"
)

// handleGetGuestPolicy reports the visitor policy (admin only).
func (s *Server) handleGetGuestPolicy(w http.ResponseWriter, r *http.Request, key string) {
	cfg := s.guest.Get()
	s.writeOK(w, map[string]any{
		"enabled": cfg.Enabled,
		"effects": []string{
			"访客可以离开分享的站点去读别的页面",
			"访客可以在自己的浏览器里保存目标站点设置的 Cookie",
			"换一条指向同一站点的分享链接时，访客可以接续这些 Cookie",
		},
	})
}

func (s *Server) handlePutGuestPolicy(w http.ResponseWriter, r *http.Request, key string) {
	var req struct {
		Enabled *bool `json:"enabled"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<16)).Decode(&req); err != nil {
		s.writeErr(w, http.StatusBadRequest, "invalid json body")
		return
	}
	cfg := s.guest.Get()
	if req.Enabled != nil {
		cfg.Enabled = *req.Enabled
	}
	if err := s.guest.Set(cfg); err != nil {
		s.writeErr(w, http.StatusInternalServerError, "cannot persist the guest policy")
		return
	}
	s.log.Info("guest policy updated", "enabled", cfg.Enabled)
	s.writeOK(w, map[string]any{"enabled": cfg.Enabled})
}

// shareGrant authenticates a visitor by the link secret, the same credential the
// envelope uses. It also refuses revoked and expired links.
func (s *Server) shareGrant(r *http.Request) (*share.Grant, string, error) {
	token := r.PathValue("token")
	g, err := share.Decode([]byte(s.cfg.Secret), token)
	if err != nil {
		return nil, "", err
	}
	if s.shares.IsRevoked(share.ID(token)) {
		return nil, "", share.ErrRevoked
	}
	presented := strings.TrimSpace(r.Header.Get(proxy.HeaderShare))
	if !hmac.Equal([]byte(presented), []byte(g.Key)) {
		return nil, "", share.ErrBadToken
	}
	return g, token, nil
}

// handleShareCookies lets a visitor read and write the cookie jar of the site
// behind the link, so their browser can keep and restore it.
func (s *Server) handleShareCookies(w http.ResponseWriter, r *http.Request) {
	g, token, err := s.shareGrant(r)
	if err != nil {
		s.writeShareErr(w, err)
		return
	}
	sess := s.ensureShareSession(g, token)
	switch r.Method {
	case http.MethodGet:
		s.writeOK(w, map[string]any{
			"host":    g.Host,
			"cookies": sess.Jar().SnapshotHost(g.Host),
		})
	case http.MethodPut:
		var req struct {
			Cookies []session.StoredCookie `json:"cookies"`
		}
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&req); err != nil {
			s.writeErr(w, http.StatusBadRequest, "invalid json body")
			return
		}
		if len(req.Cookies) > 200 {
			s.writeErr(w, http.StatusBadRequest, "too many cookies")
			return
		}
		sess.Jar().ReplaceHost(g.Host, req.Cookies)
		s.writeOK(w, map[string]any{"host": g.Host, "count": len(req.Cookies)})
	default:
		w.Header().Set("Allow", "GET, PUT")
		s.writeErr(w, http.StatusMethodNotAllowed, "method not allowed")
	}
}
