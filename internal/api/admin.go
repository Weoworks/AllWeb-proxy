package api

import (
	"context"
	"crypto/hmac"
	"encoding/json"
	"net/http"
	"strings"
	"time"

	"allwebproxy/internal/proxy"
	"allwebproxy/internal/secure"
	"allwebproxy/internal/share"
)

// headerAdminKey is the credential for the management endpoints.
const headerAdminKey = "X-Admin-Key"

// admin wraps a handler that needs the admin key. When no admin key is
// configured the whole surface stays closed instead of silently open.
func (s *Server) admin(next func(http.ResponseWriter, *http.Request, string)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		want := strings.TrimSpace(s.cfg.AdminKey)
		if want == "" {
			s.writeErr(w, http.StatusForbidden, "admin api is disabled (start the server with --admin-key)")
			return
		}
		got := strings.TrimSpace(r.Header.Get(headerAdminKey))
		if got == "" {
			got = strings.TrimSpace(r.Header.Get(proxy.HeaderAPIKey))
		}
		if !hmac.Equal([]byte(got), []byte(want)) {
			s.writeErr(w, http.StatusUnauthorized, "admin key required")
			return
		}
		next(w, r, got)
	}
}

// shareView is the wire form of one managed link: no secret material, but
// enough to open or copy it again.
type shareView struct {
	ID       string  `json:"id"`
	UID      string  `json:"uid"`
	URL      string  `json:"url"`
	Host     string  `json:"host"`
	Created  int64   `json:"createdAt"`
	Exp      int64   `json:"expiresAt"`
	Never    bool    `json:"never"`
	LastSeen int64   `json:"lastSeenAt"`
	IdleDays float64 `json:"idleDays"`
	Hits     int64   `json:"hits"`
	Cookies  bool    `json:"cookies"`
	Visitors int     `json:"visitors"`
	Link     string  `json:"link,omitempty"`
}

func (s *Server) viewOf(r *http.Request, rec share.Record, withToken bool) shareView {
	now := time.Now()
	_, unlimited := rec.Remaining(now)
	v := shareView{
		ID: rec.ID, UID: rec.UID, URL: rec.URL, Host: rec.Host,
		Created: rec.Created, Exp: rec.Exp, Never: unlimited,
		LastSeen: rec.LastSeen,
		IdleDays: float64(int64(rec.IdleFor(now).Hours()/24*10)) / 10,
		Hits:     rec.Hits, Cookies: rec.Cookies,
	}
	// Visitors live on the session, so resolve the link back to it.
	if g, err := share.Parse([]byte(s.cfg.Secret), rec.Token); err == nil {
		hash := secure.SessionHash([]byte(s.cfg.Secret), g.UID, g.URL, g.Nonce)
		if sess := s.store.Peek(hash); sess != nil {
			v.Visitors = sess.VisitorCount()
		}
	}
	if withToken && rec.Token != "" {
		v.Link = s.shareLink(r, rec.Token)
	}
	return v
}

// handleListShares returns the links created for one visitor identity. The uid
// is a filter, not a credential: the API key is what authorises the call.
func (s *Server) handleListShares(w http.ResponseWriter, r *http.Request, key string) {
	uid := strings.TrimSpace(r.URL.Query().Get("uid"))
	if uid == "" {
		s.writeErr(w, http.StatusBadRequest, "uid is required")
		return
	}
	recs := s.shareStore.List(uid)
	out := make([]shareView, 0, len(recs))
	for _, rec := range recs {
		out = append(out, s.viewOf(r, rec, true))
	}
	s.writeOK(w, map[string]any{"uid": uid, "shares": out, "count": len(out)})
}

// handleDeleteOwnShare lets the holder of the API key revoke a link by id, which
// is what the share panel uses (it never has to keep the raw token around).
func (s *Server) handleDeleteOwnShare(w http.ResponseWriter, r *http.Request, key string) {
	id := strings.TrimSpace(r.PathValue("id"))
	rec, ok := s.shareStore.Get(id)
	if !ok {
		s.writeErr(w, http.StatusNotFound, "share not found")
		return
	}
	s.revokeRecord(rec)
	s.writeOK(w, map[string]any{"deleted": rec.ID})
}

// revokeRecord blacklists the token, drops the cookie snapshot and deletes the
// proxied session behind the link.
func (s *Server) revokeRecord(rec share.Record) {
	if err := s.shares.Revoke(rec.ID, rec.Exp); err != nil {
		s.log.Warn("share revoke not persisted", "err", err.Error())
	}
	s.cookieBank.Delete(rec.ID)
	if g, err := share.Parse([]byte(s.cfg.Secret), rec.Token); err == nil {
		hash := secure.SessionHash([]byte(s.cfg.Secret), g.UID, g.URL, g.Nonce)
		s.store.Delete(hash)
	}
	s.shareStore.Delete(rec.ID)
}

func (s *Server) handleAdminListShares(w http.ResponseWriter, r *http.Request, key string) {
	uid := strings.TrimSpace(r.URL.Query().Get("uid"))
	recs := s.shareStore.List(uid)
	out := make([]shareView, 0, len(recs))
	for _, rec := range recs {
		out = append(out, s.viewOf(r, rec, true))
	}
	s.writeOK(w, map[string]any{"shares": out, "count": len(out), "reaper": s.reaper.Get()})
}

func (s *Server) handleAdminDeleteShare(w http.ResponseWriter, r *http.Request, key string) {
	id := strings.TrimSpace(r.PathValue("id"))
	rec, ok := s.shareStore.Get(id)
	if !ok {
		s.writeErr(w, http.StatusNotFound, "share not found")
		return
	}
	s.revokeRecord(rec)
	s.log.Info("share deleted by admin", "id", rec.ID, "uid", rec.UID, "host", rec.Host)
	s.writeOK(w, map[string]any{"deleted": rec.ID})
}

func (s *Server) handleGetReaper(w http.ResponseWriter, r *http.Request, key string) {
	cfg := s.reaper.Get()
	s.writeOK(w, map[string]any{
		"enabled":          cfg.Enabled,
		"idleDays":         cfg.IdleDays,
		"minRemainingDays": cfg.MinRemainingDays,
		"shares":           s.shareStore.Len(),
	})
}

func (s *Server) handlePutReaper(w http.ResponseWriter, r *http.Request, key string) {
	var req struct {
		Enabled          *bool  `json:"enabled"`
		IdleDays         *int64 `json:"idleDays"`
		MinRemainingDays *int64 `json:"minRemainingDays"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<16)).Decode(&req); err != nil {
		s.writeErr(w, http.StatusBadRequest, "invalid json body")
		return
	}
	cfg := s.reaper.Get()
	if req.Enabled != nil {
		cfg.Enabled = *req.Enabled
	}
	if req.IdleDays != nil {
		cfg.IdleDays = *req.IdleDays
	}
	if req.MinRemainingDays != nil {
		cfg.MinRemainingDays = *req.MinRemainingDays
	}
	if err := s.reaper.Set(cfg); err != nil {
		s.writeErr(w, http.StatusInternalServerError, "cannot persist the reaper settings")
		return
	}
	s.log.Info("reaper updated", "enabled", cfg.Enabled, "idleDays", cfg.IdleDays, "minRemainingDays", cfg.MinRemainingDays)
	s.writeOK(w, map[string]any{
		"enabled": cfg.Enabled, "idleDays": cfg.IdleDays, "minRemainingDays": cfg.MinRemainingDays,
	})
}

func (s *Server) handleReapNow(w http.ResponseWriter, r *http.Request, key string) {
	cfg := s.reaper.Get()
	gone := s.reapOnce(cfg, time.Now())
	s.writeOK(w, map[string]any{"reaped": len(gone), "ids": gone})
}

// reapOnce deletes the abandoned links and revokes their tokens so an old copy
// of the URL stops working immediately.
func (s *Server) reapOnce(cfg share.ReaperConfig, now time.Time) []string {
	if !cfg.Enabled {
		return nil
	}
	gone := s.shareStore.Reap(cfg.IdleDays, cfg.MinRemainingDays, now)
	ids := make([]string, 0, len(gone))
	for _, rec := range gone {
		if err := s.shares.Revoke(rec.ID, rec.Exp); err != nil {
			s.log.Warn("reap revoke not persisted", "err", err.Error())
		}
		s.cookieBank.Delete(rec.ID)
		if g, err := share.Parse([]byte(s.cfg.Secret), rec.Token); err == nil {
			hash := secure.SessionHash([]byte(s.cfg.Secret), g.UID, g.URL, g.Nonce)
			s.store.Delete(hash)
		}
		ids = append(ids, rec.ID)
	}
	if len(ids) > 0 {
		s.log.Info("share reaper removed links", "count", len(ids), "idleDays", cfg.IdleDays, "minRemainingDays", cfg.MinRemainingDays)
	}
	return ids
}

// StartReaper runs the sweep loop until ctx is done. It flushes the touched
// timestamps on the same cadence so visits are not written per request.
func (s *Server) StartReaper(ctx context.Context, every time.Duration) {
	if every <= 0 {
		every = 10 * time.Minute
	}
	t := time.NewTicker(every)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			_ = s.shareStore.Flush()
			return
		case <-t.C:
			cfg := s.reaper.Get()
			if cfg.Enabled {
				s.reapOnce(cfg, time.Now())
			}
			if err := s.shareStore.Flush(); err != nil {
				s.log.Warn("share store flush failed", "err", err.Error())
			}
		}
	}
}
