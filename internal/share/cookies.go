package share

import (
	"encoding/json"
	"os"
	"path/filepath"
	"sync"
	"time"
)

// Cookie is one cookie snapshot carried by a share link so the visitor sees the
// site as the sharer does. It mirrors session.StoredCookie but lives here so the
// share package stays independent.
type Cookie struct {
	Name     string    `json:"name"`
	Value    string    `json:"value"`
	Domain   string    `json:"domain"`
	Path     string    `json:"path"`
	Expires  time.Time `json:"expires,omitempty"`
	MaxAge   int       `json:"maxAge,omitempty"`
	Secure   bool      `json:"secure,omitempty"`
	HTTPOnly bool      `json:"httpOnly,omitempty"`
	HostOnly bool      `json:"hostOnly,omitempty"`
}

type cookieEntry struct {
	Exp     int64    `json:"exp"`
	Host    string   `json:"host"`
	Cookies []Cookie `json:"cookies"`
}

// CookieBank stores the optional cookie snapshot of a share link. It is keyed by
// the share id (the same value used for revocation) and expires with the link,
// so a revoked or expired link never leaves a cookie jar behind.
type CookieBank struct {
	mu   sync.Mutex
	file string
	m    map[string]cookieEntry
}

// NewCookieBank loads (or creates) the snapshot file. An empty path keeps the
// bank in memory.
func NewCookieBank(file string) *CookieBank {
	b := &CookieBank{file: file, m: map[string]cookieEntry{}}
	b.load()
	return b
}

func (b *CookieBank) load() {
	if b.file == "" {
		return
	}
	data, err := os.ReadFile(b.file)
	if err != nil {
		return
	}
	var raw map[string]cookieEntry
	if err := json.Unmarshal(data, &raw); err != nil {
		return
	}
	now := time.Now().Unix()
	for k, v := range raw {
		if v.Exp > now {
			b.m[k] = v
		}
	}
}

func (b *CookieBank) saveLocked() error {
	if b.file == "" {
		return nil
	}
	if err := os.MkdirAll(filepath.Dir(b.file), 0o700); err != nil {
		return err
	}
	data, err := json.Marshal(b.m)
	if err != nil {
		return err
	}
	tmp := b.file + ".tmp"
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, b.file)
}

// Save stores the snapshot for one share id until exp.
func (b *CookieBank) Save(id, host string, cookies []Cookie, exp time.Time) error {
	if exp.IsZero() {
		// Unlimited links keep their snapshot until the link is revoked.
		exp = time.Now().Add(10 * 365 * 24 * time.Hour)
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	b.m[id] = cookieEntry{Exp: exp.Unix(), Host: host, Cookies: cookies}
	return b.saveLocked()
}

// Load returns the snapshot for id, or nil when there is none / it expired.
func (b *CookieBank) Load(id string) []Cookie {
	b.mu.Lock()
	defer b.mu.Unlock()
	e, ok := b.m[id]
	if !ok {
		return nil
	}
	if e.Exp <= time.Now().Unix() {
		delete(b.m, id)
		return nil
	}
	return e.Cookies
}

// Delete drops a snapshot (used on revoke).
func (b *CookieBank) Delete(id string) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if _, ok := b.m[id]; !ok {
		return
	}
	delete(b.m, id)
	_ = b.saveLocked()
}

// Len reports how many snapshots are stored.
func (b *CookieBank) Len() int {
	b.mu.Lock()
	defer b.mu.Unlock()
	return len(b.m)
}
