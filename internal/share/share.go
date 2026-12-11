// Package share implements the signed, expiring share links.
//
// A share link is a self contained capability: it carries the target URL, the
// visitor identity, the expiry and a random per-link secret. The token is
// signed with the server secret, so the server can validate it without storing
// anything, and the secret lets a visitor decrypt envelopes without ever
// seeing the backend API key.
package share

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"allwebproxy/internal/secure"
)

const (
	// Version is the grant wire format version.
	Version = 1
	// DefaultTTL is used when the caller does not pick a lifetime.
	DefaultTTL = 24 * time.Hour
	// MinTTL and MaxTTL clamp the requested lifetime. Exp == 0 means the link
	// never expires and bypasses the clamp.
	MinTTL = time.Minute
	MaxTTL = 365 * 24 * time.Hour
	// SignatureBytes is how many HMAC bytes are kept for the token signature.
	SignatureBytes = 16
)

var (
	// ErrBadToken means the link is malformed or the signature does not match.
	ErrBadToken = errors.New("share: invalid link")
	// ErrExpired means the link is well formed but past its expiry.
	ErrExpired = errors.New("share: link expired")
	// ErrRevoked means the owner revoked the link.
	ErrRevoked = errors.New("share: link revoked")
)

// Grant is the payload carried inside a share token.
type Grant struct {
	V     int    `json:"v"`
	UID   string `json:"u"`
	URL   string `json:"url"`
	Nonce string `json:"n"`
	Host  string `json:"h"`
	Exp   int64  `json:"exp"`
	Key   string `json:"k"`
	// Cookie marks a link that also carries the sharer's cookie snapshot for
	// Host, so the visitor sees the site logged in. The snapshot itself never
	// travels inside the token: it is kept server side by share id.
	Cookie bool `json:"c,omitempty"`
}

// ExpiresAt returns the expiry as a time. A zero time means the link never
// expires (Exp == 0), which the UI exposes as 无限期.
func (g *Grant) ExpiresAt() time.Time {
	if g.Exp <= 0 {
		return time.Time{}
	}
	return time.Unix(g.Exp, 0)
}

// NeverExpires reports whether the link was created without a deadline.
func (g *Grant) NeverExpires() bool { return g.Exp <= 0 }

// Expired reports whether the grant is past its expiry.
func (g *Grant) Expired(now time.Time) bool {
	if g.NeverExpires() {
		return false
	}
	return !now.Before(g.ExpiresAt())
}

// signGrant is the token MAC: domain separated, truncated to 128 bits.
func signGrant(secret []byte, body []byte) []byte {
	mac := hmac.New(sha256.New, secret)
	mac.Write([]byte("awp/v1/share"))
	mac.Write([]byte{0})
	mac.Write(body)
	return mac.Sum(nil)[:SignatureBytes]
}

// Encode serialises and signs the grant: b64u(payload) "." b64u(signature).
func (g *Grant) Encode(secret []byte) (string, error) {
	body, err := json.Marshal(g)
	if err != nil {
		return "", err
	}
	return secure.B64(body) + "." + secure.B64(signGrant(secret, body)), nil
}

// Parse validates the signature and returns the grant even when it is expired.
func Parse(secret []byte, token string) (*Grant, error) {
	i := strings.IndexByte(token, '.')
	if i <= 0 || i >= len(token)-1 {
		return nil, ErrBadToken
	}
	body, err := secure.UnB64(token[:i])
	if err != nil {
		return nil, ErrBadToken
	}
	sig, err := secure.UnB64(token[i+1:])
	if err != nil || len(sig) != SignatureBytes {
		return nil, ErrBadToken
	}
	if !hmac.Equal(signGrant(secret, body), sig) {
		return nil, ErrBadToken
	}
	var g Grant
	if err := json.Unmarshal(body, &g); err != nil {
		return nil, ErrBadToken
	}
	// Exp == 0 is the explicit "never expires" value; negative is malformed.
	if g.V != Version || g.UID == "" || g.URL == "" || g.Host == "" || g.Key == "" || g.Exp < 0 {
		return nil, ErrBadToken
	}
	return &g, nil
}

// Decode parses the token and rejects expired links.
func Decode(secret []byte, token string) (*Grant, error) {
	g, err := Parse(secret, token)
	if err != nil {
		return nil, err
	}
	if g.Expired(time.Now()) {
		return nil, ErrExpired
	}
	return g, nil
}

// ID derives a short stable identifier used by the revocation list.
func ID(token string) string {
	sum := sha256.Sum256([]byte(token))
	return secure.B64(sum[:12])
}

// Registry remembers revoked links. It is optional: an empty file keeps the
// list in memory only.
type Registry struct {
	mu      sync.Mutex
	revoked map[string]int64
	file    string
}

type record struct {
	ID  string `json:"id"`
	Exp int64  `json:"exp"`
}

// NewRegistry loads the revocation list from file (when given).
func NewRegistry(file string) *Registry {
	r := &Registry{revoked: make(map[string]int64), file: file}
	r.load()
	return r
}

func (r *Registry) load() {
	if r.file == "" {
		return
	}
	data, err := os.ReadFile(r.file)
	if err != nil {
		return
	}
	var list []record
	if json.Unmarshal(data, &list) != nil {
		return
	}
	now := time.Now().Unix()
	for _, rec := range list {
		// Exp == 0 marks a revoked unlimited link: keep it forever.
		if rec.ID != "" && (rec.Exp == 0 || rec.Exp > now) {
			r.revoked[rec.ID] = rec.Exp
		}
	}
}

func (r *Registry) saveLocked() error {
	if r.file == "" {
		return nil
	}
	now := time.Now().Unix()
	list := make([]record, 0, len(r.revoked))
	for id, exp := range r.revoked {
		if exp > 0 && exp <= now {
			delete(r.revoked, id)
			continue
		}
		list = append(list, record{ID: id, Exp: exp})
	}
	data, err := json.MarshalIndent(list, "", "  ")
	if err != nil {
		return err
	}
	if dir := filepath.Dir(r.file); dir != "" {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return err
		}
	}
	return os.WriteFile(r.file, append(data, '\n'), 0o600)
}

// Revoke blacklists a token id until its natural expiry.
func (r *Registry) Revoke(id string, exp int64) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.revoked[id] = exp
	return r.saveLocked()
}

// IsRevoked reports whether the token id was revoked.
func (r *Registry) IsRevoked(id string) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	exp, ok := r.revoked[id]
	if !ok {
		return false
	}
	// exp == 0 marks a revoked unlimited link, which never ages out.
	if exp > 0 && time.Now().Unix() > exp {
		delete(r.revoked, id)
		return false
	}
	return true
}

// Len reports how many live entries the list holds.
func (r *Registry) Len() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return len(r.revoked)
}
