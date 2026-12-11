// Package session keeps the live reverse-proxy sessions.
package session

import (
	"context"
	"sort"
	"strings"
	"sync"
	"time"

	"allwebproxy/internal/secure"
)

// Session is one user visit of one site.
type Session struct {
	Hash     string    `json:"hash"`
	UID      string    `json:"uid"`
	StartURL string    `json:"startURL"`
	Created  time.Time `json:"createdAt"`
	Expires  time.Time `json:"expiresAt"`

	// Share links are self contained: the grant carries everything needed to
	// rebuild the session, so a restart only costs the cookie jar.
	Shared    bool      `json:"shared,omitempty"`
	ShareHost string    `json:"shareHost,omitempty"`
	ShareKey  string    `json:"shareKey,omitempty"`
	ShareExp  time.Time `json:"shareExp,omitempty"`

	// Fp is the quantised browser fingerprint the link was minted for (empty
	// for links created before fingerprints existed) and Bucket is the UTC day
	// it was minted on; a link stops working after its grace day.
	Fp     string `json:"fp,omitempty"`
	Bucket int64  `json:"bucket,omitempty"`

	mu       sync.Mutex
	lastUsed time.Time
	hits     int64
	schemes  map[string]string
	hosts    map[string]bool
	jar      *Jar
	// visitors remembers which visitor uids opened this session. Share links
	// are used by many people; the session belongs to the sharer, so visitors
	// are tracked next to it instead of replacing its owner.
	visitors map[string]bool
}

func newSession(hash, uid, startURL string, ttl time.Duration, scheme, host string) *Session {
	now := time.Now()
	s := &Session{
		Hash:     hash,
		UID:      uid,
		StartURL: startURL,
		Created:  now,
		Expires:  now.Add(ttl),
		lastUsed: now,
		schemes:  map[string]string{},
		hosts:    map[string]bool{},
		jar:      NewJar(),
		visitors: map[string]bool{},
	}
	if host != "" {
		s.schemes[strings.ToLower(host)] = scheme
		s.hosts[strings.ToLower(host)] = true
	}
	return s
}

// SetFingerprint records which browser profile the link belongs to.
func (s *Session) SetFingerprint(fp string, bucket int64) {
	s.mu.Lock()
	s.Fp = fp
	s.Bucket = bucket
	s.mu.Unlock()
}

// Fingerprint returns the bound fingerprint and its day bucket (0 when the
// link was not bound).
func (s *Session) Fingerprint() (string, int64) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.Fp, s.Bucket
}

// Rotated reports whether the day bucket of this link is older than one grace
// day, i.e. the link should no longer be accepted.
func (s *Session) Rotated(now time.Time, graceDays int64) bool {
	s.mu.Lock()
	bucket := s.Bucket
	s.mu.Unlock()
	if bucket <= 0 {
		return false
	}
	return secure.DayBucket(now)-bucket > graceDays
}

// NoteVisitor records a visitor uid on this session and returns how many
// distinct visitors have been seen. The list is capped so a busy link cannot
// grow the state file without bound.
func (s *Session) NoteVisitor(uid string) int {
	uid = strings.TrimSpace(uid)
	if uid == "" {
		return 0
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.visitors == nil {
		s.visitors = map[string]bool{}
	}
	if len(s.visitors) < 32 {
		s.visitors[uid] = true
	}
	return len(s.visitors)
}

// VisitorCount reports how many distinct visitors opened this session.
func (s *Session) VisitorCount() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.visitors)
}

// Touch refreshes the idle timer and returns the hit count.
func (s *Session) Touch() int64 {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.lastUsed = time.Now()
	s.hits++
	return s.hits
}

func (s *Session) LastUsed() time.Time {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.lastUsed
}

func (s *Session) Hits() int64 {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.hits
}

// Scheme returns the recorded scheme for a host ("" when unknown).
func (s *Session) Scheme(host string) string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.schemes[strings.ToLower(host)]
}

// SetScheme records the scheme used for a host.
func (s *Session) SetScheme(host, scheme string) {
	if host == "" || scheme == "" {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.schemes[strings.ToLower(host)] = scheme
	s.hosts[strings.ToLower(host)] = true
}

// KnowsHost reports whether the session already talked to host.
func (s *Session) KnowsHost(host string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.hosts[strings.ToLower(host)]
}

// Hosts returns every host the session has touched.
func (s *Session) Hosts() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]string, 0, len(s.hosts))
	for h := range s.hosts {
		out = append(out, h)
	}
	sort.Strings(out)
	return out
}

// Jar returns the session cookie jar.
func (s *Session) Jar() *Jar { return s.jar }

// Extend pushes the idle expiry forward, never backwards.
func (s *Session) Extend(t time.Time) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if t.After(s.Expires) {
		s.Expires = t
	}
}

// ShareExpired reports whether the share link behind this session is over.
func (s *Session) ShareExpired(now time.Time) bool {
	if s.ShareHost == "" {
		return false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return !s.ShareExp.IsZero() && !now.Before(s.ShareExp)
}

// AllowsHost enforces the host scope of a share link: the shared host itself
// and its subdomains, nothing else. A plain session allows every host.
func (s *Session) AllowsHost(host string) bool {
	if s.ShareHost == "" {
		return true
	}
	h := strings.ToLower(strings.TrimSpace(host))
	scope := strings.ToLower(s.ShareHost)
	if h == "" {
		return false
	}
	if h == scope {
		return true
	}
	// "host:port" has no subdomains to speak of.
	if strings.Contains(scope, ":") {
		return false
	}
	return strings.HasSuffix(h, "."+scope)
}

// Store is a bounded, TTL based session map.
type Store struct {
	mu  sync.RWMutex
	m   map[string]*Session
	ttl time.Duration
	max int
}

func NewStore(ttl time.Duration, max int) *Store {
	if ttl <= 0 {
		ttl = 12 * time.Hour
	}
	if max <= 0 {
		max = 5000
	}
	return &Store{m: make(map[string]*Session), ttl: ttl, max: max}
}

func (st *Store) TTL() time.Duration { return st.ttl }

// Create inserts a new session and evicts the least recently used ones.
func (st *Store) Create(hash, uid, startURL, scheme, host string) *Session {
	s := newSession(hash, uid, startURL, st.ttl, scheme, host)
	st.mu.Lock()
	if len(st.m) >= st.max {
		st.evictLocked(1 + len(st.m) - st.max)
	}
	st.m[hash] = s
	st.mu.Unlock()
	return s
}

// CreateShared inserts (or refreshes) a session bound to a share link.
func (st *Store) CreateShared(hash, uid, startURL, scheme, host, key string, exp time.Time) *Session {
	st.mu.Lock()
	if existing, ok := st.m[hash]; ok && existing.ShareKey == key {
		existing.Extend(exp)
		st.mu.Unlock()
		existing.Touch()
		return existing
	}
	st.mu.Unlock()

	s := newSession(hash, uid, startURL, st.ttl, scheme, host)
	s.Shared = true
	s.ShareHost = host
	s.ShareKey = key
	s.ShareExp = exp
	if exp.After(s.Expires) {
		s.Expires = exp
	}
	st.mu.Lock()
	if len(st.m) >= st.max {
		st.evictLocked(1 + len(st.m) - st.max)
	}
	st.m[hash] = s
	st.mu.Unlock()
	return s
}

func (st *Store) evictLocked(n int) {
	if n <= 0 || len(st.m) == 0 {
		return
	}
	type pair struct {
		h string
		t time.Time
	}
	all := make([]pair, 0, len(st.m))
	for h, s := range st.m {
		all = append(all, pair{h, s.LastUsed()})
	}
	sort.Slice(all, func(i, j int) bool { return all[i].t.Before(all[j].t) })
	for i := 0; i < n && i < len(all); i++ {
		delete(st.m, all[i].h)
	}
}

// Get returns a live session and refreshes its idle timer.
func (st *Store) Get(hash string) *Session {
	st.mu.RLock()
	s := st.m[hash]
	st.mu.RUnlock()
	if s == nil {
		return nil
	}
	if time.Now().After(s.Expires) {
		st.Delete(hash)
		return nil
	}
	s.Touch()
	return s
}

// Peek returns a session without touching it.
func (st *Store) Peek(hash string) *Session {
	st.mu.RLock()
	defer st.mu.RUnlock()
	return st.m[hash]
}

// Delete removes a session.
func (st *Store) Delete(hash string) bool {
	st.mu.Lock()
	defer st.mu.Unlock()
	if _, ok := st.m[hash]; ok {
		delete(st.m, hash)
		return true
	}
	return false
}

// List returns sessions belonging to uid (all sessions when uid is empty).
func (st *Store) List(uid string) []*Session {
	st.mu.RLock()
	defer st.mu.RUnlock()
	now := time.Now()
	out := make([]*Session, 0, len(st.m))
	for _, s := range st.m {
		if now.After(s.Expires) {
			continue
		}
		if uid != "" && s.UID != uid {
			continue
		}
		out = append(out, s)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].LastUsed().After(out[j].LastUsed()) })
	return out
}

// Sweep drops expired sessions and returns how many were removed.
func (st *Store) Sweep() int {
	st.mu.Lock()
	defer st.mu.Unlock()
	now := time.Now()
	n := 0
	for h, s := range st.m {
		if now.After(s.Expires) {
			delete(st.m, h)
			n++
		}
	}
	return n
}

// SweepLoop runs Sweep every interval until ctx is cancelled.
func (st *Store) SweepLoop(ctx context.Context, interval time.Duration) {
	if interval <= 0 {
		interval = 5 * time.Minute
	}
	t := time.NewTicker(interval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			st.Sweep()
		}
	}
}

// Len reports the number of stored sessions.
func (st *Store) Len() int {
	st.mu.RLock()
	defer st.mu.RUnlock()
	return len(st.m)
}
