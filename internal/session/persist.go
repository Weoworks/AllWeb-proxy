package session

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"time"
)

// StoredCookie is one cookie in the on-disk session state.
type StoredCookie struct {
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

// Snapshot is the serialisable form of a session.
type Snapshot struct {
	Hash     string            `json:"hash"`
	UID      string            `json:"uid"`
	StartURL string            `json:"startURL"`
	Created  time.Time         `json:"createdAt"`
	Expires  time.Time         `json:"expiresAt"`
	LastUsed time.Time         `json:"lastUsedAt"`
	Hits     int64             `json:"hits"`
	Schemes  map[string]string `json:"schemes,omitempty"`
	Hosts    []string          `json:"hosts,omitempty"`
	Cookies  []StoredCookie    `json:"cookies,omitempty"`
	Fp       string            `json:"fp,omitempty"`
	Bucket   int64             `json:"bucket,omitempty"`
}

type stateFile struct {
	Version  int        `json:"version"`
	SavedAt  time.Time  `json:"savedAt"`
	Sessions []Snapshot `json:"sessions"`
}

// Snapshot copies the session under its lock.
func (s *Session) Snapshot() Snapshot {
	s.mu.Lock()
	defer s.mu.Unlock()
	sn := Snapshot{
		Hash:     s.Hash,
		UID:      s.UID,
		StartURL: s.StartURL,
		Created:  s.Created,
		Expires:  s.Expires,
		LastUsed: s.lastUsed,
		Hits:     s.hits,
		Schemes:  make(map[string]string, len(s.schemes)),
		Hosts:    make([]string, 0, len(s.hosts)),
		Cookies:  s.jar.Export(),
		Fp:       s.Fp,
		Bucket:   s.Bucket,
	}
	for k, v := range s.schemes {
		sn.Schemes[k] = v
	}
	for h := range s.hosts {
		sn.Hosts = append(sn.Hosts, h)
	}
	return sn
}

func sessionFromSnapshot(sn Snapshot) *Session {
	s := &Session{
		Hash:     sn.Hash,
		UID:      sn.UID,
		StartURL: sn.StartURL,
		Created:  sn.Created,
		Expires:  sn.Expires,
		lastUsed: sn.LastUsed,
		hits:     sn.Hits,
		Fp:       sn.Fp,
		Bucket:   sn.Bucket,
		schemes:  map[string]string{},
		hosts:    map[string]bool{},
		jar:      NewJar(),
	}
	for k, v := range sn.Schemes {
		s.schemes[k] = v
	}
	for _, h := range sn.Hosts {
		s.hosts[h] = true
	}
	s.jar.Import(sn.Cookies)
	if s.lastUsed.IsZero() {
		s.lastUsed = s.Created
	}
	return s
}

// Export snapshots every live session.
func (st *Store) Export() []Snapshot {
	st.mu.RLock()
	sessions := make([]*Session, 0, len(st.m))
	for _, s := range st.m {
		sessions = append(sessions, s)
	}
	st.mu.RUnlock()
	out := make([]Snapshot, 0, len(sessions))
	for _, s := range sessions {
		out = append(out, s.Snapshot())
	}
	return out
}

// Import restores sessions from disk and reports how many were kept.
func (st *Store) Import(snaps []Snapshot) int {
	now := time.Now()
	kept := 0
	st.mu.Lock()
	defer st.mu.Unlock()
	for _, sn := range snaps {
		if sn.Hash == "" || now.After(sn.Expires) {
			continue
		}
		st.m[sn.Hash] = sessionFromSnapshot(sn)
		kept++
	}
	if len(st.m) > st.max {
		st.evictLocked(len(st.m) - st.max)
	}
	return kept
}

// SaveFile writes the session table to path atomically (mode 0600).
func (st *Store) SaveFile(path string) (int, error) {
	if path == "" {
		return 0, nil
	}
	snaps := st.Export()
	payload, err := json.Marshal(stateFile{Version: 1, SavedAt: time.Now(), Sessions: snaps})
	if err != nil {
		return 0, err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return 0, err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, payload, 0o600); err != nil {
		return 0, err
	}
	if err := os.Rename(tmp, path); err != nil {
		return 0, err
	}
	return len(snaps), nil
}

// LoadFile reads the session table written by SaveFile.
func (st *Store) LoadFile(path string) (int, error) {
	if path == "" {
		return 0, nil
	}
	b, err := os.ReadFile(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return 0, nil
		}
		return 0, err
	}
	var f stateFile
	if err := json.Unmarshal(b, &f); err != nil {
		return 0, err
	}
	return st.Import(f.Sessions), nil
}

// PersistLoop flushes the session table every interval and once more on exit.
func (st *Store) PersistLoop(ctx context.Context, path string, interval time.Duration) {
	if path == "" {
		return
	}
	if interval <= 0 {
		interval = 30 * time.Second
	}
	t := time.NewTicker(interval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			st.SaveFile(path)
			return
		case <-t.C:
			if _, err := st.SaveFile(path); err != nil {
				// Keep running: a failed flush must not take the proxy down.
				continue
			}
		}
	}
}
