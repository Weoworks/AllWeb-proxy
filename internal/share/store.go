package share

import (
	"encoding/json"
	"os"
	"path/filepath"
	"sort"
	"sync"
	"time"
)

// Record is one share link the server handed out. Share tokens are stateless,
// but management (list, revoke, reap) needs to know what exists, who created it
// and when it was last opened.
type Record struct {
	ID       string `json:"id"`
	Token    string `json:"token"`
	UID      string `json:"uid"`
	URL      string `json:"url"`
	Host     string `json:"host"`
	Created  int64  `json:"created"`
	Exp      int64  `json:"exp"`
	LastSeen int64  `json:"lastSeen"`
	Hits     int64  `json:"hits"`
	Cookies  bool   `json:"cookies,omitempty"`
}

// IdleFor returns how long the link has gone without a visit.
func (r Record) IdleFor(now time.Time) time.Duration {
	last := r.LastSeen
	if last == 0 {
		last = r.Created
	}
	return now.Sub(time.Unix(last, 0))
}

// Remaining returns how long the link still lives; unlimited links report the
// zero duration together with unlimited=true.
func (r Record) Remaining(now time.Time) (time.Duration, bool) {
	if r.Exp <= 0 {
		return 0, true
	}
	return time.Until(time.Unix(r.Exp, 0)), false
}

// Expired reports whether the link is past its deadline.
func (r Record) Expired(now time.Time) bool {
	return r.Exp > 0 && !now.Before(time.Unix(r.Exp, 0))
}

// Store persists the share links the server created.
type Store struct {
	mu   sync.Mutex
	file string
	m    map[string]Record
}

// NewStore loads the registry from disk (an empty path keeps it in memory).
func NewStore(file string) *Store {
	s := &Store{file: file, m: map[string]Record{}}
	s.load()
	return s
}

func (s *Store) load() {
	if s.file == "" {
		return
	}
	data, err := os.ReadFile(s.file)
	if err != nil {
		return
	}
	var list []Record
	if json.Unmarshal(data, &list) != nil {
		return
	}
	now := time.Now()
	for _, rec := range list {
		if rec.ID == "" || rec.Token == "" {
			continue
		}
		if rec.Expired(now) {
			continue
		}
		s.m[rec.ID] = rec
	}
}

func (s *Store) saveLocked() error {
	if s.file == "" {
		return nil
	}
	list := make([]Record, 0, len(s.m))
	for _, rec := range s.m {
		list = append(list, rec)
	}
	sort.Slice(list, func(i, j int) bool { return list[i].Created > list[j].Created })
	data, err := json.MarshalIndent(list, "", "  ")
	if err != nil {
		return err
	}
	if dir := filepath.Dir(s.file); dir != "" {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return err
		}
	}
	tmp := s.file + ".tmp"
	if err := os.WriteFile(tmp, append(data, '\n'), 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, s.file)
}

// Put records (or refreshes) one share link.
func (s *Store) Put(rec Record) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if rec.LastSeen == 0 {
		rec.LastSeen = rec.Created
	}
	s.m[rec.ID] = rec
	return s.saveLocked()
}

// Get returns one record by id.
func (s *Store) Get(id string) (Record, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	rec, ok := s.m[id]
	return rec, ok
}

// List returns the live links, newest first. An empty uid returns every link.
func (s *Store) List(uid string) []Record {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := time.Now()
	out := make([]Record, 0, len(s.m))
	for _, rec := range s.m {
		if rec.Expired(now) {
			continue
		}
		if uid != "" && rec.UID != uid {
			continue
		}
		out = append(out, rec)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Created > out[j].Created })
	return out
}

// Delete removes one record and reports whether it existed.
func (s *Store) Delete(id string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.m[id]; !ok {
		return false
	}
	delete(s.m, id)
	_ = s.saveLocked()
	return true
}

// Touch records a visit without rewriting the file every time.
func (s *Store) Touch(id string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	rec, ok := s.m[id]
	if !ok {
		return
	}
	rec.LastSeen = time.Now().Unix()
	rec.Hits++
	s.m[id] = rec
}

// Flush writes the in-memory state (touches are batched).
func (s *Store) Flush() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.saveLocked()
}

// Len reports how many links are tracked.
func (s *Store) Len() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.m)
}

// Reap deletes links that nobody opened for idleDays and that still have at
// least minRemainingDays of validity (unlimited links always qualify). Short
// lived links are left alone: they expire on their own.
func (s *Store) Reap(idleDays, minRemainingDays int64, now time.Time) []Record {
	if idleDays < 0 {
		idleDays = 0
	}
	if minRemainingDays < 0 {
		minRemainingDays = 0
	}
	idle := time.Duration(idleDays) * 24 * time.Hour
	remain := time.Duration(minRemainingDays) * 24 * time.Hour

	s.mu.Lock()
	defer s.mu.Unlock()
	var gone []Record
	for id, rec := range s.m {
		if rec.Expired(now) {
			delete(s.m, id)
			continue
		}
		if rec.IdleFor(now) < idle {
			continue
		}
		left, unlimited := rec.Remaining(now)
		if !unlimited && left < remain {
			continue
		}
		gone = append(gone, rec)
		delete(s.m, id)
	}
	if len(gone) > 0 {
		_ = s.saveLocked()
	}
	return gone
}
