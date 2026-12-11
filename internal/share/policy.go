package share

import (
	"encoding/json"
	"os"
	"path/filepath"
	"sync"
)

// GuestPolicy decides what a share visitor is allowed to do beyond reading the
// shared site.
type GuestPolicy struct {
	// Enabled lets visitors (a) navigate away from the shared host, (b) keep the
	// cookies a site sets in their own browser, and (c) carry those cookies over
	// when they open a different link for the same site. It is on by default.
	Enabled bool `json:"enabled"`
}

// DefaultGuestPolicy is what a fresh install gets.
func DefaultGuestPolicy() GuestPolicy { return GuestPolicy{Enabled: true} }

// GuestSettings persists the policy.
type GuestSettings struct {
	mu   sync.Mutex
	file string
	cfg  GuestPolicy
}

// NewGuestSettings loads the policy (defaults when the file is missing).
func NewGuestSettings(file string) *GuestSettings {
	g := &GuestSettings{file: file, cfg: DefaultGuestPolicy()}
	g.load()
	return g
}

func (g *GuestSettings) load() {
	if g.file == "" {
		return
	}
	data, err := os.ReadFile(g.file)
	if err != nil {
		return
	}
	var cfg GuestPolicy
	if json.Unmarshal(data, &cfg) != nil {
		return
	}
	g.cfg = cfg
}

// Get returns the current policy.
func (g *GuestSettings) Get() GuestPolicy {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.cfg
}

// Set stores a new policy.
func (g *GuestSettings) Set(cfg GuestPolicy) error {
	g.mu.Lock()
	g.cfg = cfg
	g.mu.Unlock()
	if g.file == "" {
		return nil
	}
	data, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		return err
	}
	if dir := filepath.Dir(g.file); dir != "" {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return err
		}
	}
	tmp := g.file + ".tmp"
	if err := os.WriteFile(tmp, append(data, '\n'), 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, g.file)
}
