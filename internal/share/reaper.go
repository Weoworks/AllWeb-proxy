package share

import (
	"encoding/json"
	"os"
	"path/filepath"
	"sync"
)

// ReaperConfig controls the automatic clean up of abandoned share links.
type ReaperConfig struct {
	// Enabled turns the sweep on. It defaults to true.
	Enabled bool `json:"enabled"`
	// IdleDays is how long a link may go unopened before it is reaped.
	IdleDays int64 `json:"idleDays"`
	// MinRemainingDays only reaps links that still have at least this much
	// validity left (unlimited links always qualify). Short lived links are
	// left to expire on their own.
	MinRemainingDays int64 `json:"minRemainingDays"`
}

// DefaultReaperConfig is what a fresh install gets.
func DefaultReaperConfig() ReaperConfig {
	return ReaperConfig{Enabled: true, IdleDays: 7, MinRemainingDays: 7}
}

// Reaper persists the sweep settings.
type Reaper struct {
	mu   sync.Mutex
	file string
	cfg  ReaperConfig
}

// NewReaper loads the settings (defaults when the file is missing).
func NewReaper(file string) *Reaper {
	r := &Reaper{file: file, cfg: DefaultReaperConfig()}
	r.load()
	return r
}

func (r *Reaper) load() {
	if r.file == "" {
		return
	}
	data, err := os.ReadFile(r.file)
	if err != nil {
		return
	}
	var cfg ReaperConfig
	if json.Unmarshal(data, &cfg) != nil {
		return
	}
	if cfg.IdleDays <= 0 {
		cfg.IdleDays = DefaultReaperConfig().IdleDays
	}
	if cfg.MinRemainingDays < 0 {
		cfg.MinRemainingDays = 0
	}
	r.cfg = cfg
}

// Get returns the current settings.
func (r *Reaper) Get() ReaperConfig {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.cfg
}

// Set stores new settings, clamped to sane values.
func (r *Reaper) Set(cfg ReaperConfig) error {
	if cfg.IdleDays < 0 {
		cfg.IdleDays = 0
	}
	if cfg.MinRemainingDays < 0 {
		cfg.MinRemainingDays = 0
	}
	if cfg.IdleDays > 3650 {
		cfg.IdleDays = 3650
	}
	if cfg.MinRemainingDays > 3650 {
		cfg.MinRemainingDays = 3650
	}
	r.mu.Lock()
	r.cfg = cfg
	r.mu.Unlock()
	return r.save()
}

func (r *Reaper) save() error {
	if r.file == "" {
		return nil
	}
	r.mu.Lock()
	data, err := json.MarshalIndent(r.cfg, "", "  ")
	r.mu.Unlock()
	if err != nil {
		return err
	}
	if dir := filepath.Dir(r.file); dir != "" {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return err
		}
	}
	tmp := r.file + ".tmp"
	if err := os.WriteFile(tmp, append(data, '\n'), 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, r.file)
}
