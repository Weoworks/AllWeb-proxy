package api

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
)

// catalogEntry is one script in the project's scripts branch. The manifest is
// plain JSON so it can be edited without touching the binary.
type catalogEntry struct {
	ID      string   `json:"id"`
	Name    string   `json:"name"`
	File    string   `json:"file"`
	Hosts   []string `json:"hosts"`
	Note    string   `json:"note,omitempty"`
	Version int      `json:"version,omitempty"`
}

type catalogCache struct {
	mu      sync.Mutex
	at      time.Time
	entries []catalogEntry
	err     string
}

const (
	catalogTTL   = 10 * time.Minute
	maxScriptLen = 1 << 20
)

var scriptClient = &http.Client{Timeout: 20 * time.Second}

// fetchLimited downloads url and refuses bodies larger than limit.
func fetchLimited(rawURL string, limit int64) ([]byte, error) {
	req, err := http.NewRequest(http.MethodGet, rawURL, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "AllWebProxy/"+versionString()+" (+scripts)")
	res, err := scriptClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		return nil, errString("upstream returned " + res.Status)
	}
	return io.ReadAll(io.LimitReader(res.Body, limit+1))
}

func versionString() string { return "0.1.0" }

// handleScriptCatalog returns the repository catalogue, cached for ten minutes.
func (s *Server) handleScriptCatalog(w http.ResponseWriter, r *http.Request, key string) {
	base := s.cfg.ScriptsBase
	s.catalog.mu.Lock()
	if time.Since(s.catalog.at) < catalogTTL && s.catalog.entries != nil {
		entries := s.catalog.entries
		s.catalog.mu.Unlock()
		s.writeOK(w, map[string]any{"base": base, "scripts": entries, "cached": true})
		return
	}
	s.catalog.mu.Unlock()

	body, err := fetchLimited(base+"manifest.json", maxScriptLen)
	if err != nil {
		s.catalog.mu.Lock()
		s.catalog.err = err.Error()
		s.catalog.mu.Unlock()
		s.writeErr(w, http.StatusBadGateway, "cannot read the script catalogue: "+err.Error())
		return
	}
	var entries []catalogEntry
	if err := json.Unmarshal(body, &entries); err != nil {
		s.writeErr(w, http.StatusBadGateway, "catalogue is not valid JSON")
		return
	}
	for i := range entries {
		if entries[i].File == "" && entries[i].ID != "" {
			entries[i].File = entries[i].ID + ".js"
		}
	}
	s.catalog.mu.Lock()
	s.catalog.entries = entries
	s.catalog.at = time.Now()
	s.catalog.err = ""
	s.catalog.mu.Unlock()
	s.writeOK(w, map[string]any{"base": base, "scripts": entries, "cached": false})
}

// handleScriptFetch downloads one script and extracts its metadata comments, so
// a user can install any script by URL.
func (s *Server) handleScriptFetch(w http.ResponseWriter, r *http.Request, key string) {
	var req struct {
		URL string `json:"url"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<16)).Decode(&req); err != nil {
		s.writeErr(w, http.StatusBadRequest, "invalid json body")
		return
	}
	raw := strings.TrimSpace(req.URL)
	u, err := url.Parse(raw)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		s.writeErr(w, http.StatusBadRequest, "url must be http(s)")
		return
	}
	// The fetch happens server side, so the same SSRF guard applies.
	if err := s.guard.CheckURL(u); err != nil {
		s.writeErr(w, http.StatusForbidden, err.Error())
		return
	}
	body, err := fetchLimited(raw, maxScriptLen)
	if err != nil {
		s.writeErr(w, http.StatusBadGateway, err.Error())
		return
	}
	if int64(len(body)) > maxScriptLen {
		s.writeErr(w, http.StatusBadRequest, "script is larger than 1 MiB")
		return
	}
	sum := sha256.Sum256(body)
	name, hosts, note := scriptMeta(string(body))
	s.writeOK(w, map[string]any{
		"url":    raw,
		"source": string(body),
		"sha256": hex.EncodeToString(sum[:]),
		"name":   name,
		"hosts":  hosts,
		"note":   note,
		"bytes":  len(body),
	})
}

// scriptMeta reads the Tampermonkey style header a script may carry:
//
//	// @name  Example fix
//	// @host  example.com, www.example.com
//	// @note  what it does
func scriptMeta(src string) (name string, hosts []string, note string) {
	lines := strings.Split(src, "\n")
	if len(lines) > 40 {
		lines = lines[:40]
	}
	for _, line := range lines {
		t := strings.TrimSpace(line)
		t = strings.TrimPrefix(t, "//")
		t = strings.TrimPrefix(t, "/*")
		t = strings.TrimSpace(t)
		if !strings.HasPrefix(t, "@") {
			continue
		}
		fields := strings.SplitN(t[1:], " ", 2)
		if len(fields) != 2 {
			continue
		}
		val := strings.TrimSpace(strings.TrimSuffix(fields[1], "*/"))
		switch strings.ToLower(fields[0]) {
		case "name":
			if name == "" {
				name = val
			}
		case "host", "hosts", "match-host":
			for _, h := range strings.Split(val, ",") {
				if h = strings.ToLower(strings.TrimSpace(h)); h != "" {
					hosts = append(hosts, h)
				}
			}
		case "note", "description":
			if note == "" {
				note = val
			}
		}
	}
	return name, hosts, note
}
