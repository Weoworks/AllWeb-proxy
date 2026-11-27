package session

import (
	"net/http"
	"strings"
	"sync"
	"time"
)

// cookieEntry is one stored cookie.
type cookieEntry struct {
	Name     string
	Value    string
	Domain   string
	Path     string
	Expires  time.Time
	MaxAge   int
	Secure   bool
	HTTPOnly bool
	HostOnly bool
}

func (c *cookieEntry) expired(now time.Time) bool {
	if c.MaxAge < 0 {
		return true
	}
	if !c.Expires.IsZero() && c.Expires.Before(now) {
		return true
	}
	return false
}

// Jar is a minimal per-session cookie jar. Cookies live on the server so the
// browser never has to know about the upstream sites.
type Jar struct {
	mu      sync.Mutex
	entries []*cookieEntry
}

func NewJar() *Jar { return &Jar{} }

// SetCookies stores cookies received from the given upstream host.
func (j *Jar) SetCookies(host string, cookies []*http.Cookie) {
	if len(cookies) == 0 {
		return
	}
	j.mu.Lock()
	defer j.mu.Unlock()
	now := time.Now()
	host = strings.ToLower(host)
	hostname := hostOnly(host)
	for _, c := range cookies {
		if c == nil || c.Name == "" {
			continue
		}
		domain := strings.ToLower(strings.TrimPrefix(c.Domain, "."))
		hostOnlyFlag := true
		if domain != "" {
			if !domainMatch(hostname, domain) {
				continue
			}
			hostOnlyFlag = false
		} else {
			domain = hostname
		}
		path := c.Path
		if path == "" || path[0] != '/' {
			path = "/"
		}
		// Delete matching cookies first (same name/domain/path).
		j.delete(domain, path, c.Name, now)
		if c.MaxAge < 0 || (!c.Expires.IsZero() && c.Expires.Before(now)) {
			continue
		}
		j.entries = append(j.entries, &cookieEntry{
			Name:     c.Name,
			Value:    c.Value,
			Domain:   domain,
			Path:     path,
			Expires:  c.Expires,
			MaxAge:   c.MaxAge,
			Secure:   c.Secure,
			HTTPOnly: c.HttpOnly,
			HostOnly: hostOnlyFlag,
		})
	}
	j.compact(now)
}

func (j *Jar) delete(domain, path, name string, now time.Time) {
	out := j.entries[:0]
	for _, e := range j.entries {
		if e.Name == name && e.Domain == domain && e.Path == path {
			continue
		}
		if e.expired(now) {
			continue
		}
		out = append(out, e)
	}
	j.entries = out
}

func (j *Jar) compact(now time.Time) {
	out := j.entries[:0]
	for _, e := range j.entries {
		if !e.expired(now) {
			out = append(out, e)
		}
	}
	j.entries = out
}

// Cookies returns the cookies that apply to a request for host+path.
func (j *Jar) Cookies(host, path string) []*http.Cookie {
	j.mu.Lock()
	defer j.mu.Unlock()
	if len(j.entries) == 0 {
		return nil
	}
	now := time.Now()
	host = strings.ToLower(host)
	hostname := hostOnly(host)
	if path == "" {
		path = "/"
	}
	out := make([]*http.Cookie, 0, len(j.entries))
	for _, e := range j.entries {
		if e.expired(now) {
			continue
		}
		if e.HostOnly {
			if hostname != e.Domain && host != e.Domain {
				continue
			}
		} else if !domainMatch(hostname, e.Domain) {
			continue
		}
		if !pathMatch(path, e.Path) {
			continue
		}
		out = append(out, &http.Cookie{Name: e.Name, Value: e.Value, Path: e.Path, Domain: e.Domain})
	}
	return out
}

// Len reports how many live cookies are stored.
func (j *Jar) Len() int {
	j.mu.Lock()
	defer j.mu.Unlock()
	return len(j.entries)
}

// Clear removes everything.
func (j *Jar) Clear() {
	j.mu.Lock()
	defer j.mu.Unlock()
	j.entries = nil
}

// Export copies the live cookies for the on-disk state file.
func (j *Jar) Export() []StoredCookie {
	j.mu.Lock()
	defer j.mu.Unlock()
	now := time.Now()
	out := make([]StoredCookie, 0, len(j.entries))
	for _, e := range j.entries {
		if e.expired(now) {
			continue
		}
		out = append(out, StoredCookie{
			Name: e.Name, Value: e.Value, Domain: e.Domain, Path: e.Path,
			Expires: e.Expires, MaxAge: e.MaxAge,
			Secure: e.Secure, HTTPOnly: e.HTTPOnly, HostOnly: e.HostOnly,
		})
	}
	return out
}

// Import replaces the jar contents (used when a session is restored from disk).
func (j *Jar) Import(in []StoredCookie) {
	j.mu.Lock()
	defer j.mu.Unlock()
	j.entries = nil
	now := time.Now()
	for _, c := range in {
		if c.Name == "" {
			continue
		}
		e := &cookieEntry{
			Name: c.Name, Value: c.Value, Domain: strings.ToLower(c.Domain), Path: c.Path,
			Expires: c.Expires, MaxAge: c.MaxAge,
			Secure: c.Secure, HTTPOnly: c.HTTPOnly, HostOnly: c.HostOnly,
		}
		if e.Path == "" {
			e.Path = "/"
		}
		if e.expired(now) {
			continue
		}
		j.entries = append(j.entries, e)
	}
}

func hostOnly(host string) string {
	if i := strings.LastIndexByte(host, ':'); i >= 0 && !strings.Contains(host[i:], "]") {
		return host[:i]
	}
	return host
}

func domainMatch(hostname, domain string) bool {
	if hostname == domain {
		return true
	}
	return strings.HasSuffix(hostname, "."+domain)
}

func pathMatch(reqPath, cookiePath string) bool {
	if cookiePath == "/" || cookiePath == "" {
		return true
	}
	if reqPath == cookiePath {
		return true
	}
	if strings.HasPrefix(reqPath, cookiePath) {
		if strings.HasSuffix(cookiePath, "/") {
			return true
		}
		if len(reqPath) > len(cookiePath) && reqPath[len(cookiePath)] == '/' {
			return true
		}
	}
	return false
}
