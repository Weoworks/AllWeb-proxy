// Package web serves the embedded single page frontend.
package web

import (
	"bytes"
	"crypto/sha256"
	"embed"
	"encoding/hex"
	"html"
	"net/http"
	"path"
	"strings"
)

//go:embed index.html style.css app.js crypto.js boot.js sw.js plugins.js
var content embed.FS

// BootPath is where the injected iframe bootstrap script is served.
const BootPath = "/_awp/boot.js"

// SWPath is where the direct-mode service worker is served. It has to sit at the
// origin root: a worker only controls requests below its own directory, and the
// whole point is controlling the paths a proxied page escapes to.
const SWPath = "/sw.js"

func contentType(name string) string {
	switch path.Ext(name) {
	case ".html":
		return "text/html; charset=utf-8"
	case ".css":
		return "text/css; charset=utf-8"
	case ".js":
		return "application/javascript; charset=utf-8"
	case ".svg":
		return "image/svg+xml"
	case ".json":
		return "application/json; charset=utf-8"
	case ".png":
		return "image/png"
	case ".ico":
		return "image/x-icon"
	}
	return "application/octet-stream"
}

// BootScript returns the iframe bootstrap script source.
func BootScript() ([]byte, error) { return content.ReadFile("boot.js") }

// PluginsPath is where the in-page plugin runtime is served.
const PluginsPath = "/_awp/plugins.js"

// PluginsScript returns the in-page plugin runtime source.
func PluginsScript() ([]byte, error) { return content.ReadFile("plugins.js") }

// ShareDocument returns the SPA shell with the share grant injected as
// window.__AWP_SHARE__, so the very first script that runs already knows the
// link it was opened with.
func ShareDocument(payload []byte) ([]byte, error) {
	data, err := content.ReadFile("index.html")
	if err != nil {
		return nil, err
	}
	marker := []byte("</head>")
	i := bytes.Index(data, marker)
	if i < 0 {
		return data, nil
	}
	var b bytes.Buffer
	b.Grow(len(data) + len(payload) + 64)
	b.Write(data[:i])
	b.WriteString("<script>window.__AWP_SHARE__=")
	b.Write(payload)
	b.WriteString(`;</script>
`)
	b.Write(data[i:])
	return b.Bytes(), nil
}

const shareErrorCSS = `html,body{margin:0;height:100%;background:#0b0f16;color:#e6edf6;font:15px/1.6 system-ui,-apple-system,"Segoe UI",sans-serif}
.wrap{max-width:520px;margin:0 auto;height:100%;display:grid;align-content:center;gap:10px;padding:0 24px}
h1{font-size:20px;margin:0}
.tag{color:#7f8ea3;font-size:12px;letter-spacing:.12em;text-transform:uppercase}
p{color:#9fb0c6;margin:0}
.hint{color:#63748c;font-size:13px}`

// ShareError is the standalone page shown for a broken, expired or revoked
// share link. It never loads the app shell, so nothing can be proxied from it.
func ShareError(title, detail string) []byte {
	var b bytes.Buffer
	b.WriteString(`<!DOCTYPE html><html lang="zh-CN"><head><meta charset="utf-8">`)
	b.WriteString(`<meta name="viewport" content="width=device-width, initial-scale=1">`)
	b.WriteString(`<title>AllWebProxy - `)
	b.WriteString(html.EscapeString(title))
	b.WriteString(`</title><style>`)
	b.WriteString(shareErrorCSS)
	b.WriteString(`</style></head><body><div class="wrap"><div class="tag">AllWebProxy</div><h1>`)
	b.WriteString(html.EscapeString(title))
	b.WriteString(`</h1><p>`)
	b.WriteString(html.EscapeString(detail))
	b.WriteString(`</p><p class="hint">请联系分享者重新生成一个链接。</p></div></body></html>`)
	return b.Bytes()
}

// serveScript writes a generated script with a content ETag and no-cache. The
// bootstrap is bound to the running binary: a copy cached before an upgrade
// keeps the old behaviour and silently ignores every fix, so revalidation is
// mandatory while the (tiny) body is still cheaper than a fingerprint in the
// URL that would have to be threaded through the rewriter.
func serveScript(w http.ResponseWriter, r *http.Request, data []byte) {
	sum := sha256.Sum256(data)
	etag := `"` + hex.EncodeToString(sum[:8]) + `"`
	h := w.Header()
	h.Set("Content-Type", "application/javascript; charset=utf-8")
	h.Set("Cache-Control", "no-cache")
	h.Set("ETag", etag)
	if r.Header.Get("If-None-Match") == etag {
		w.WriteHeader(http.StatusNotModified)
		return
	}
	_, _ = w.Write(data)
}

// BootHandler serves only the injected bootstrap script. A backend-only
// deployment still needs it: every proxied document loads it.
func BootHandler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		data, err := BootScript()
		if err != nil {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Access-Control-Allow-Origin", "*")
		serveScript(w, r, data)
	})
}

// PluginsHandler serves the in-page plugin runtime. Every proxied document loads
// it, so a backend-only deployment needs it too.
func PluginsHandler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		data, err := PluginsScript()
		if err != nil {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Access-Control-Allow-Origin", "*")
		serveScript(w, r, data)
	})
}

// SWScript returns the service worker source.
func SWScript() ([]byte, error) { return content.ReadFile("sw.js") }

// SWHandler serves the service worker. Service-Worker-Allowed widens its scope to
// the origin root, and no-cache keeps a stale worker from outliving a deploy.
func SWHandler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			w.Header().Set("Allow", "GET, HEAD")
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		data, err := SWScript()
		if err != nil {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/javascript; charset=utf-8")
		w.Header().Set("Service-Worker-Allowed", "/")
		w.Header().Set("Cache-Control", "no-cache")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		_, _ = w.Write(data)
	})
}

// Handler serves the frontend, falling back to index.html for unknown paths.
func Handler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == PluginsPath {
			PluginsHandler().ServeHTTP(w, r)
			return
		}
		if r.URL.Path == BootPath {
			data, err := BootScript()
			if err != nil {
				http.NotFound(w, r)
				return
			}
			w.Header().Set("Access-Control-Allow-Origin", "*")
			serveScript(w, r, data)
			return
		}
		name := strings.TrimPrefix(path.Clean("/"+r.URL.Path), "/")
		if name == "" || name == "." {
			name = "index.html"
		}
		data, err := content.ReadFile(name)
		if err != nil {
			data, err = content.ReadFile("index.html")
			if err != nil {
				http.NotFound(w, r)
				return
			}
			name = "index.html"
		}
		w.Header().Set("Content-Type", contentType(name))
		w.Header().Set("Cache-Control", "no-cache")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(data)
	})
}
