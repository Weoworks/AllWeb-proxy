package proxy

import (
	"bytes"
	"net/http"
	"strings"

	"allwebproxy/web"
)

// bootPath is where the injected bootstrap script is served from.
const bootPath = web.BootPath

// injectDoc inserts two things at the very top of a proxied HTML document:
//
//  1. a <base> element pointing at the document's own proxy URL, because the
//     frontend renders decrypted HTML through iframe[srcDoc], whose base URL
//     would otherwise be the frontend origin and break every relative URL
//     (including fetch/XHR issued by scripts);
//  2. the bootstrap script, which forwards navigation intents to the parent
//     page instead of letting the sandboxed iframe navigate itself.
//
// The snippet is pure ASCII so it stays valid for documents in any charset.
func (p *Proxy) injectDoc(r *http.Request, body []byte, selfURL string, direct bool) []byte {
	snippet := p.injectionSnippet(r, selfURL, direct)
	lower := bytes.ToLower(body)
	pos := -1
	if i := indexOpenTag(lower, "<head"); i >= 0 {
		pos = i
	} else if i := indexOpenTag(lower, "<html"); i >= 0 {
		pos = i
	}
	if pos >= 0 {
		if end := bytes.IndexByte(body[pos:], '>'); end >= 0 {
			at := pos + end + 1
			out := make([]byte, 0, len(body)+len(snippet))
			out = append(out, body[:at]...)
			out = append(out, snippet...)
			out = append(out, body[at:]...)
			return out
		}
	}
	out := make([]byte, 0, len(body)+len(snippet))
	out = append(out, snippet...)
	out = append(out, body...)
	return out
}

func (p *Proxy) injectionSnippet(r *http.Request, selfURL string, direct bool) string {
	boot := strings.TrimSuffix(p.BaseURL(r), "/") + bootPath
	var b strings.Builder
	// A document served straight from its own proxy URL already has the right
	// base URL, and a <base> element would only confuse document.baseURI.
	if !direct {
		b.WriteString("<base href=\"")
		b.WriteString(escapeAttrValue(selfURL))
		b.WriteString("\">")
	}
	b.WriteString("<script src=\"")
	b.WriteString(escapeAttrValue(boot))
	b.WriteString("\" data-awp-href=\"")
	b.WriteString(escapeAttrValue(selfURL))
	if direct {
		// In direct mode the browser navigates by itself, so the bootstrap only
		// installs the network hooks instead of intercepting clicks and forms.
		b.WriteString("\" data-awp-direct=\"1")
	}
	// The script is deliberately synchronous: it installs the WebSocket and
	// history hooks, and page scripts that run at parse time must already see
	// them. It is one small same-origin request, served from the binary.
	b.WriteString("\"></script>")
	// The plugin runtime runs user installed scripts for this host. It waits for
	// DOMContentLoaded, so it never delays the document itself.
	b.WriteString("<script src=\"")
	b.WriteString(escapeAttrValue(strings.TrimSuffix(p.BaseURL(r), "/") + web.PluginsPath))
	b.WriteString("\" data-awp-host=\"")
	b.WriteString(escapeAttrValue(upstreamHost(selfURL)))
	b.WriteString("\" defer></script>")
	return b.String()
}


// upstreamHost extracts the proxied host from a proxy URL such as
// https://proxy.example/p/{hash}/www.example.com/path — the plugin runtime needs
// it to pick the scripts installed for this site.
func upstreamHost(selfURL string) string {
	rest := selfURL
	if i := strings.Index(rest, "/p/"); i >= 0 {
		rest = rest[i+3:]
	}
	// Skip the session hash: the host is the segment after it.
	if i := strings.IndexByte(rest, '/'); i >= 0 {
		rest = rest[i+1:]
	}
	if i := strings.IndexByte(rest, '/'); i >= 0 {
		rest = rest[:i]
	}
	if i := strings.IndexByte(rest, '?'); i >= 0 {
		rest = rest[:i]
	}
	if i := strings.IndexByte(rest, '#'); i >= 0 {
		rest = rest[:i]
	}
	return rest
}

// indexOpenTag finds name in lower, requiring a tag boundary after it.
func indexOpenTag(lower []byte, name string) int {
	off := 0
	for {
		i := bytes.Index(lower[off:], []byte(name))
		if i < 0 {
			return -1
		}
		at := off + i
		next := at + len(name)
		if next >= len(lower) {
			return at
		}
		switch lower[next] {
		case '>', ' ', '\t', '\n', '\r', '/':
			return at
		}
		off = next
	}
}
