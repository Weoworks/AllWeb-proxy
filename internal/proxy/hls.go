package proxy

import (
	"net/url"
	"strings"
)

// HLS playlists are text files that point at other playlists, at key files and
// at media segments. Every one of those URIs has to be turned into a proxy URL,
// otherwise the player would talk to the origin directly (or, worse, resolve a
// relative segment name against the proxy path and 404).
var hlsTypes = map[string]bool{
	"application/vnd.apple.mpegurl": true,
	"application/x-mpegurl":         true,
	"application/mpegurl":           true,
	"audio/mpegurl":                 true,
	"audio/x-mpegurl":               true,
}

// IsPlaylist reports whether a response is an HLS playlist.
func IsPlaylist(upPath, contentType string) bool {
	ct := contentType
	if i := strings.IndexByte(ct, ';'); i >= 0 {
		ct = ct[:i]
	}
	if hlsTypes[strings.ToLower(strings.TrimSpace(ct))] {
		return true
	}
	p := strings.ToLower(upPath)
	return strings.HasSuffix(p, ".m3u8") || strings.HasSuffix(p, ".m3u")
}

// RewritePlaylist rewrites every URI in an HLS playlist so that playlists,
// encryption keys and media segments are all fetched through the proxy.
//
// The playlist grammar is line based: a line is either a tag (#...) or a URI.
// Tags such as EXT-X-KEY, EXT-X-MAP and EXT-X-MEDIA carry their target in a
// URI="..." attribute, so both shapes are handled.
func RewritePlaylist(src []byte, doc *url.URL, wrap WrapFunc) []byte {
	var out []byte
	rest := src
	for len(rest) > 0 {
		var line []byte
		nl := false
		if i := strings.IndexByte(string(rest), '\n'); i >= 0 {
			line, rest = rest[:i], rest[i+1:]
			nl = true
		} else {
			line, rest = rest, nil
		}
		cr := false
		if n := len(line); n > 0 && line[n-1] == '\r' {
			line, cr = line[:n-1], true
		}
		trimmed := strings.TrimSpace(string(line))
		switch {
		case trimmed == "":
			out = append(out, line...)
		case strings.HasPrefix(trimmed, "#"):
			out = append(out, rewritePlaylistTag(string(line), doc, wrap)...)
		default:
			out = append(out, rewritePlaylistURI(trimmed, doc, wrap)...)
		}
		if cr {
			out = append(out, '\r')
		}
		if nl {
			out = append(out, '\n')
		}
	}
	return out
}

// rewritePlaylistTag rewrites the URI="..." attribute of a playlist tag and
// leaves everything else byte for byte alone.
func rewritePlaylistTag(line string, doc *url.URL, wrap WrapFunc) string {
	if !strings.Contains(line, "URI=") {
		return line
	}
	var b strings.Builder
	b.Grow(len(line) + 32)
	rest := line
	for {
		i := strings.Index(rest, "URI=")
		if i < 0 {
			b.WriteString(rest)
			return b.String()
		}
		b.WriteString(rest[:i])
		rest = rest[i+4:]
		quote := byte('"')
		if len(rest) > 0 && (rest[0] == '"' || rest[0] == '\'') {
			quote = rest[0]
			rest = rest[1:]
		}
		j := strings.IndexByte(rest, quote)
		if j < 0 {
			b.WriteString("URI=")
			b.WriteString(rest)
			return b.String()
		}
		raw := rest[:j]
		rest = rest[j+1:]
		b.WriteString("URI=\"")
		b.WriteString(escapeAttrValue(rewritePlaylistURI(raw, doc, wrap)))
		b.WriteString("\"")
	}
}

// rewritePlaylistURI resolves one playlist reference and wraps it.
func rewritePlaylistURI(raw string, doc *url.URL, wrap WrapFunc) string {
	raw = strings.TrimSpace(raw)
	if raw == "" || strings.HasPrefix(raw, "#") {
		return raw
	}
	abs, ok := resolveURL(doc, raw)
	if !ok {
		return raw
	}
	return wrap(abs)
}
