package proxy

import (
	"bytes"
	"net/url"
	"strconv"
	"strings"
)

// WrapFunc turns an absolute upstream URL into the proxy URL the browser sees.
type WrapFunc func(abs *url.URL) string

type attrInfo struct {
	name     string
	start    int
	end      int
	hasValue bool
	valStart int
	valEnd   int
	quote    byte
}

type tagInfo struct {
	name      string
	start     int
	end       int
	attrs     []attrInfo
	selfClose bool
}

func isSpaceByte(c byte) bool {
	return c == ' ' || c == '\t' || c == '\n' || c == '\r' || c == '\f' || c == 0x0b
}

func lowerByte(c byte) byte {
	if c >= 'A' && c <= 'Z' {
		return c + 32
	}
	return c
}

func hasPrefixFold(b []byte, lower string) bool {
	if len(b) < len(lower) {
		return false
	}
	for i := 0; i < len(lower); i++ {
		if lowerByte(b[i]) != lower[i] {
			return false
		}
	}
	return true
}

// parseStartTag parses one start tag beginning at src[i] == '<'.
func parseStartTag(src []byte, i int) (tagInfo, bool) {
	n := len(src)
	t := tagInfo{start: i}
	j := i + 1
	nameStart := j
	for j < n && !isSpaceByte(src[j]) && src[j] != '>' && src[j] != '/' {
		j++
	}
	if j == nameStart {
		return t, false
	}
	t.name = strings.ToLower(string(src[nameStart:j]))
	for {
		for j < n && isSpaceByte(src[j]) {
			j++
		}
		if j >= n {
			return t, false
		}
		if src[j] == '>' {
			t.end = j + 1
			return t, true
		}
		if src[j] == '/' {
			j++
			if j < n && src[j] == '>' {
				t.selfClose = true
				t.end = j + 1
				return t, true
			}
			continue
		}
		a := attrInfo{start: j}
		for j < n && !isSpaceByte(src[j]) && src[j] != '=' && src[j] != '>' && src[j] != '/' {
			j++
		}
		if j == a.start {
			// Stray character such as '=' - skip it to guarantee progress.
			j++
			continue
		}
		a.name = strings.ToLower(string(src[a.start:j]))
		k := j
		for k < n && isSpaceByte(src[k]) {
			k++
		}
		if k < n && src[k] == '=' {
			k++
			for k < n && isSpaceByte(src[k]) {
				k++
			}
			a.hasValue = true
			if k < n && (src[k] == '"' || src[k] == '\'') {
				a.quote = src[k]
				k++
				a.valStart = k
				for k < n && src[k] != a.quote {
					k++
				}
				a.valEnd = k
				if k < n {
					k++
				}
			} else {
				a.valStart = k
				for k < n && !isSpaceByte(src[k]) && src[k] != '>' {
					k++
				}
				a.valEnd = k
			}
			j = k
		}
		a.end = j
		t.attrs = append(t.attrs, a)
	}
}

func (t tagInfo) attr(name string) (attrInfo, bool) {
	for _, a := range t.attrs {
		if a.name == name {
			return a, true
		}
	}
	return attrInfo{}, false
}

// rawTextElements swallow markup until their closing tag.
var rawTextElements = map[string]bool{
	"script": true, "style": true, "textarea": true, "title": true,
	"xmp": true, "iframe": true, "noembed": true, "noframes": true,
}

var commonURLAttrs = map[string]bool{
	"href": true, "src": true, "xlink:href": true, "poster": true,
	"background": true, "cite": true, "longdesc": true, "formaction": true,
	"action": true, "manifest": true, "srcset": true,
}

func isURLAttr(tag, attr string) bool {
	if attr == "data" {
		return tag == "object"
	}
	if attr == "codebase" || attr == "archive" {
		return tag == "object" || tag == "applet"
	}
	return commonURLAttrs[attr]
}

// RewriteHTML rewrites every URL-bearing attribute of an HTML document so that
// it points back at the proxy. Unrelated bytes are preserved as-is.
func RewriteHTML(src []byte, doc *url.URL, wrap WrapFunc) []byte {
	out := make([]byte, 0, len(src)+len(src)/8+64)
	n := len(src)
	i := 0
	for i < n {
		lt := bytes.IndexByte(src[i:], '<')
		if lt < 0 {
			out = append(out, src[i:]...)
			break
		}
		lt += i
		out = append(out, src[i:lt]...)
		i = lt
		rest := src[i:]

		switch {
		case hasPrefixFold(rest, "<!--"):
			if j := bytes.Index(src[i+4:], []byte("-->")); j >= 0 {
				end := i + 4 + j + 3
				out = append(out, src[i:end]...)
				i = end
				continue
			}
			out = append(out, src[i:]...)
			i = n
			continue
		case hasPrefixFold(rest, "<![cdata["):
			if j := bytes.Index(src[i+9:], []byte("]]>")); j >= 0 {
				end := i + 9 + j + 3
				out = append(out, src[i:end]...)
				i = end
				continue
			}
			out = append(out, src[i:]...)
			i = n
			continue
		case hasPrefixFold(rest, "<!") || hasPrefixFold(rest, "<?"):
			j := bytes.IndexByte(src[i:], '>')
			if j < 0 {
				out = append(out, src[i:]...)
				i = n
				continue
			}
			out = append(out, src[i:i+j+1]...)
			i = i + j + 1
			continue
		case hasPrefixFold(rest, "</"):
			j := bytes.IndexByte(src[i:], '>')
			if j < 0 {
				out = append(out, src[i:]...)
				i = n
				continue
			}
			out = append(out, src[i:i+j+1]...)
			i = i + j + 1
			continue
		}

		tag, ok := parseStartTag(src, i)
		if !ok {
			out = append(out, src[i:]...)
			i = n
			continue
		}

		switch tag.name {
		case "base":
			// A <base> would break the proxy paths: drop it entirely.
			i = tag.end
			continue
		case "meta":
			if h, ok := tag.attr("http-equiv"); ok && h.hasValue {
				equiv := strings.ToLower(strings.TrimSpace(string(src[h.valStart:h.valEnd])))
				if equiv == "refresh" {
					if c, ok := tag.attr("content"); ok && c.hasValue {
						raw := string(src[c.valStart:c.valEnd])
						ms, target := parseMetaRefresh(raw)
						if target != "" {
							if abs, ok := resolveURL(doc, target); ok {
								syn := []byte("<meta data-awp-refresh=\"" + strconv.Itoa(ms) + "\" data-awp-url=\"" +
									escapeAttrValue(wrap(abs)) + "\">")
								out = append(out, syn...)
								i = tag.end
								continue
							}
						}
					}
					i = tag.end
					continue
				}
				if strings.HasPrefix(equiv, "content-security-policy") {
					i = tag.end
					continue
				}
			}
		}

		out = rewriteTag(out, src, tag, doc, wrap)

		i = tag.end
		if rawTextElements[tag.name] {
			closeSeq := []byte("</" + tag.name)
			if j := bytes.Index(src[i:], closeSeq); j >= 0 {
				content := src[i : i+j]
				if tag.name == "style" {
					out = append(out, RewriteCSS(content, doc, wrap)...)
				} else {
					out = append(out, content...)
				}
				i += j
			} else {
				if tag.name == "style" {
					out = append(out, RewriteCSS(src[i:], doc, wrap)...)
				} else {
					out = append(out, src[i:]...)
				}
				i = n
			}
		}
	}
	return out
}

// rewriteTag copies a tag, replacing the value of URL attributes.
func rewriteTag(out, src []byte, tag tagInfo, doc *url.URL, wrap WrapFunc) []byte {
	seg := tag.start
	appendRaw := func(end int) {
		if end > seg {
			out = append(out, src[seg:end]...)
			seg = end
		}
	}
	for _, a := range tag.attrs {
		if !a.hasValue {
			continue
		}
		raw := string(src[a.valStart:a.valEnd])
		switch {
		case a.name == "integrity":
			appendRaw(a.start)
			seg = a.end
		case a.name == "style":
			if css := RewriteCSS([]byte(raw), doc, wrap); len(css) > 0 {
				appendRaw(a.valStart)
				out = append(out, escapeAttrValue(string(css))...)
				seg = a.valEnd
			}
		case a.name == "srcset":
			if v, changed := rewriteSrcset(doc, raw, wrap); changed {
				appendRaw(a.valStart)
				out = append(out, escapeAttrValue(v)...)
				seg = a.valEnd
			}
		case isURLAttr(tag.name, a.name):
			if v, ok := rewriteURLValue(doc, raw, wrap); ok {
				appendRaw(a.valStart)
				out = append(out, escapeAttrValue(v)...)
				seg = a.valEnd
			}
		}
	}
	appendRaw(tag.end)
	return out
}

func parseMetaRefresh(content string) (int, string) {
	parts := strings.SplitN(content, ";", 2)
	ms := 0
	if s := strings.TrimSpace(parts[0]); s != "" {
		if f, err := strconv.ParseFloat(s, 64); err == nil {
			ms = int(f * 1000)
		}
	}
	if len(parts) < 2 {
		return ms, ""
	}
	rest := strings.TrimSpace(parts[1])
	if len(rest) >= 3 && strings.EqualFold(rest[:3], "url") {
		rest = rest[3:]
		rest = strings.TrimSpace(rest)
		if strings.HasPrefix(rest, "=") {
			rest = strings.TrimSpace(rest[1:])
		}
	}
	rest = strings.Trim(rest, "'\"")
	return ms, rest
}

func decodeAttrEntities(s string) string {
	if !strings.Contains(s, "&") {
		return s
	}
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); i++ {
		if s[i] != '&' {
			b.WriteByte(s[i])
			continue
		}
		semi := strings.IndexByte(s[i:], ';')
		if semi <= 0 || semi > 12 {
			b.WriteByte(s[i])
			continue
		}
		ent := s[i+1 : i+semi]
		repl := ""
		switch strings.ToLower(ent) {
		case "amp":
			repl = "&"
		case "lt":
			repl = "<"
		case "gt":
			repl = ">"
		case "quot":
			repl = "\""
		case "apos":
			repl = "'"
		case "#39", "#039":
			repl = "'"
		case "#38", "#038":
			repl = "&"
		case "#47", "#047":
			repl = "/"
		}
		if repl == "" {
			b.WriteByte(s[i])
			continue
		}
		b.WriteString(repl)
		i += semi
	}
	return b.String()
}

func escapeAttrValue(s string) string {
	if !strings.ContainsAny(s, "&\"<>") {
		return s
	}
	var b strings.Builder
	b.Grow(len(s) + 8)
	for i := 0; i < len(s); i++ {
		switch s[i] {
		case '&':
			b.WriteString("&amp;")
		case '"':
			b.WriteString("&quot;")
		case '<':
			b.WriteString("&lt;")
		case '>':
			b.WriteString("&gt;")
		default:
			b.WriteByte(s[i])
		}
	}
	return b.String()
}

// resolveURL resolves a raw (entity encoded) reference against the document URL.
func resolveURL(doc *url.URL, raw string) (*url.URL, bool) {
	s := strings.TrimSpace(decodeAttrEntities(raw))
	if s == "" || strings.HasPrefix(s, "#") {
		return nil, false
	}
	if idx := strings.IndexByte(s, ':'); idx > 0 {
		if !strings.ContainsAny(s[:idx], "/?#") {
			scheme := strings.ToLower(s[:idx])
			if scheme != "http" && scheme != "https" {
				return nil, false
			}
		}
	}
	ref, err := url.Parse(s)
	if err != nil {
		return nil, false
	}
	if ref.Scheme != "" && ref.Scheme != "http" && ref.Scheme != "https" {
		return nil, false
	}
	abs := doc.ResolveReference(ref)
	if abs.Host == "" {
		return nil, false
	}
	if abs.Scheme == "" {
		abs.Scheme = doc.Scheme
	}
	return abs, true
}

func rewriteURLValue(doc *url.URL, raw string, wrap WrapFunc) (string, bool) {
	abs, ok := resolveURL(doc, raw)
	if !ok {
		return "", false
	}
	return wrap(abs), true
}

// splitSrcset splits on the commas that separate candidates, keeping data: URLs intact.
func splitSrcset(s string) []string {
	var parts []string
	start := 0
	for i := 0; i < len(s); i++ {
		if s[i] != ',' {
			continue
		}
		seg := strings.TrimSpace(s[start:i])
		isData := strings.HasPrefix(strings.ToLower(seg), "data:")
		hasSpace := strings.ContainsAny(seg, " \t\r\n")
		if isData && !hasSpace {
			continue
		}
		parts = append(parts, s[start:i])
		start = i + 1
	}
	parts = append(parts, s[start:])
	return parts
}

func rewriteSrcset(doc *url.URL, raw string, wrap WrapFunc) (string, bool) {
	parts := splitSrcset(raw)
	changed := false
	for i, p := range parts {
		fields := strings.Fields(p)
		if len(fields) == 0 {
			continue
		}
		if v, ok := rewriteURLValue(doc, fields[0], wrap); ok {
			fields[0] = v
			parts[i] = strings.Join(fields, " ")
			changed = true
		}
	}
	if !changed {
		return raw, false
	}
	return strings.Join(parts, ", "), true
}

// RewriteCSS rewrites url(...) and @import "..." references inside CSS.
func RewriteCSS(src []byte, doc *url.URL, wrap WrapFunc) []byte {
	out := make([]byte, 0, len(src)+64)
	n := len(src)
	i := 0
	for i < n {
		if (src[i] == 'u' || src[i] == 'U') && hasPrefixFold(src[i:], "url(") {
			j := i + 4
			for j < n && isSpaceByte(src[j]) {
				j++
			}
			var val string
			if j < n && (src[j] == '"' || src[j] == '\'') {
				q := src[j]
				k := j + 1
				for k < n && src[k] != q {
					k++
				}
				val = string(src[j+1 : k])
				if k < n {
					k++
				}
				for k < n && isSpaceByte(src[k]) {
					k++
				}
				if k < n && src[k] == ')' {
					k++
				}
				if v, ok := rewriteURLValue(doc, val, wrap); ok {
					out = append(out, "url(\""...)
					out = append(out, cssEscape(v)...)
					out = append(out, "\")"...)
					i = k
					continue
				}
				out = append(out, src[i:k]...)
				i = k
				continue
			}
			k := j
			for k < n && src[k] != ')' {
				k++
			}
			val = string(src[j:k])
			if k < n {
				k++
			}
			if v, ok := rewriteURLValue(doc, val, wrap); ok {
				out = append(out, "url(\""...)
				out = append(out, cssEscape(v)...)
				out = append(out, "\")"...)
				i = k
				continue
			}
			out = append(out, src[i:k]...)
			i = k
			continue
		}
		if src[i] == '@' && hasPrefixFold(src[i:], "@import") {
			j := i + 7
			for j < n && isSpaceByte(src[j]) {
				j++
			}
			if j < n && (src[j] == '"' || src[j] == '\'') {
				q := src[j]
				k := j + 1
				for k < n && src[k] != q {
					k++
				}
				val := string(src[j+1 : k])
				if k < n {
					k++
				}
				if v, ok := rewriteURLValue(doc, val, wrap); ok {
					out = append(out, src[i:j]...)
					out = append(out, q)
					out = append(out, cssEscape(v)...)
					out = append(out, q)
					i = k
					continue
				}
				out = append(out, src[i:k]...)
				i = k
				continue
			}
			out = append(out, src[i:j]...)
			i = j
			continue
		}
		out = append(out, src[i])
		i++
	}
	return out
}

func cssEscape(s string) string {
	if !strings.ContainsAny(s, "\"\\\n\r") {
		return s
	}
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		switch s[i] {
		case '"':
			b.WriteString("\\\"")
		case '\\':
			b.WriteString("\\\\")
		case '\n':
			b.WriteString("\\a ")
		case '\r':
			b.WriteString("\\d ")
		default:
			b.WriteByte(s[i])
		}
	}
	return b.String()
}
