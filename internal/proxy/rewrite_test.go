package proxy

import (
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"allwebproxy/internal/config"
)

func testWrap(u *url.URL) string { return "P/" + u.String() }

func mustURL(t *testing.T, raw string) *url.URL {
	t.Helper()
	u, err := url.Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	return u
}

func TestRewriteHTML(t *testing.T) {
	doc := mustURL(t, "https://example.com/dir/page.html")
	src := `<!doctype html>
<html><head>
<base href="https://cdn.example.com/">
<meta http-equiv="Content-Security-Policy" content="default-src 'self'">
<meta http-equiv="refresh" content="3; url=/next">
<link rel="stylesheet" href="style.css">
<style>@import "a.css"; .x { background: url(/i.png) }</style>
</head>
<body style="background:url(bg.png)">
<a href="/x">abs path</a>
<a href="#top">fragment</a>
<a href="mailto:a@b.c">mail</a>
<a href="javascript:void(0)">js</a>
<img src="pic.png" srcset="small.png 1x, /big.png 2x">
<form action="/post" method="post"></form>
<script>var s = "<a href='/no'>";</script>
</body></html>`
	got := string(RewriteHTML([]byte(src), doc, testWrap))

	want := []string{
		`href="P/https://example.com/x"`,
		`href="#top"`,
		`href="mailto:a@b.c"`,
		`href="javascript:void(0)"`,
		`src="P/https://example.com/dir/pic.png"`,
		`srcset="P/https://example.com/dir/small.png 1x, P/https://example.com/big.png 2x"`,
		`action="P/https://example.com/post"`,
		`href="P/https://example.com/dir/style.css"`,
		`P/https://example.com/dir/a.css`,
		`P/https://example.com/i.png`,
		`P/https://example.com/dir/bg.png`,
		`data-awp-refresh="3000"`,
		`data-awp-url="P/https://example.com/next"`,
		`var s = "<a href='/no'>";`,
	}
	for _, w := range want {
		if !strings.Contains(got, w) {
			t.Errorf("missing %q in output:\n%s", w, got)
		}
	}
	bad := []string{"<base", "Content-Security-Policy", `http-equiv="refresh"`}
	for _, b := range bad {
		if strings.Contains(got, b) {
			t.Errorf("unexpected %q kept in output:\n%s", b, got)
		}
	}
}

func TestRewriteCSS(t *testing.T) {
	doc := mustURL(t, "https://example.com/css/main.css")
	src := `@import "base.css";
@import url(theme.css);
body { background: url(../img/bg.png) no-repeat; }
.a { background-image: url("data:image/png;base64,AAAA"); }
.b { background: url(#frag); }
@font-face { src: url(//cdn.example.com/f.woff2) format("woff2"); }`
	got := string(RewriteCSS([]byte(src), doc, testWrap))
	want := []string{
		`P/https://example.com/css/base.css`,
		`P/https://example.com/css/theme.css`,
		`P/https://example.com/img/bg.png`,
		`data:image/png;base64,AAAA`,
		`url(#frag)`,
		`P/https://cdn.example.com/f.woff2`,
	}
	for _, w := range want {
		if !strings.Contains(got, w) {
			t.Errorf("missing %q in output:\n%s", w, got)
		}
	}
}

func TestInjectDoc(t *testing.T) {
	p := &Proxy{cfg: &config.Config{PublicBase: "https://proxy.test"}}
	r := httptest.NewRequest("GET", "https://proxy.test/p/abc/example.com/", nil)

	got := string(p.injectDoc(r, []byte("<html><head><title>t</title></head><body>x</body></html>"), "https://proxy.test/p/abc/example.com/dir/page.html", false))
	if !strings.HasPrefix(got, "<html><head><base href=") {
		t.Fatalf("injection not right after head tag: %s", got)
	}
	for _, w := range []string{
		`<base href="https://proxy.test/p/abc/example.com/dir/page.html">`,
		`<script src="https://proxy.test/_awp/boot.js" data-awp-href="https://proxy.test/p/abc/example.com/dir/page.html"`,
	} {
		if !strings.Contains(got, w) {
			t.Errorf("missing %q in %s", w, got)
		}
	}

	got = string(p.injectDoc(r, []byte("<html lang=en><body>x</body></html>"), "https://proxy.test/p/abc/e.com/", false))
	if !strings.HasPrefix(got, "<html lang=en><base") {
		t.Fatalf("expected injection after html tag: %s", got)
	}

	got = string(p.injectDoc(r, []byte("just text"), "https://proxy.test/p/abc/e.com/", false))
	if !strings.HasPrefix(got, "<base") {
		t.Fatalf("expected prefix injection: %s", got)
	}
}
