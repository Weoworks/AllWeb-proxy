package api_test

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"allwebproxy/internal/api"
	"allwebproxy/internal/config"
	"allwebproxy/internal/logx"
	"allwebproxy/internal/proxy"
	"allwebproxy/internal/secure"
	"allwebproxy/internal/session"
	"allwebproxy/internal/share"
)

const testKey = "test-api-key-0123456789"
const testUID = "user-1"

func testConfig(allowPrivate bool, rawDocs bool) *config.Config {
	return &config.Config{
		Listen:           ":0",
		APIKeys:          []string{testKey},
		Secret:           []byte("unit-test-secret"),
		AllowPrivate:     allowPrivate,
		SessionTTL:       time.Hour,
		MaxSessions:      64,
		UpstreamTimeout:  5 * time.Second,
		MaxDocumentBytes: 1 << 20,
		MaxAssetBytes:    1 << 20,
		CORSOrigin:       "*",
		RawDocuments:     rawDocs,
		UserAgent:        "awp-test/0",
		LogLevel:         "error",
	}
}

func newServer(t *testing.T, cfg *config.Config) *httptest.Server {
	t.Helper()
	log := logx.New(io.Discard, "error")
	store := session.NewStore(cfg.SessionTTL, cfg.MaxSessions)
	p := proxy.New(cfg, store, log)
	a := api.New(cfg, store, p, log, share.NewRegistry(""))
	mux := http.NewServeMux()
	a.Register(mux)
	mux.Handle("/p/", p)
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv
}

var pngBytes = append([]byte{0x89, 'P', 'N', 'G', 0x0d, 0x0a, 0x1a, 0x0a}, []byte("-fake-image-body")...)

func newUpstream(t *testing.T) *httptest.Server {
	t.Helper()
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("Content-Security-Policy", "default-src 'none'")
		io.WriteString(w, "<!doctype html><html><head><title>root</title>"+
			"<link rel=stylesheet href=/s.css></head><body>"+
			"<a href=/next>next</a><img src=/img.png>"+
			"<a href=https://example.org/abs>abs</a></body></html>")
	})
	mux.HandleFunc("/next", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		io.WriteString(w, "<html><head><title>next</title></head><body>next page</body></html>")
	})
	mux.HandleFunc("/s.css", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/css")
		io.WriteString(w, "body{background:url(/bg.png)}")
	})
	mux.HandleFunc("/bg.png", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "image/png")
		w.Write(pngBytes)
	})
	mux.HandleFunc("/img.png", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "image/png")
		w.Write(pngBytes)
	})
	mux.HandleFunc("/r", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "/next", http.StatusFound)
	})
	mux.HandleFunc("/cookie", func(w http.ResponseWriter, r *http.Request) {
		http.SetCookie(w, &http.Cookie{Name: "sid", Value: "abc123", Path: "/"})
		w.Header().Set("Content-Type", "text/plain")
		io.WriteString(w, "cookie set")
	})
	mux.HandleFunc("/echo-cookie", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain")
		if c, err := r.Cookie("sid"); err == nil {
			io.WriteString(w, "sid="+c.Value)
			return
		}
		io.WriteString(w, "sid=missing")
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv
}

type sessionResp struct {
	Hash      string `json:"hash"`
	UID       string `json:"uid"`
	URL       string `json:"url"`
	Host      string `json:"host"`
	ProxyBase string `json:"proxyBase"`
	Entry     string `json:"entry"`
	ExpiresAt int64  `json:"expiresAt"`
}

func createSession(t *testing.T, srvURL, target, key string) (*http.Response, sessionResp) {
	t.Helper()
	payload, _ := json.Marshal(map[string]string{"uid": testUID, "url": target})
	req, err := http.NewRequest("POST", srvURL+"/api/session", bytes.NewReader(payload))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set(proxy.HeaderAPIKey, key)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var out sessionResp
	if resp.StatusCode == http.StatusOK {
		if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
			t.Fatalf("decode session response: %v", err)
		}
	} else {
		io.Copy(io.Discard, resp.Body)
	}
	return resp, out
}

func fetchEnvelope(t *testing.T, url string) proxy.Envelope {
	t.Helper()
	req, err := http.NewRequest("GET", url, nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set(proxy.HeaderMode, proxy.ModeEnvelope)
	req.Header.Set(proxy.HeaderAPIKey, testKey)
	req.Header.Set(proxy.HeaderUID, testUID)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("envelope request %s returned %d: %s", url, resp.StatusCode, body)
	}
	var env proxy.Envelope
	if err := json.Unmarshal(body, &env); err != nil {
		t.Fatalf("decode envelope: %v (%s)", err, body)
	}
	return env
}

func openEnvelope(t *testing.T, env proxy.Envelope) string {
	t.Helper()
	if env.CT == "" {
		t.Fatalf("envelope has no ciphertext: %+v", env)
	}
	key := secure.DeriveEnvelopeKey([]byte(testKey), env.Hash)
	nonce, err := secure.UnB64(env.Nonce)
	if err != nil {
		t.Fatal(err)
	}
	ct, err := secure.UnB64(env.CT)
	if err != nil {
		t.Fatal(err)
	}
	aad := secure.EnvelopeAAD(env.V, env.Hash, env.Kind, env.Status, env.TS)
	plain, err := secure.Open(key, nonce, ct, aad)
	if err != nil {
		t.Fatalf("open envelope: %v", err)
	}
	return string(plain)
}

func TestEndToEnd(t *testing.T) {
	up := newUpstream(t)
	srv := newServer(t, testConfig(true, true))

	resp, _ := createSession(t, srv.URL, up.URL+"/", "")
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("missing key returned %d, want 401", resp.StatusCode)
	}
	resp, _ = createSession(t, srv.URL, up.URL+"/", "wrong-key")
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("wrong key returned %d, want 401", resp.StatusCode)
	}

	resp, sess := createSession(t, srv.URL, up.URL+"/", testKey)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("create session returned %d", resp.StatusCode)
	}
	if len(sess.Hash) != 22 {
		t.Fatalf("hash is %q, want 22 chars", sess.Hash)
	}
	if !strings.HasPrefix(sess.Entry, srv.URL+"/p/"+sess.Hash+"/") {
		t.Fatalf("entry is %q", sess.Entry)
	}

	// Each visit gets its own nonce, so the hash must differ on the next call.
	_, again := createSession(t, srv.URL, up.URL+"/", testKey)
	if again.Hash == sess.Hash {
		t.Fatalf("a fresh visit reused the previous hash: %s", again.Hash)
	}
	if again.Entry == sess.Entry {
		t.Fatalf("a fresh visit reused the previous entry url")
	}

	env := fetchEnvelope(t, sess.Entry)
	if env.Kind != "html" || env.Status != 200 {
		t.Fatalf("unexpected envelope: %+v", env)
	}
	if env.Hash != sess.Hash {
		t.Fatalf("envelope hash is %s", env.Hash)
	}
	html := openEnvelope(t, env)
	if !strings.Contains(html, "<base href=") || !strings.Contains(html, sess.Entry) {
		t.Errorf("missing base injection: %s", html)
	}
	if !strings.Contains(html, "/_awp/boot.js") {
		t.Errorf("missing bootstrap script: %s", html)
	}
	wantNext := srv.URL + "/p/" + sess.Hash + "/" + sess.Host + "/next"
	if !strings.Contains(html, wantNext) {
		t.Errorf("relative link not rewritten, want %s in: %s", wantNext, html)
	}
	if !strings.Contains(html, srv.URL+"/p/"+sess.Hash+"/"+sess.Host+"/img.png") {
		t.Errorf("image src not rewritten: %s", html)
	}
	if !strings.Contains(html, srv.URL+"/p/"+sess.Hash+"/example.org/abs") {
		t.Errorf("absolute link not rewritten: %s", html)
	}
	if strings.Contains(html, "Content-Security-Policy") {
		t.Errorf("CSP should have been dropped: %s", html)
	}

	imgURL := sess.ProxyBase + sess.Host + "/img.png"
	r2, err := http.Get(imgURL)
	if err != nil {
		t.Fatal(err)
	}
	imgBody, _ := io.ReadAll(r2.Body)
	r2.Body.Close()
	if r2.StatusCode != 200 {
		t.Fatalf("static image returned %d", r2.StatusCode)
	}
	if !bytes.Equal(imgBody, pngBytes) {
		t.Fatalf("static image body mismatch: %q", imgBody)
	}
	if ct := r2.Header.Get("Content-Type"); !strings.HasPrefix(ct, "image/png") {
		t.Fatalf("static image content-type is %q", ct)
	}

	r3, err := http.Get(sess.ProxyBase + sess.Host + "/s.css")
	if err != nil {
		t.Fatal(err)
	}
	cssBody, _ := io.ReadAll(r3.Body)
	r3.Body.Close()
	if !strings.Contains(string(cssBody), srv.URL+"/p/"+sess.Hash+"/"+sess.Host+"/bg.png") {
		t.Fatalf("css url not rewritten: %s", cssBody)
	}

	renv := fetchEnvelope(t, sess.ProxyBase+sess.Host+"/r")
	if renv.Kind != "redirect" {
		t.Fatalf("expected redirect envelope, got %+v", renv)
	}
	if !strings.HasPrefix(renv.Redirect, srv.URL+"/p/"+sess.Hash+"/") {
		t.Fatalf("redirect url not proxied: %q", renv.Redirect)
	}
	nextEnv := fetchEnvelope(t, renv.Redirect)
	if nextEnv.Kind != "html" {
		t.Fatalf("expected html after redirect, got %+v", nextEnv)
	}
	if body := openEnvelope(t, nextEnv); !strings.Contains(body, "next page") {
		t.Fatalf("unexpected redirect target: %s", body)
	}
	if nextEnv.URL == "" {
		t.Fatalf("envelope should report the upstream url")
	}

	cenv := fetchEnvelope(t, sess.ProxyBase+sess.Host+"/cookie")
	if body := openEnvelope(t, cenv); !strings.Contains(body, "cookie set") {
		t.Fatalf("unexpected cookie response: %s", body)
	}
	eenv := fetchEnvelope(t, sess.ProxyBase+sess.Host+"/echo-cookie")
	if body := openEnvelope(t, eenv); !strings.Contains(body, "sid=abc123") {
		t.Fatalf("cookie was not replayed upstream: %s", body)
	}

	req, _ := http.NewRequest("GET", sess.Entry, nil)
	req.Header.Set(proxy.HeaderMode, proxy.ModeEnvelope)
	req.Header.Set(proxy.HeaderAPIKey, testKey)
	req.Header.Set(proxy.HeaderUID, "someone-else")
	bad, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	bad.Body.Close()
	if bad.StatusCode != http.StatusForbidden {
		t.Fatalf("uid mismatch returned %d, want 403", bad.StatusCode)
	}
}

func TestDocumentsRequireFrontend(t *testing.T) {
	up := newUpstream(t)
	srv := newServer(t, testConfig(true, false))

	_, sess := createSession(t, srv.URL, up.URL+"/", testKey)
	if sess.Hash == "" {
		t.Fatal("session not created")
	}
	resp, err := http.Get(sess.Entry)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("static html returned %d, want 403", resp.StatusCode)
	}
	env := fetchEnvelope(t, sess.Entry)
	if env.Kind != "html" {
		t.Fatalf("envelope kind is %s", env.Kind)
	}
	if body := openEnvelope(t, env); !strings.Contains(body, "root") {
		t.Fatalf("unexpected body: %s", body)
	}
}

func TestRejectsPrivateTargets(t *testing.T) {
	up := newUpstream(t)
	srv := newServer(t, testConfig(false, true))

	resp, _ := createSession(t, srv.URL, up.URL+"/", testKey)
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("private target returned %d, want 403", resp.StatusCode)
	}
	resp, _ = createSession(t, srv.URL, "http://localhost:8080/", testKey)
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("localhost target returned %d, want 403", resp.StatusCode)
	}
	resp, _ = createSession(t, srv.URL, "file:///etc/passwd", testKey)
	if resp.StatusCode != http.StatusBadRequest && resp.StatusCode != http.StatusForbidden {
		t.Fatalf("file scheme returned %d", resp.StatusCode)
	}
}
