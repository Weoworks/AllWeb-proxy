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

	"allwebproxy/internal/proxy"
	"allwebproxy/internal/secure"
	"allwebproxy/internal/share"
)

type shareResp struct {
	Hash      string `json:"hash"`
	UID       string `json:"uid"`
	URL       string `json:"url"`
	Host      string `json:"host"`
	Entry     string `json:"entry"`
	Link      string `json:"link"`
	Token     string `json:"token"`
	ExpiresAt int64  `json:"expiresAt"`
	Share     struct {
		Token     string `json:"token"`
		Secret    string `json:"secret"`
		ExpiresAt int64  `json:"expiresAt"`
		Host      string `json:"host"`
		URL       string `json:"url"`
	} `json:"share"`
}

func createShare(t *testing.T, srvURL, target string, ttl int64) (*http.Response, shareResp) {
	t.Helper()
	payload, _ := json.Marshal(map[string]any{"uid": testUID, "url": target, "ttl": ttl})
	req, err := http.NewRequest("POST", srvURL+"/api/share", bytes.NewReader(payload))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set(proxy.HeaderAPIKey, testKey)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var out shareResp
	body, _ := io.ReadAll(resp.Body)
	if resp.StatusCode == http.StatusOK {
		if err := json.Unmarshal(body, &out); err != nil {
			t.Fatalf("decode share response: %v (%s)", err, body)
		}
	}
	return resp, out
}

func get(t *testing.T, url string, hdr map[string]string) (int, string) {
	t.Helper()
	req, err := http.NewRequest("GET", url, nil)
	if err != nil {
		t.Fatal(err)
	}
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(body)
}

func postForm(t *testing.T, url string, hdr map[string]string) (int, string) {
	t.Helper()
	req, err := http.NewRequest("POST", url, strings.NewReader("a=1"))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(body)
}

func TestShareLink(t *testing.T) {
	up := newUpstream(t)
	other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, "other site")
	}))
	t.Cleanup(other.Close)
	srv := newServer(t, testConfig(true, false))

	resp, sh := createShare(t, srv.URL, up.URL+"/", 3600)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("create share returned %d", resp.StatusCode)
	}
	if len(sh.Hash) != 22 {
		t.Fatalf("hash %q has length %d, want 22", sh.Hash, len(sh.Hash))
	}
	if sh.Token == "" || sh.Share.Secret == "" || sh.Share.Token != sh.Token {
		t.Fatalf("share payload incomplete: %+v", sh)
	}
	if !strings.HasSuffix(sh.Link, "/s/"+sh.Token) {
		t.Fatalf("link %q does not point at /s/{token}", sh.Link)
	}
	if sh.ExpiresAt <= time.Now().Unix() {
		t.Fatalf("share expiresAt %d is not in the future", sh.ExpiresAt)
	}

	// The page embeds the grant, the JSON API returns it.
	code, page := get(t, sh.Link, nil)
	if code != http.StatusOK {
		t.Fatalf("share page returned %d", code)
	}
	if !strings.Contains(page, "window.__AWP_SHARE__") {
		t.Fatalf("share page does not embed the grant")
	}
	code, body := get(t, srv.URL+"/api/share/"+sh.Token, nil)
	if code != http.StatusOK {
		t.Fatalf("share api returned %d: %s", code, body)
	}
	if strings.Contains(body, testKey) {
		t.Fatalf("share api leaked the backend api key")
	}

	// The visitor decrypts with the per-link secret, and needs no api key.
	code, envBody := get(t, sh.Entry, map[string]string{
		proxy.HeaderMode:  proxy.ModeEnvelope,
		proxy.HeaderUID:   testUID,
		proxy.HeaderShare: sh.Share.Secret,
	})
	if code != http.StatusOK {
		t.Fatalf("share envelope returned %d: %s", code, envBody)
	}
	var env proxy.Envelope
	if err := json.Unmarshal([]byte(envBody), &env); err != nil {
		t.Fatalf("decode envelope: %v", err)
	}
	plain := openWith(t, env, []byte(sh.Share.Secret))
	if !strings.Contains(plain, "root") {
		t.Fatalf("decrypted share document missing upstream content: %q", plain)
	}

	// Without the link secret the envelope is refused.
	code, _ = get(t, sh.Entry, map[string]string{
		proxy.HeaderMode: proxy.ModeEnvelope,
		proxy.HeaderUID:  testUID,
	})
	if code != http.StatusUnauthorized {
		t.Fatalf("share envelope without token returned %d, want 401", code)
	}

	// Writing outside the shared host stays refused even when guests may browse.
	sub := strings.TrimPrefix(other.URL, "http://")
	code, body = postForm(t, srv.URL+"/p/"+sh.Hash+"/"+sub+"/", map[string]string{
		proxy.HeaderUID: testUID,
	})
	if code != http.StatusForbidden {
		t.Fatalf("cross host write returned %d, want 403: %s", code, body)
	}
	if !strings.Contains(body, "only allows") {
		t.Fatalf("cross host refusal does not explain the scope: %s", body)
	}
	// Reading another host is allowed: the guest policy is on by default.
	code, body = get(t, srv.URL+"/p/"+sh.Hash+"/"+sub+"/", map[string]string{
		proxy.HeaderUID: testUID,
	})
	if code != http.StatusOK {
		t.Fatalf("cross host read returned %d, want 200 with guest freedom on: %s", code, body)
	}
}

func openWith(t *testing.T, env proxy.Envelope, ikm []byte) string {
	t.Helper()
	if env.CT == "" {
		t.Fatalf("envelope has no ciphertext: %+v", env)
	}
	key := secure.DeriveEnvelopeKey(ikm, env.Hash)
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
		t.Fatalf("open share envelope: %v", err)
	}
	return string(plain)
}

func TestShareExpiryAndRevoke(t *testing.T) {
	up := newUpstream(t)
	srv := newServer(t, testConfig(true, false))

	// An already expired grant is refused by both entry points.
	expired := &share.Grant{
		V:     share.Version,
		UID:   testUID,
		URL:   up.URL + "/",
		Nonce: "expired-nonce",
		Host:  strings.TrimPrefix(up.URL, "http://"),
		Exp:   time.Now().Add(-time.Minute).Unix(),
		Key:   "expired-link-secret-0123456789abcd",
	}
	token, err := expired.Encode([]byte("unit-test-secret"))
	if err != nil {
		t.Fatal(err)
	}
	code, body := get(t, srv.URL+"/api/share/"+token, nil)
	if code != http.StatusGone {
		t.Fatalf("expired share api returned %d, want 410: %s", code, body)
	}
	code, page := get(t, srv.URL+"/s/"+token, nil)
	if code != http.StatusGone {
		t.Fatalf("expired share page returned %d, want 410", code)
	}
	if !strings.Contains(page, "过期") {
		t.Fatalf("expired page does not explain expiry")
	}

	// Revoking kills the link immediately.
	_, sh := createShare(t, srv.URL, up.URL+"/", 3600)
	if code, _ := get(t, sh.Link, nil); code != http.StatusOK {
		t.Fatalf("fresh share page returned %d", code)
	}
	req, _ := http.NewRequest("DELETE", srv.URL+"/api/share/"+sh.Token, nil)
	req.Header.Set(proxy.HeaderAPIKey, testKey)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	io.Copy(io.Discard, resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("revoke returned %d", resp.StatusCode)
	}
	if code, _ := get(t, sh.Link, nil); code != http.StatusGone {
		t.Fatalf("revoked share page returned %d, want 410", code)
	}
	if code, _ := get(t, srv.URL+"/api/share/"+sh.Token, nil); code != http.StatusGone {
		t.Fatalf("revoked share api returned %d, want 410", code)
	}

	// Garbage tokens never reach the proxy.
	if code, _ := get(t, srv.URL+"/s/not-a-token", nil); code != http.StatusForbidden {
		t.Fatalf("garbage share page returned %d, want 403", code)
	}
	if code, _ := get(t, srv.URL+"/api/share/not-a-token", nil); code != http.StatusForbidden {
		t.Fatalf("garbage share api returned %d, want 403", code)
	}
}
