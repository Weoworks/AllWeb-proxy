package secure

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
)

// TestRoundTrip exercises the primitives without leaving Go.
func TestRoundTrip(t *testing.T) {
	key := DeriveEnvelopeKey([]byte("awp_test_key"), "abcdefghijklmnopqrstuv")
	if len(key) != KeySize {
		t.Fatalf("key size = %d", len(key))
	}
	aad := EnvelopeAAD(EnvelopeVersion, "abcdefghijklmnopqrstuv", "html", 200, 1700000000)
	nonce, ct, err := Seal(key, []byte("<html>hello</html>"), aad)
	if err != nil {
		t.Fatal(err)
	}
	got, err := Open(key, nonce, ct, aad)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != "<html>hello</html>" {
		t.Fatalf("round trip mismatch: %q", got)
	}
	if _, err := Open(key, nonce, ct, []byte("other aad")); err == nil {
		t.Fatal("expected authentication failure with a different aad")
	}
}

func TestSessionHashIsDeterministic(t *testing.T) {
	secret := []byte("server-secret-value")
	a := SessionHash(secret, "user-1", "https://example.com/", "nonce-1")
	b := SessionHash(secret, "user-1", "https://example.com/", "nonce-1")
	c := SessionHash(secret, "user-2", "https://example.com/", "nonce-1")
	if a != b {
		t.Fatal("hash must be deterministic")
	}
	if a == c {
		t.Fatal("different uid must produce a different hash")
	}
	if len(a) != 22 {
		t.Fatalf("hash length = %d, want 22", len(a))
	}
}

func TestEnvelopeAADFormat(t *testing.T) {
	got := string(EnvelopeAAD(1, "abc", "html", 200, 42))
	want := "awp/v1|abc|html|200|42"
	if got != want {
		t.Fatalf("aad = %q, want %q", got, want)
	}
}

type vectorFile struct {
	SHA256      map[string]string `json:"sha256"`
	HMAC        map[string]string `json:"hmac"`
	HKDF        map[string]string `json:"hkdf"`
	EnvelopeKey struct {
		APIKey  string `json:"apiKey"`
		Hash    string `json:"hash"`
		KeyHex  string `json:"keyHex"`
	} `json:"envelopeKey"`
	SessionHash struct {
		Secret    string `json:"secret"`
		UID       string `json:"uid"`
		URL       string `json:"url"`
		Nonce     string `json:"nonce"`
		Expected  string `json:"expected"`
	} `json:"sessionHash"`
	Sealed struct {
		KeyHex   string `json:"keyHex"`
		NonceB64 string `json:"nonceB64"`
		CTB64    string `json:"ctB64"`
		AAD      string `json:"aad"`
		Plain    string `json:"plain"`
	} `json:"sealed"`
}

// TestCrossLanguage checks web/crypto.js against this package in both directions.
func TestCrossLanguage(t *testing.T) {
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node not found in PATH; skipping cross language check")
	}
	cryptoPath, err := filepath.Abs("../../web/crypto.js")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(cryptoPath); err != nil {
		t.Skipf("web/crypto.js not found: %v", err)
	}

	key := DeriveEnvelopeKey([]byte("awp_live_key"), "Sx9zQ2mKpLr4Tb8wYc1nVg")
	aad := EnvelopeAAD(EnvelopeVersion, "Sx9zQ2mKpLr4Tb8wYc1nVg", "html", 200, 1700000001)
	plain := []byte("<html><body>héllo 世界</body></html>")

	block, err := aes.NewCipher(key)
	if err != nil {
		t.Fatal(err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		t.Fatal(err)
	}
	nonce := []byte("0123456789ab")
	ct := gcm.Seal(nil, nonce, plain, aad)

	vec := vectorFile{
		SHA256: map[string]string{
			"abc":   sha256Hex([]byte("abc")),
			"hello": sha256Hex([]byte("hello")),
		},
		HMAC: map[string]string{
			"key|msg": hex.EncodeToString(HMACSum([]byte("key"), []byte("msg"))),
		},
		HKDF: map[string]string{
			"ikm|salt|info": hex.EncodeToString(HKDF([]byte("ikm"), []byte("salt"), "info", 42)),
		},
	}
	vec.EnvelopeKey.APIKey = "awp_live_key"
	vec.EnvelopeKey.Hash = "Sx9zQ2mKpLr4Tb8wYc1nVg"
	vec.EnvelopeKey.KeyHex = hex.EncodeToString(key)
	vec.SessionHash.Secret = "server-secret-value"
	vec.SessionHash.UID = "user-1"
	vec.SessionHash.URL = "https://example.com/a?b=c"
	vec.SessionHash.Nonce = "nonce-1"
	vec.SessionHash.Expected = SessionHash([]byte(vec.SessionHash.Secret), vec.SessionHash.UID, vec.SessionHash.URL, vec.SessionHash.Nonce)
	vec.Sealed.KeyHex = hex.EncodeToString(key)
	vec.Sealed.NonceB64 = B64(nonce)
	vec.Sealed.CTB64 = B64(ct)
	vec.Sealed.AAD = string(aad)
	vec.Sealed.Plain = string(plain)

	dir := t.TempDir()
	vecPath := filepath.Join(dir, "vectors.json")
	raw, err := json.MarshalIndent(vec, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(vecPath, raw, 0o600); err != nil {
		t.Fatal(err)
	}

	harness := filepath.Join(dir, "xcheck.js")
	if err := os.WriteFile(harness, []byte(xcheckJS), 0o600); err != nil {
		t.Fatal(err)
	}

	cmd := exec.Command(node, harness, cryptoPath, vecPath)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("node harness failed: %v\n%s", err, out)
	}

	var result struct {
		Checks []struct {
			Name string `json:"name"`
			OK   bool   `json:"ok"`
			Got  string `json:"got"`
			Want string `json:"want"`
		} `json:"checks"`
		Sealed struct {
			KeyHex   string `json:"keyHex"`
			NonceB64 string `json:"nonceB64"`
			CTB64    string `json:"ctB64"`
			AAD      string `json:"aad"`
			Plain    string `json:"plain"`
		} `json:"sealed"`
	}
	if err := json.Unmarshal(out, &result); err != nil {
		t.Fatalf("bad harness output: %v\n%s", err, out)
	}
	for _, c := range result.Checks {
		if !c.OK {
			t.Errorf("check %q failed: got %s want %s", c.Name, c.Got, c.Want)
		}
	}

	// Reverse direction: JS sealed it, Go must open it.
	jsKey, err := hex.DecodeString(result.Sealed.KeyHex)
	if err != nil {
		t.Fatal(err)
	}
	jsNonce, err := UnB64(result.Sealed.NonceB64)
	if err != nil {
		t.Fatal(err)
	}
	jsCT, err := UnB64(result.Sealed.CTB64)
	if err != nil {
		t.Fatal(err)
	}
	got, err := Open(jsKey, jsNonce, jsCT, []byte(result.Sealed.AAD))
	if err != nil {
		t.Fatalf("go could not open js ciphertext: %v", err)
	}
	if string(got) != result.Sealed.Plain {
		t.Fatalf("js->go plaintext mismatch: %q vs %q", got, result.Sealed.Plain)
	}
}

func sha256Hex(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

const xcheckJS = "" +
"const path = require('path');\n" +
"const fs = require('fs');\n" +
"const AWP = require(process.argv[2]);\n" +
"const vec = JSON.parse(fs.readFileSync(process.argv[3], 'utf8'));\n" +
"const hex = AWP.hex;\n" +
"const checks = [];\n" +
"function check(name, got, want) { checks.push({ name: name, ok: String(got) === String(want), got: String(got), want: String(want) }); }\n" +
"check('sha256:abc', hex(AWP.sha256(AWP.utf8('abc'))), vec.sha256['abc']);\n" +
"check('sha256:hello', hex(AWP.sha256(AWP.utf8('hello'))), vec.sha256['hello']);\n" +
"Object.keys(vec.hmac).forEach(function (k) {\n" +
"  const parts = k.split('|');\n" +
"  check('hmac:' + k, hex(AWP.hmac(AWP.utf8(parts[0]), AWP.utf8(parts[1]))), vec.hmac[k]);\n" +
"});\n" +
"Object.keys(vec.hkdf).forEach(function (k) {\n" +
"  const parts = k.split('|');\n" +
"  check('hkdf:' + k, hex(AWP.hkdf(parts[0], parts[1], parts[2], 42)), vec.hkdf[k]);\n" +
"});\n" +
"check('envelopeKey', hex(AWP.deriveEnvelopeKey(vec.envelopeKey.apiKey, vec.envelopeKey.hash)), vec.envelopeKey.keyHex);\n" +
"check('sessionHash', AWP.sessionHash(vec.sessionHash.secret, vec.sessionHash.uid, vec.sessionHash.url, vec.sessionHash.nonce), vec.sessionHash.expected);\n" +
"let plain = '';\n" +
"try {\n" +
"  const key = Buffer.from(vec.sealed.keyHex, 'hex');\n" +
"  const nonce = AWP.b64uDecode(vec.sealed.nonceB64);\n" +
"  const ct = AWP.b64uDecode(vec.sealed.ctB64);\n" +
"  const out = AWP.gcmDecrypt(new Uint8Array(key), nonce, ct, AWP.utf8(vec.sealed.aad));\n" +
"  plain = AWP.fromUtf8(out);\n" +
"} catch (e) {\n" +
"  plain = 'ERROR: ' + e.message;\n" +
"}\n" +
"check('gcm:go->js', plain, vec.sealed.plain);\n" +
"const jsPlain = '<p>from javascript 你好</p>';\n" +
"const jsNonce = AWP.b64uDecode('AAECAwQFBgcICQoL');\n" +
"const jsSealed = AWP.gcmEncrypt(new Uint8Array(Buffer.from(vec.sealed.keyHex, 'hex')), AWP.utf8(jsPlain), AWP.utf8(vec.sealed.aad), jsNonce);\n" +
"process.stdout.write(JSON.stringify({\n" +
"  checks: checks,\n" +
"  sealed: {\n" +
"    keyHex: vec.sealed.keyHex,\n" +
"    nonceB64: AWP.b64uEncode(jsSealed.nonce),\n" +
"    ctB64: AWP.b64uEncode(jsSealed.ct),\n" +
"    aad: vec.sealed.aad,\n" +
"    plain: jsPlain\n" +
"  }\n" +
"}));\n";
