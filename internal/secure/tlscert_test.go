package secure

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"os"
	"runtime"
	"testing"
	"time"
)

func loadCert(t *testing.T, path string) *x509.Certificate {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read cert: %v", err)
	}
	block, _ := pem.Decode(b)
	if block == nil {
		t.Fatal("cert is not pem")
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatalf("parse cert: %v", err)
	}
	return cert
}

func TestEnsureSelfSignedGeneratesAndReuses(t *testing.T) {
	dir := t.TempDir()
	first, err := EnsureSelfSigned(dir, []string{"proxy.example.com", "38.76.219.142"})
	if err != nil {
		t.Fatalf("generate: %v", err)
	}
	if !first.Created {
		t.Fatal("first call should create a certificate")
	}
	if len(first.Fingerprint) != 64 {
		t.Fatalf("fingerprint length = %d", len(first.Fingerprint))
	}

	// The pair must be loadable as a TLS certificate and self-signed.
	if _, err := tls.LoadX509KeyPair(first.CertPath, first.KeyPath); err != nil {
		t.Fatalf("load pair: %v", err)
	}
	cert := loadCert(t, first.CertPath)
	if err := cert.CheckSignatureFrom(cert); err != nil {
		t.Fatalf("not self-signed: %v", err)
	}
	if time.Until(cert.NotAfter) < 9*365*24*time.Hour {
		t.Fatalf("certificate expires too soon: %v", cert.NotAfter)
	}

	// Every requested host must be covered, plus the loopback defaults.
	for _, host := range []string{"proxy.example.com", "38.76.219.142", "localhost", "127.0.0.1"} {
		if !coversHost(cert, host) {
			t.Fatalf("certificate does not cover %s (dns=%v ips=%v)", host, cert.DNSNames, cert.IPAddresses)
		}
	}

	// The private key must stay private.
	st, err := os.Stat(first.KeyPath)
	if err != nil {
		t.Fatalf("stat key: %v", err)
	}
	// Windows has no unix permission bits: only the read-only flag exists.
	if runtime.GOOS != "windows" && st.Mode().Perm() != 0o600 {
		t.Fatalf("key mode = %v, want 0600", st.Mode().Perm())
	}

	// A second call with the same hosts reuses the stored pair.
	second, err := EnsureSelfSigned(dir, []string{"38.76.219.142", "proxy.example.com"})
	if err != nil {
		t.Fatalf("reuse: %v", err)
	}
	if second.Created {
		t.Fatal("second call regenerated the certificate")
	}
	if second.Fingerprint != first.Fingerprint {
		t.Fatalf("fingerprint changed: %s -> %s", first.Fingerprint, second.Fingerprint)
	}

	// A new host forces a fresh certificate that covers everything.
	third, err := EnsureSelfSigned(dir, []string{"proxy.example.com", "38.76.219.142", "awp.internal"})
	if err != nil {
		t.Fatalf("regenerate: %v", err)
	}
	if !third.Created {
		t.Fatal("adding a host should regenerate the certificate")
	}
	if third.Fingerprint == first.Fingerprint {
		t.Fatal("regenerated certificate kept the old fingerprint")
	}
	cert3 := loadCert(t, third.CertPath)
	for _, host := range []string{"proxy.example.com", "38.76.219.142", "awp.internal"} {
		if !coversHost(cert3, host) {
			t.Fatalf("regenerated certificate misses %s", host)
		}
	}
}

func TestEnsureSelfSignedRepairsBrokenPair(t *testing.T) {
	dir := t.TempDir()
	if _, err := EnsureSelfSigned(dir, []string{"awp.local"}); err != nil {
		t.Fatalf("generate: %v", err)
	}
	// Truncate the key: the next call must notice and rewrite both files.
	if err := os.WriteFile(dir+"/tls.key", []byte("garbage"), 0o600); err != nil {
		t.Fatalf("corrupt key: %v", err)
	}
	again, err := EnsureSelfSigned(dir, []string{"awp.local"})
	if err != nil {
		t.Fatalf("repair: %v", err)
	}
	if !again.Created {
		t.Fatal("broken key should be replaced")
	}
	if _, err := tls.LoadX509KeyPair(again.CertPath, again.KeyPath); err != nil {
		t.Fatalf("load repaired pair: %v", err)
	}
}
