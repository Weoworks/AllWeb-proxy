package secure

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

// SelfSigned describes the certificate pair produced by EnsureSelfSigned.
type SelfSigned struct {
	CertPath    string
	KeyPath     string
	Hosts       []string
	NotAfter    time.Time
	Fingerprint string
	Created     bool
}

// EnsureSelfSigned returns a usable self-signed certificate pair covering
// hosts, generating a fresh one inside dir when the stored pair is missing,
// unreadable, close to expiry or does not cover every requested name.
//
// The generated pair is stable across restarts, so browsers that were told to
// trust the certificate keep working.
func EnsureSelfSigned(dir string, hosts []string) (*SelfSigned, error) {
	want := normalizeHosts(hosts)
	certPath := filepath.Join(dir, "tls.crt")
	keyPath := filepath.Join(dir, "tls.key")

	if s, ok := loadSelfSigned(certPath, keyPath, want); ok {
		return s, nil
	}

	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, fmt.Errorf("tls dir: %w", err)
	}

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("tls key: %w", err)
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 120))
	if err != nil {
		return nil, fmt.Errorf("tls serial: %w", err)
	}

	now := time.Now()
	tmpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: want[0], Organization: []string{"allwebproxy self-signed"}},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.AddDate(10, 0, 0),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment | x509.KeyUsageCertSign,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	for _, h := range want {
		if ip := net.ParseIP(h); ip != nil {
			tmpl.IPAddresses = append(tmpl.IPAddresses, ip)
			continue
		}
		tmpl.DNSNames = append(tmpl.DNSNames, h)
	}

	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return nil, fmt.Errorf("tls cert: %w", err)
	}
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		return nil, fmt.Errorf("tls key encode: %w", err)
	}

	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	if certPEM == nil || keyPEM == nil {
		return nil, errors.New("tls: pem encode failed")
	}
	if err := os.WriteFile(certPath, certPEM, 0o644); err != nil {
		return nil, fmt.Errorf("tls cert write: %w", err)
	}
	if err := os.WriteFile(keyPath, keyPEM, 0o600); err != nil {
		return nil, fmt.Errorf("tls key write: %w", err)
	}
	// WriteFile only applies the mode on creation; a leftover file keeps its
	// old bits, so tighten the key explicitly.
	if err := os.Chmod(keyPath, 0o600); err != nil {
		return nil, fmt.Errorf("tls key chmod: %w", err)
	}

	sum := sha256.Sum256(der)
	return &SelfSigned{
		CertPath:    certPath,
		KeyPath:     keyPath,
		Hosts:       want,
		NotAfter:    tmpl.NotAfter,
		Fingerprint: hex.EncodeToString(sum[:]),
		Created:     true,
	}, nil
}

// loadSelfSigned reports whether the stored pair can be reused for want.
func loadSelfSigned(certPath, keyPath string, want []string) (*SelfSigned, bool) {
	certPEM, err := os.ReadFile(certPath)
	if err != nil {
		return nil, false
	}
	keyPEM, err := os.ReadFile(keyPath)
	if err != nil {
		return nil, false
	}
	block, _ := pem.Decode(certPEM)
	if block == nil || block.Type != "CERTIFICATE" {
		return nil, false
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return nil, false
	}
	if time.Until(cert.NotAfter) < 24*time.Hour || time.Now().Before(cert.NotBefore.Add(-2*time.Minute)) {
		return nil, false
	}
	keyBlock, _ := pem.Decode(keyPEM)
	if keyBlock == nil {
		return nil, false
	}
	key, err := x509.ParseECPrivateKey(keyBlock.Bytes)
	if err != nil {
		return nil, false
	}
	if !key.PublicKey.Equal(cert.PublicKey) {
		return nil, false
	}
	for _, h := range want {
		if !coversHost(cert, h) {
			return nil, false
		}
	}
	sum := sha256.Sum256(cert.Raw)
	return &SelfSigned{
		CertPath:    certPath,
		KeyPath:     keyPath,
		Hosts:       want,
		NotAfter:    cert.NotAfter,
		Fingerprint: hex.EncodeToString(sum[:]),
	}, true
}

func coversHost(cert *x509.Certificate, host string) bool {
	if ip := net.ParseIP(host); ip != nil {
		for _, got := range cert.IPAddresses {
			if got.Equal(ip) {
				return true
			}
		}
		return false
	}
	for _, name := range cert.DNSNames {
		if strings.EqualFold(name, host) {
			return true
		}
	}
	return false
}

// normalizeHosts lowercases, trims, de-duplicates and completes the host list.
func normalizeHosts(hosts []string) []string {
	seen := map[string]bool{}
	var out []string
	add := func(h string) {
		h = strings.ToLower(strings.TrimSpace(h))
		h = strings.Trim(h, "[]")
		if h == "" || seen[h] {
			return
		}
		seen[h] = true
		out = append(out, h)
	}
	for _, h := range hosts {
		add(h)
	}
	add("localhost")
	add("127.0.0.1")
	add("::1")
	if len(out) == 0 {
		out = []string{"localhost"}
	}
	return out
}

// HostsOf returns the hostnames carried by a certificate file, for diagnostics.
func HostsOf(certPath string) []string {
	pemBytes, err := os.ReadFile(certPath)
	if err != nil {
		return nil
	}
	block, _ := pem.Decode(pemBytes)
	if block == nil {
		return nil
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return nil
	}
	var out []string
	for _, n := range cert.DNSNames {
		out = append(out, n)
	}
	for _, ip := range cert.IPAddresses {
		out = append(out, ip.String())
	}
	sort.Strings(out)
	return out
}
