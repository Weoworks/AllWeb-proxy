// Package secure implements the hashing and envelope encryption used by
// allwebproxy. Every primitive here has a byte-for-byte twin in web/crypto.js;
// change both together and keep the cross-language test green.
package secure

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"strconv"
	"time"
)

const (
	// EnvelopeVersion is bumped whenever the wire format changes.
	EnvelopeVersion = 1
	// KeySize is the AES-256 key length.
	KeySize = 32
	// HashBytes is the number of HMAC bytes kept for a session hash (16 -> 22 base64url chars).
	HashBytes = 16
)

var (
	ErrShortCiphertext = errors.New("secure: ciphertext too short")
	ErrBadKey          = errors.New("secure: bad key size")
)

// B64 encodes bytes as unpadded base64url (the only encoding used on the wire).
func B64(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

// UnB64 decodes unpadded base64url.
func UnB64(s string) ([]byte, error) { return base64.RawURLEncoding.DecodeString(s) }

// RandomBytes returns n cryptographically random bytes.
func RandomBytes(n int) ([]byte, error) {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		return nil, err
	}
	return b, nil
}

// RandomToken returns n random bytes encoded as unpadded base64url.
func RandomToken(n int) (string, error) {
	b, err := RandomBytes(n)
	if err != nil {
		return "", err
	}
	return B64(b), nil
}

// HMACSum is HMAC-SHA256.
func HMACSum(key, msg []byte) []byte {
	m := hmac.New(sha256.New, key)
	m.Write(msg)
	return m.Sum(nil)
}

// HKDF implements RFC 5869 HKDF-SHA256 (extract + expand).
func HKDF(ikm, salt []byte, info string, length int) []byte {
	if len(salt) == 0 {
		salt = make([]byte, sha256.Size)
	}
	prk := HMACSum(salt, ikm)
	out := make([]byte, 0, length+sha256.Size)
	var t []byte
	for counter := byte(1); len(out) < length; counter++ {
		h := hmac.New(sha256.New, prk)
		h.Write(t)
		h.Write([]byte(info))
		h.Write([]byte{counter})
		t = h.Sum(nil)
		out = append(out, t...)
	}
	return out[:length]
}

// DeriveEnvelopeKey turns the shared API key into a per-session AES-256 key.
func DeriveEnvelopeKey(apiKey []byte, sessionHash string) []byte {
	return HKDF(apiKey, []byte(sessionHash), "awp/v1/envelope", KeySize)
}

// SessionHash derives the opaque proxy identifier for one visit.
//
//	hash = b64url( HMAC-SHA256(secret, "awp/v1/hash" || 0 || uid || 0 || url || 0 || nonce)[:16] )
//
// It binds the visitor identity and the requested URL, and the random nonce
// makes every visit unique even for the same pair.
func SessionHash(secret []byte, uid, targetURL, nonce string) string {
	m := hmac.New(sha256.New, secret)
	m.Write([]byte("awp/v1/hash"))
	m.Write([]byte{0})
	m.Write([]byte(uid))
	m.Write([]byte{0})
	m.Write([]byte(targetURL))
	m.Write([]byte{0})
	m.Write([]byte(nonce))
	sum := m.Sum(nil)
	return B64(sum[:HashBytes])
}

// DayBucket maps an instant onto the UTC day it belongs to.
func DayBucket(t time.Time) int64 { return t.UTC().Unix() / 86400 }

// SessionHashV2 derives the proxy identifier for one visit with two extra
// inputs on top of V1:
//
//   - fp is a quantised browser fingerprint (no IP address), so a link cannot be
//     replayed from a different browser profile;
//   - bucket is the UTC day the link was minted, so an old link stops working
//     after the grace day even if it leaked somewhere.
//
//	hash = b64url( HMAC-SHA256(secret, "awp/v2/hash" || 0 || fp || 0 || url || 0 || nonce || 0 || bucket)[:16] )
func SessionHashV2(secret []byte, fp, targetURL, nonce string, bucket int64) string {
	m := hmac.New(sha256.New, secret)
	m.Write([]byte("awp/v2/hash"))
	m.Write([]byte{0})
	m.Write([]byte(fp))
	m.Write([]byte{0})
	m.Write([]byte(targetURL))
	m.Write([]byte{0})
	m.Write([]byte(nonce))
	m.Write([]byte{0})
	m.Write([]byte(strconv.FormatInt(bucket, 10)))
	sum := m.Sum(nil)
	return B64(sum[:HashBytes])
}

// Seal encrypts plaintext with AES-256-GCM. The returned ciphertext already
// carries the 16 byte authentication tag, exactly like WebCrypto output.
func Seal(key, plaintext, aad []byte) (nonce, ciphertext []byte, err error) {
	if len(key) != KeySize {
		return nil, nil, ErrBadKey
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, nil, err
	}
	nonce = make([]byte, gcm.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return nil, nil, err
	}
	return nonce, gcm.Seal(nil, nonce, plaintext, aad), nil
}

// Open decrypts an AES-256-GCM ciphertext produced by Seal (or by web/crypto.js).
func Open(key, nonce, ciphertext, aad []byte) ([]byte, error) {
	if len(key) != KeySize {
		return nil, ErrBadKey
	}
	if len(nonce) != 12 {
		return nil, errors.New("secure: bad nonce size")
	}
	if len(ciphertext) < 16 {
		return nil, ErrShortCiphertext
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	return gcm.Open(nil, nonce, ciphertext, aad)
}

// EnvelopeAAD builds the associated data that binds a ciphertext to its context.
func EnvelopeAAD(version int, hash, kind string, status int, ts int64) []byte {
	return []byte("awp/v" + itoa(version) + "|" + hash + "|" + kind + "|" + itoa(status) + "|" + i64toa(ts))
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	neg := n < 0
	if neg {
		n = -n
	}
	var buf [20]byte
	i := len(buf)
	for n > 0 {
		i--
		buf[i] = byte('0' + n%10)
		n /= 10
	}
	if neg {
		i--
		buf[i] = '-'
	}
	return string(buf[i:])
}

func i64toa(n int64) string {
	if n == 0 {
		return "0"
	}
	neg := n < 0
	var u uint64
	if neg {
		u = uint64(-n)
	} else {
		u = uint64(n)
	}
	var buf [24]byte
	i := len(buf)
	for u > 0 {
		i--
		buf[i] = byte('0' + u%10)
		u /= 10
	}
	if neg {
		i--
		buf[i] = '-'
	}
	return string(buf[i:])
}
