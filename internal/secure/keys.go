// Package secure implements WMS1, the encrypted transport used when no TLS is
// available. It is deliberately a thin composition of well-studied parts:
//
//	handshake : Noise_NK / Noise_NKpsk0 over X25519, ChaCha20-Poly1305, BLAKE2s
//	            (github.com/flynn/noise) — mutual key confirmation, forward secrecy
//	records   : one AEAD record per ≤64 KiB chunk, implicit counter nonces,
//	            automatic rekey, deflate (context takeover) *before* encryption
//
// No new cryptographic primitive or handshake is invented here.
package secure

import (
	"crypto/ecdh"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"

	"github.com/flynn/noise"
)

// Key is an X25519 static key pair.
type Key struct{ Private, Public [32]byte }

// GenerateKey creates a fresh key pair.
func GenerateKey() (Key, error) {
	k, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return Key{}, err
	}
	return keyFrom(k), nil
}

// KeyFromPrivate rebuilds a key pair from a 32-byte private key.
func KeyFromPrivate(b []byte) (Key, error) {
	k, err := ecdh.X25519().NewPrivateKey(b)
	if err != nil {
		return Key{}, err
	}
	return keyFrom(k), nil
}

func keyFrom(k *ecdh.PrivateKey) Key {
	var out Key
	copy(out.Private[:], k.Bytes())
	copy(out.Public[:], k.PublicKey().Bytes())
	return out
}

func (k Key) dh() noise.DHKey { return noise.DHKey{Private: k.Private[:], Public: k.Public[:]} }

// EncodeKey renders 32 key bytes as unpadded base64url.
func EncodeKey(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

// DecodeKey parses a 32-byte base64url key.
func DecodeKey(s string) ([]byte, error) {
	b, err := base64.RawURLEncoding.DecodeString(strings.TrimSpace(s))
	if err != nil || len(b) != 32 {
		return nil, errors.New("key must be 32 bytes, base64url encoded")
	}
	return b, nil
}

// Fingerprint is a short human-comparable digest of a public key (SSH style).
func Fingerprint(pub []byte) string {
	h := sha256.Sum256(pub)
	return "SHA256:" + base64.RawStdEncoding.EncodeToString(h[:])
}

// ---- E2E pairing: what an AI-side bridge needs to reach one device ----

// TokenPrefix starts every pairing token.
const TokenPrefix = "wms1_"

// Pairing binds a bridge to one device. Secret never reaches the relay; the
// relay only learns Route(), a one-way derivative used to find the device.
type Pairing struct {
	Secret    [32]byte // random, makes the address unguessable and authorises clients (as a Noise PSK)
	DevicePub [32]byte // the device's static key: only the real device can complete the handshake
}

// NewSecret returns 32 random bytes.
func NewSecret() ([32]byte, error) {
	var s [32]byte
	_, err := rand.Read(s[:])
	return s, err
}

func (p Pairing) derive(label string) []byte {
	m := hmac.New(sha256.New, p.Secret[:])
	m.Write([]byte("wms1 " + label))
	return m.Sum(nil)
}

// Route is the relay-visible identifier (hex, 128 bit).
func (p Pairing) Route() string { return hex.EncodeToString(p.derive("route")[:16]) }

// PSK is the Noise pre-shared key for the bridge↔device handshake.
func (p Pairing) PSK() []byte { return p.derive("psk") }

// Prologue binds the handshake to the route so it cannot be replayed elsewhere.
func (p Pairing) Prologue() []byte { return []byte("wms1/e2e|" + p.Route()) }

// Token is the printable form: "wms1_" + base64url(secret ‖ devicePub).
func (p Pairing) Token() string {
	var b [64]byte
	copy(b[:32], p.Secret[:])
	copy(b[32:], p.DevicePub[:])
	return TokenPrefix + base64.RawURLEncoding.EncodeToString(b[:])
}

// ParseToken is the inverse of Token.
func ParseToken(s string) (Pairing, error) {
	var p Pairing
	s = strings.TrimSpace(s)
	if !strings.HasPrefix(s, TokenPrefix) {
		return p, fmt.Errorf("token must start with %q", TokenPrefix)
	}
	b, err := base64.RawURLEncoding.DecodeString(strings.TrimPrefix(s, TokenPrefix))
	if err != nil || len(b) != 64 {
		return p, errors.New("malformed pairing token")
	}
	copy(p.Secret[:], b[:32])
	copy(p.DevicePub[:], b[32:])
	return p, nil
}

// LinkPrologue is the prologue of the device↔relay handshake.
var LinkPrologue = []byte("wms1/link")
