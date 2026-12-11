package security

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"strings"
)

const (
	hkdfSalt       = "nosignal-token-port:v1"
	hkdfInfoAESGCM = "nosignal-token-port:aes-gcm-v1"
	hkdfInfoHMAC   = "nosignal-token-port:access-key-hmac-v1"
)

// MasterKeys holds domain-separated subkeys derived from NOSIGNAL_MASTER_KEY.
type MasterKeys struct {
	encKey  []byte
	hmacKey []byte
}

// DeriveMasterKeys strictly validates the master key material and derives separate
// 32-byte keys for AES-256-GCM secret encryption and Access Key HMAC-SHA256 hashing.
func DeriveMasterKeys(raw string) (*MasterKeys, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return nil, errors.New("NOSIGNAL_MASTER_KEY is required and cannot be empty; generate one with: openssl rand -hex 32")
	}

	var ikm []byte
	if len(trimmed) >= 64 && len(trimmed)%2 == 0 {
		if decoded, err := hex.DecodeString(trimmed); err == nil && len(decoded) >= 32 {
			ikm = decoded
		}
	}
	if len(ikm) == 0 {
		if len(trimmed) < 32 {
			return nil, fmt.Errorf("NOSIGNAL_MASTER_KEY is too short (got %d bytes, need >= 32 bytes or 64-char hex); generate one with: openssl rand -hex 32", len(trimmed))
		}
		ikm = []byte(trimmed)
	}

	encKey, err := hkdf.Key(sha256.New, ikm, []byte(hkdfSalt), hkdfInfoAESGCM, 32)
	if err != nil {
		return nil, fmt.Errorf("derive encryption key: %w", err)
	}
	hmacKey, err := hkdf.Key(sha256.New, ikm, []byte(hkdfSalt), hkdfInfoHMAC, 32)
	if err != nil {
		return nil, fmt.Errorf("derive hmac key: %w", err)
	}
	return &MasterKeys{
		encKey:  encKey,
		hmacKey: hmacKey,
	}, nil
}

// EncryptSecret encrypts plaintext using AES-256-GCM with a random 12-byte nonce.
func (m *MasterKeys) EncryptSecret(plaintext string) (ciphertext, nonce []byte, err error) {
	block, err := aes.NewCipher(m.encKey)
	if err != nil {
		return nil, nil, fmt.Errorf("create aes cipher: %w", err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, nil, fmt.Errorf("create gcm: %w", err)
	}
	nonce = make([]byte, gcm.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return nil, nil, fmt.Errorf("generate nonce: %w", err)
	}
	ciphertext = gcm.Seal(nil, nonce, []byte(plaintext), nil)
	return ciphertext, nonce, nil
}

// DecryptSecret decrypts AES-256-GCM ciphertext using the provided nonce.
func (m *MasterKeys) DecryptSecret(ciphertext, nonce []byte) (string, error) {
	block, err := aes.NewCipher(m.encKey)
	if err != nil {
		return "", fmt.Errorf("create aes cipher: %w", err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return "", fmt.Errorf("create gcm: %w", err)
	}
	if len(nonce) != gcm.NonceSize() {
		return "", fmt.Errorf("invalid nonce length: got %d, want %d", len(nonce), gcm.NonceSize())
	}
	plain, err := gcm.Open(nil, nonce, ciphertext, nil)
	if err != nil {
		return "", fmt.Errorf("decrypt secret: %w", err)
	}
	return string(plain), nil
}

// HMACAccessKey computes the hex-encoded salted HMAC-SHA256 digest of a raw Access Key.
func (m *MasterKeys) HMACAccessKey(rawKey string) string {
	mac := hmac.New(sha256.New, m.hmacKey)
	mac.Write([]byte(rawKey))
	return hex.EncodeToString(mac.Sum(nil))
}

// EqualHMAC performs constant-time comparison on two hex-encoded HMAC strings.
func EqualHMAC(a, b string) bool {
	if len(a) == 0 || len(a) != len(b) {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(a), []byte(b)) == 1
}

// ConstantTimeTokenEqual compares two bearer tokens in constant time (fail-closed on empty).
func ConstantTimeTokenEqual(expected, actual string) bool {
	if len(expected) == 0 || len(actual) == 0 {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(expected), []byte(actual)) == 1
}
