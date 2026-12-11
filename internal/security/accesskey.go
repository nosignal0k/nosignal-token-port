package security

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"hash/crc32"
	"math/big"
	"strings"
)

const (
	accessKeyPrefixStr = "sk-ns-"
	accessKeyRandLen   = 24
	accessKeyAlphabet  = "abcdefghijklmnopqrstuvwxyz0123456789"
)

// GenerateAccessKey creates a compliant gateway Access Key in format sk-ns-<random>_<crc32>.
func GenerateAccessKey() (string, error) {
	max := big.NewInt(int64(len(accessKeyAlphabet)))
	var b strings.Builder
	b.Grow(len(accessKeyPrefixStr) + accessKeyRandLen + 1 + 8)
	b.WriteString(accessKeyPrefixStr)
	for i := 0; i < accessKeyRandLen; i++ {
		n, err := rand.Int(rand.Reader, max)
		if err != nil {
			return "", fmt.Errorf("generate random key byte: %w", err)
		}
		b.WriteByte(accessKeyAlphabet[n.Int64()])
	}
	body := b.String()
	sum := crc32.ChecksumIEEE([]byte(body))
	return fmt.Sprintf("%s_%08x", body, sum), nil
}

// ValidateAccessKeyFormat performs a microsecond prefix + IEEE CRC32 pre-check
// on sk-ns-<random>_<crc32> keys before any HMAC or map lookup occurs.
func ValidateAccessKeyFormat(key string) bool {
	if !strings.HasPrefix(key, accessKeyPrefixStr) {
		return false
	}
	idx := strings.LastIndexByte(key, '_')
	if idx <= len(accessKeyPrefixStr) {
		return false
	}
	body := key[:idx]
	checksumStr := key[idx+1:]
	if len(checksumStr) != 8 {
		return false
	}

	randPart := body[len(accessKeyPrefixStr):]
	if len(randPart) < 12 || len(randPart) > 64 {
		return false
	}
	for i := 0; i < len(randPart); i++ {
		c := randPart[i]
		isLower := c >= 'a' && c <= 'z'
		isUpper := c >= 'A' && c <= 'Z'
		isDigit := c >= '0' && c <= '9'
		isDash := c == '-'
		if !isLower && !isUpper && !isDigit && !isDash {
			return false
		}
	}

	// Strictly require lowercase hex for the 8-char CRC32 suffix.
	for i := 0; i < len(checksumStr); i++ {
		c := checksumStr[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return false
		}
	}
	if _, err := hex.DecodeString(checksumStr); err != nil {
		return false
	}

	want := fmt.Sprintf("%08x", crc32.ChecksumIEEE([]byte(body)))
	return checksumStr == want
}

// AccessKeyPrefix returns a safe, non-sensitive display prefix for DB storage and admin APIs.
func AccessKeyPrefix(key string) string {
	if len(key) <= 12 {
		return MaskKey(key)
	}
	return key[:12] + "..." + key[len(key)-4:]
}
