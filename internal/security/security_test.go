package security

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
	"time"
)

func TestDeriveMasterKeysAndAESGCMRoundtrip(t *testing.T) {
	if _, err := DeriveMasterKeys(""); err == nil {
		t.Fatal("expected error for empty master key")
	}
	if _, err := DeriveMasterKeys("short-key"); err == nil {
		t.Fatal("expected error for short master key")
	}

	hexKey := "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	mk, err := DeriveMasterKeys(hexKey)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	plain := "sk-ant-api03-super-secret-value-12345"
	ct, nonce, err := mk.EncryptSecret(plain)
	if err != nil {
		t.Fatalf("encrypt failed: %v", err)
	}
	if string(ct) == plain {
		t.Fatal("ciphertext must not equal plaintext")
	}
	got, err := mk.DecryptSecret(ct, nonce)
	if err != nil {
		t.Fatalf("decrypt failed: %v", err)
	}
	if got != plain {
		t.Fatalf("got %q, want %q", got, plain)
	}

	// Wrong master key must fail decryption.
	mk2, err := DeriveMasterKeys("abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if _, err := mk2.DecryptSecret(ct, nonce); err == nil {
		t.Fatal("expected decryption failure with different master key")
	}

	h1 := mk.HMACAccessKey("sk-ns-test")
	h2 := mk.HMACAccessKey("sk-ns-test")
	h3 := mk2.HMACAccessKey("sk-ns-test")
	if !EqualHMAC(h1, h2) {
		t.Fatal("expected identical HMACs to match")
	}
	if EqualHMAC(h1, h3) {
		t.Fatal("expected different master keys to produce different HMACs")
	}
	if ConstantTimeTokenEqual("", "") {
		t.Fatal("empty admin tokens must fail closed")
	}
	if !ConstantTimeTokenEqual("secret-token", "secret-token") {
		t.Fatal("identical tokens should match")
	}
}

func TestAccessKeyGenerateAndCRC32Validation(t *testing.T) {
	key, err := GenerateAccessKey()
	if err != nil {
		t.Fatalf("GenerateAccessKey failed: %v", err)
	}
	if !ValidateAccessKeyFormat(key) {
		t.Fatalf("generated key %q failed validation", key)
	}

	// Corrupt a single character -> must be rejected immediately.
	corrupted := key[:len(key)-1] + func() string {
		if key[len(key)-1] == '0' {
			return "1"
		}
		return "0"
	}()
	if ValidateAccessKeyFormat(corrupted) {
		t.Fatalf("corrupted key %q should fail CRC32 check", corrupted)
	}

	// Find a generated key whose CRC32 contains at least one hex letter a-f so ToUpper actually changes it.
	keyWithHex := key
	for strings.ToUpper(keyWithHex[len(keyWithHex)-8:]) == keyWithHex[len(keyWithHex)-8:] {
		keyWithHex, err = GenerateAccessKey()
		if err != nil {
			t.Fatalf("GenerateAccessKey failed: %v", err)
		}
	}

	invalidCases := []string{
		"",
		"sk-ns-dev-local-01",
		"sk-ant-123456789012_12345678",
		"sk-ns-short_12345678",
		keyWithHex[:len(keyWithHex)-8] + strings.ToUpper(keyWithHex[len(keyWithHex)-8:]),
	}
	for _, tc := range invalidCases {
		if ValidateAccessKeyFormat(tc) {
			t.Fatalf("invalid key %q unexpectedly passed validation", tc)
		}
	}
}

func TestSSRFBlockingAndAllowlist(t *testing.T) {
	blocked := []string{
		"127.0.0.1",
		"::1",
		"::ffff:127.0.0.1",
		"10.0.0.1",
		"172.16.5.4",
		"192.168.1.10",
		"169.254.169.254",
		"100.64.0.1",
		"0.0.0.0",
	}
	for _, s := range blocked {
		if !IsBlockedAddr(netip.MustParseAddr(s), nil) {
			t.Fatalf("expected %s to be blocked", s)
		}
	}

	allowedPublic := []string{"1.1.1.1", "8.8.8.8", "2606:4700:4700::1111"}
	for _, s := range allowedPublic {
		if IsBlockedAddr(netip.MustParseAddr(s), nil) {
			t.Fatalf("expected public ip %s to be allowed", s)
		}
	}

	// Explicit CIDR allowlist overrides block for that subnet only.
	prefixes, err := ParseAllowedCIDRs([]string{"192.168.10.0/24"})
	if err != nil {
		t.Fatalf("ParseAllowedCIDRs failed: %v", err)
	}
	if IsBlockedAddr(netip.MustParseAddr("192.168.10.42"), prefixes) {
		t.Fatal("expected allowlisted private IP to pass")
	}
	if !IsBlockedAddr(netip.MustParseAddr("192.168.11.42"), prefixes) {
		t.Fatal("expected non-allowlisted private IP to remain blocked")
	}

	// Live loopback dial test: safe dialer blocks httptest server; AllowPrivateUpstreams allows it.
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer ts.Close()

	safeDialer, err := NewSafeDialer(SSRFConfig{AllowPrivateUpstreams: false}, 2*time.Second)
	if err != nil {
		t.Fatalf("NewSafeDialer failed: %v", err)
	}
	client := &http.Client{Transport: &http.Transport{DialContext: safeDialer.DialContext}}
	_, err = client.Get(ts.URL)
	if err == nil || !errors.Is(err, ErrSSRFBlocked) {
		t.Fatalf("expected ErrSSRFBlocked on loopback, got %v", err)
	}

	openDialer, err := NewSafeDialer(SSRFConfig{AllowPrivateUpstreams: true}, 2*time.Second)
	if err != nil {
		t.Fatalf("NewSafeDialer(open) failed: %v", err)
	}
	openClient := &http.Client{Transport: &http.Transport{DialContext: openDialer.DialContext}}
	resp, err := openClient.Get(ts.URL)
	if err != nil {
		t.Fatalf("expected open dialer to reach loopback, got %v", err)
	}
	resp.Body.Close()

	// Proxy dialer allows local loopback proxy.
	conn, err := NewProxyDialer(2*time.Second).DialContext(context.Background(), "tcp", strings.TrimPrefix(ts.URL, "http://"))
	if err != nil {
		t.Fatalf("expected proxy dialer to reach loopback, got %v", err)
	}
	conn.Close()
}

func TestAuthFailLimiterAndClientIP(t *testing.T) {
	now := time.Date(2026, 12, 11, 12, 0, 0, 0, time.UTC)
	lim := NewAuthFailLimiter(3, 30*time.Second)
	lim.nowFn = func() time.Time { return now }

	if lim.RecordFailure("10.0.0.5") {
		t.Fatal("should not ban on 1st failure")
	}
	if lim.RecordFailure("10.0.0.5") {
		t.Fatal("should not ban on 2nd failure")
	}
	if !lim.RecordFailure("10.0.0.5") {
		t.Fatal("expected ban on 3rd failure")
	}
	if banned, rem := lim.IsBanned("10.0.0.5"); !banned || rem != 30*time.Second {
		t.Fatalf("expected banned for 30s, got banned=%v rem=%v", banned, rem)
	}

	now = now.Add(31 * time.Second)
	if banned, _ := lim.IsBanned("10.0.0.5"); banned {
		t.Fatal("expected ban to expire after cooldown")
	}

	// ClientIP trusts X-Forwarded-For only from loopback.
	reqLoop := httptest.NewRequest(http.MethodGet, "/", nil)
	reqLoop.RemoteAddr = "127.0.0.1:54321"
	reqLoop.Header.Set("X-Forwarded-For", "100.64.0.8, 127.0.0.1")
	if got := ClientIP(reqLoop); got != "100.64.0.8" {
		t.Fatalf("got %q, want 100.64.0.8", got)
	}

	reqDirect := httptest.NewRequest(http.MethodGet, "/", nil)
	reqDirect.RemoteAddr = "203.0.113.9:54321"
	reqDirect.Header.Set("X-Forwarded-For", "1.2.3.4")
	if got := ClientIP(reqDirect); got != "203.0.113.9" {
		t.Fatalf("untrusted remote should ignore XFF, got %q", got)
	}
}

func TestRedactSecrets(t *testing.T) {
	in := `upstream error: invalid key sk-ant-api03-secret1234567890, Bearer eyJhbGciOiJIUzI1NiJ9.payload, url https://generativelanguage.googleapis.com/v1beta/models?key=AIzaSyAbCdEfGhIjKlMnOpQrStUvWxYz at 192.168.1.50:8080`
	out := RedactSecrets(in)
	for _, forbidden := range []string{"secret1234567890", "eyJhbGciOiJIUzI1NiJ9", "AIzaSyAbCdEfGhIjKlMnOpQrStUvWxYz", "192.168.1.50"} {
		if strings.Contains(out, forbidden) {
			t.Fatalf("expected %q to be redacted in %q", forbidden, out)
		}
	}
}
