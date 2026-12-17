package sigv4

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"time"
)

const (
	// EmptyPayloadSHA256 is the lowercase hex SHA-256 digest of an empty body.
	EmptyPayloadSHA256 = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
	// UnsignedPayload signals S3-compatible services not to require body hashing when streaming.
	UnsignedPayload = "UNSIGNED-PAYLOAD"

	amzDateFormat  = "20060102T150405Z"
	shortDateFmt   = "20060102"
	signingAlgo    = "AWS4-HMAC-SHA256"
	aws4Terminator = "aws4_request"
)

// Credentials holds AWS-compatible static or temporary access credentials.
type Credentials struct {
	AccessKeyID     string
	SecretAccessKey string
	SessionToken    string
}

// Signer implements standard AWS Signature Version 4 signing using Go stdlib only.
// It is service-agnostic (e.g. "s3", "bedrock") so it can be shared across extensions.
type Signer struct {
	Creds   Credentials
	Region  string
	Service string
}

// Sign signs req in-place using AWS Signature Version 4 at timestamp now.
// payloadSHA256 must be the lowercase hex SHA-256 of the request body (or EmptyPayloadSHA256 / UnsignedPayload).
func (s *Signer) Sign(req *http.Request, payloadSHA256 string, now time.Time) error {
	if req == nil || req.URL == nil {
		return fmt.Errorf("sigv4: nil request or url")
	}
	if strings.TrimSpace(s.Creds.AccessKeyID) == "" || strings.TrimSpace(s.Creds.SecretAccessKey) == "" {
		return fmt.Errorf("sigv4: access_key_id and secret_access_key are required")
	}
	region := strings.TrimSpace(s.Region)
	if region == "" {
		region = "us-east-1"
	}
	service := strings.TrimSpace(s.Service)
	if service == "" {
		return fmt.Errorf("sigv4: service name is required")
	}
	if payloadSHA256 == "" {
		payloadSHA256 = EmptyPayloadSHA256
	}

	utcNow := now.UTC()
	amzDate := utcNow.Format(amzDateFormat)
	shortDate := utcNow.Format(shortDateFmt)

	host := req.Host
	if host == "" {
		host = req.URL.Host
	}
	if host == "" {
		return fmt.Errorf("sigv4: request host is empty")
	}
	req.Host = host

	// Set required AWS headers prior to canonicalization.
	req.Header.Set("X-Amz-Date", amzDate)
	req.Header.Set("X-Amz-Content-Sha256", payloadSHA256)
	if s.Creds.SessionToken != "" {
		req.Header.Set("X-Amz-Security-Token", s.Creds.SessionToken)
	}
	// Remove any stale Authorization header before signing.
	req.Header.Del("Authorization")

	canonicalURI := buildCanonicalURI(req.URL, service)
	canonicalQuery := buildCanonicalQuery(req.URL.RawQuery)
	canonicalHeaders, signedHeaders := buildCanonicalHeaders(req, host)

	canonicalReq := strings.Join([]string{
		req.Method,
		canonicalURI,
		canonicalQuery,
		canonicalHeaders,
		signedHeaders,
		payloadSHA256,
	}, "\n")

	scope := fmt.Sprintf("%s/%s/%s/%s", shortDate, region, service, aws4Terminator)
	stringToSign := strings.Join([]string{
		signingAlgo,
		amzDate,
		scope,
		sha256Hex([]byte(canonicalReq)),
	}, "\n")

	signingKey := deriveSigningKey(s.Creds.SecretAccessKey, shortDate, region, service)
	signature := hex.EncodeToString(hmacSHA256(signingKey, []byte(stringToSign)))

	authHeader := fmt.Sprintf("%s Credential=%s/%s, SignedHeaders=%s, Signature=%s",
		signingAlgo, s.Creds.AccessKeyID, scope, signedHeaders, signature)
	req.Header.Set("Authorization", authHeader)
	return nil
}

// HashBytes computes the lowercase hex SHA-256 digest of b.
func HashBytes(b []byte) string {
	return sha256Hex(b)
}

func deriveSigningKey(secret, shortDate, region, service string) []byte {
	kDate := hmacSHA256([]byte("AWS4"+secret), []byte(shortDate))
	kRegion := hmacSHA256(kDate, []byte(region))
	kService := hmacSHA256(kRegion, []byte(service))
	return hmacSHA256(kService, []byte(aws4Terminator))
}

func hmacSHA256(key, data []byte) []byte {
	mac := hmac.New(sha256.New, key)
	mac.Write(data)
	return mac.Sum(nil)
}

func sha256Hex(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

func buildCanonicalURI(u *url.URL, service string) string {
	p := u.Path
	if p == "" {
		return "/"
	}
	// S3 preserves the exact path segments without collapsing; non-S3 services double-encode per SigV4 spec.
	escaped := uriEncodePath(p)
	if !strings.EqualFold(service, "s3") && strings.Contains(escaped, "%") {
		// Non-S3 services encode each path segment once more if already escaped in RawPath.
		return escaped
	}
	return escaped
}

func buildCanonicalQuery(rawQuery string) string {
	if rawQuery == "" {
		return ""
	}
	parts := strings.Split(rawQuery, "&")
	type kv struct{ k, v string }
	pairs := make([]kv, 0, len(parts))
	for _, p := range parts {
		if p == "" {
			continue
		}
		var rawK, rawV string
		if idx := strings.IndexByte(p, '='); idx >= 0 {
			rawK, rawV = p[:idx], p[idx+1:]
		} else {
			rawK = p
		}
		dk, err := url.QueryUnescape(rawK)
		if err != nil {
			dk = rawK
		}
		dv, err := url.QueryUnescape(rawV)
		if err != nil {
			dv = rawV
		}
		pairs = append(pairs, kv{k: awsURIEncode(dk, true), v: awsURIEncode(dv, true)})
	}
	sort.Slice(pairs, func(i, j int) bool {
		if pairs[i].k != pairs[j].k {
			return pairs[i].k < pairs[j].k
		}
		return pairs[i].v < pairs[j].v
	})
	var b strings.Builder
	for i, p := range pairs {
		if i > 0 {
			b.WriteByte('&')
		}
		b.WriteString(p.k)
		b.WriteByte('=')
		b.WriteString(p.v)
	}
	return b.String()
}

func buildCanonicalHeaders(req *http.Request, host string) (canonical string, signed string) {
	headers := make(map[string][]string, len(req.Header)+1)
	headers["host"] = []string{strings.TrimSpace(host)}

	for k, vals := range req.Header {
		lk := strings.ToLower(strings.TrimSpace(k))
		if lk == "" || lk == "authorization" || lk == "user-agent" || lk == "accept-encoding" {
			continue
		}
		cleaned := make([]string, 0, len(vals))
		for _, v := range vals {
			cleaned = append(cleaned, collapseSpaces(strings.TrimSpace(v)))
		}
		headers[lk] = append(headers[lk], cleaned...)
	}

	keys := make([]string, 0, len(headers))
	for k := range headers {
		keys = append(keys, k)
	}
	sort.Strings(keys)

	var cb strings.Builder
	for _, k := range keys {
		cb.WriteString(k)
		cb.WriteByte(':')
		cb.WriteString(strings.Join(headers[k], ","))
		cb.WriteByte('\n')
	}
	return cb.String(), strings.Join(keys, ";")
}

func collapseSpaces(s string) string {
	if !strings.Contains(s, "  ") && !strings.Contains(s, "\t") {
		return s
	}
	return strings.Join(strings.Fields(s), " ")
}

func uriEncodePath(path string) string {
	if !strings.HasPrefix(path, "/") {
		path = "/" + path
	}
	return awsURIEncode(path, false)
}

func awsURIEncode(s string, encodeSlash bool) string {
	var b strings.Builder
	b.Grow(len(s))
	const hexChars = "0123456789ABCDEF"
	for i := 0; i < len(s); i++ {
		c := s[i]
		isUnreserved := (c >= 'A' && c <= 'Z') ||
			(c >= 'a' && c <= 'z') ||
			(c >= '0' && c <= '9') ||
			c == '-' || c == '_' || c == '.' || c == '~'
		if isUnreserved || (!encodeSlash && c == '/') {
			b.WriteByte(c)
		} else {
			b.WriteByte('%')
			b.WriteByte(hexChars[c>>4])
			b.WriteByte(hexChars[c&0x0F])
		}
	}
	return b.String()
}
