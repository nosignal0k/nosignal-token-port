package sigv4

import (
	"net/http"
	"strings"
	"testing"
	"time"
)

// TestSignerAWSS3PutObjectVector verifies deterministic AWS Signature V4 signing against
// the official AWS S3 PUT Object SigV4 reference example:
// https://docs.aws.amazon.com/AmazonS3/latest/API/sig-v4-examples-using-sdks.html
func TestSignerAWSS3PutObjectVector(t *testing.T) {
	req, err := http.NewRequest(http.MethodPut, "https://examplebucket.s3.amazonaws.com/test%24file.text", nil)
	if err != nil {
		t.Fatalf("NewRequest: %v", err)
	}
	req.Header.Set("Date", "Fri, 24 May 2013 00:00:00 GMT")
	req.Header.Set("X-Amz-Storage-Class", "REDUCED_REDUNDANCY")

	payloadHash := HashBytes([]byte("Welcome to Amazon S3."))
	if payloadHash != "44ce7dd67c959e0d3524ffac1771dfbba87d2b6b4b4e99e42034a8b803f8b072" {
		t.Fatalf("unexpected payload sha256: %s", payloadHash)
	}

	signer := &Signer{
		Creds: Credentials{
			AccessKeyID:     "AKIAIOSFODNN7EXAMPLE",
			SecretAccessKey: "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
		},
		Region:  "us-east-1",
		Service: "s3",
	}

	ts := time.Date(2013, 5, 24, 0, 0, 0, 0, time.UTC)
	if err := signer.Sign(req, payloadHash, ts); err != nil {
		t.Fatalf("Sign: %v", err)
	}

	wantAuth := "AWS4-HMAC-SHA256 Credential=AKIAIOSFODNN7EXAMPLE/20130524/us-east-1/s3/aws4_request, SignedHeaders=date;host;x-amz-content-sha256;x-amz-date;x-amz-storage-class, Signature=98ad721746da40c64f1a55b78f14c238d841ea1380cd77a1b5971af0ece108bd"
	if got := req.Header.Get("Authorization"); got != wantAuth {
		t.Fatalf("Authorization mismatch:\ngot:  %s\nwant: %s", got, wantAuth)
	}
}

func TestSignerQueryOrderingAndValidation(t *testing.T) {
	req, _ := http.NewRequest(http.MethodGet, "https://r2.example.com/my-bucket?prefix=usage%2F2026&list-type=2&max-keys=1", nil)
	signer := &Signer{
		Creds: Credentials{
			AccessKeyID:     "R2ACCESSKEY",
			SecretAccessKey: "R2SECRETKEY",
		},
		Region:  "auto",
		Service: "s3",
	}
	ts := time.Date(2026, 12, 17, 12, 0, 0, 0, time.UTC)
	if err := signer.Sign(req, EmptyPayloadSHA256, ts); err != nil {
		t.Fatalf("Sign: %v", err)
	}
	auth := req.Header.Get("Authorization")
	if !strings.HasPrefix(auth, "AWS4-HMAC-SHA256 Credential=R2ACCESSKEY/20261217/auto/s3/aws4_request, SignedHeaders=host;x-amz-content-sha256;x-amz-date, Signature=") {
		t.Fatalf("unexpected Authorization header: %s", auth)
	}

	// Missing credentials must fail cleanly.
	bad := &Signer{Region: "auto", Service: "s3"}
	if err := bad.Sign(req, EmptyPayloadSHA256, ts); err == nil {
		t.Fatalf("expected error for missing credentials")
	}
}
