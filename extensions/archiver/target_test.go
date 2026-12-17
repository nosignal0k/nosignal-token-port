package archiver

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"

	"github.com/nosignal0k/nosignal-token-port/pkg/sigv4"
)

func TestLocalTargetPutAndVerify(t *testing.T) {
	ctx := context.Background()
	root := filepath.Join(t.TempDir(), "archive")
	target, err := NewLocalTarget(root)
	if err != nil {
		t.Fatalf("NewLocalTarget: %v", err)
	}
	if err := target.Probe(ctx); err != nil {
		t.Fatalf("Probe: %v", err)
	}

	payload := []byte("compressed-zst-sample-bytes")
	tmpPath := filepath.Join(t.TempDir(), "part.tmp")
	if err := os.WriteFile(tmpPath, payload, 0o600); err != nil {
		t.Fatalf("write tmp: %v", err)
	}
	sum := sigv4.HashBytes(payload)

	artifact, err := target.PutAndVerify(ctx, "usage/2026-10/usage_logs_2026-10-01.jsonl.zst", tmpPath, int64(len(payload)), sum, "application/zstd")
	if err != nil {
		t.Fatalf("PutAndVerify: %v", err)
	}
	if _, err := os.Stat(artifact); err != nil {
		t.Fatalf("expected artifact at %s: %v", artifact, err)
	}
	sidecar, err := os.ReadFile(artifact + ".sha256")
	if err != nil || !strings.HasPrefix(string(sidecar), sum) {
		t.Fatalf("expected sidecar with sha256 %s, got %q err=%v", sum, string(sidecar), err)
	}

	// Wrong expected hash must fail integrity verification.
	if _, err := target.PutAndVerify(ctx, "usage/2026-10/bad.jsonl.zst", tmpPath, int64(len(payload)), "00000000", "application/zstd"); err == nil {
		t.Fatalf("expected error on sha256 mismatch")
	}
}

func TestS3TargetPutHeadAndProbe(t *testing.T) {
	ctx := context.Background()
	var mu sync.Mutex
	objects := map[string][]byte{}
	tamperHeadSize := false

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		auth := r.Header.Get("Authorization")
		if !strings.HasPrefix(auth, "AWS4-HMAC-SHA256 Credential=TESTAK/") || !strings.Contains(auth, "/auto/s3/aws4_request") {
			w.WriteHeader(http.StatusForbidden)
			_, _ = w.Write([]byte("invalid sigv4"))
			return
		}
		if r.Header.Get("X-Amz-Date") == "" || r.Header.Get("X-Amz-Content-Sha256") == "" {
			w.WriteHeader(http.StatusBadRequest)
			return
		}

		switch r.Method {
		case http.MethodHead:
			if r.URL.Path == "/cold-bucket" {
				w.WriteHeader(http.StatusOK)
				return
			}
			mu.Lock()
			data, ok := objects[r.URL.Path]
			tamper := tamperHeadSize
			mu.Unlock()
			if !ok {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			sz := len(data)
			if tamper {
				sz++
			}
			w.Header().Set("Content-Length", strconv.Itoa(sz))
			w.WriteHeader(http.StatusOK)

		case http.MethodPut:
			body, _ := io.ReadAll(r.Body)
			if sigv4.HashBytes(body) != r.Header.Get("X-Amz-Content-Sha256") {
				w.WriteHeader(http.StatusBadRequest)
				_, _ = w.Write([]byte("XAmzContentSHA256Mismatch"))
				return
			}
			mu.Lock()
			objects[r.URL.Path] = body
			mu.Unlock()
			w.WriteHeader(http.StatusOK)

		default:
			w.WriteHeader(http.StatusMethodNotAllowed)
		}
	}))
	defer srv.Close()

	target, err := NewS3Target(S3Config{
		Endpoint:        srv.URL,
		Region:          "auto",
		Bucket:          "cold-bucket",
		Prefix:          "gw",
		AccessKeyID:     "TESTAK",
		SecretAccessKey: "TESTSK",
		ForcePathStyle:  true,
	}, srv.Client())
	if err != nil {
		t.Fatalf("NewS3Target: %v", err)
	}

	if err := target.Probe(ctx); err != nil {
		t.Fatalf("Probe: %v", err)
	}

	payload := []byte("zstd-encoded-usage-archive-data")
	tmpPath := filepath.Join(t.TempDir(), "upload.tmp")
	if err := os.WriteFile(tmpPath, payload, 0o600); err != nil {
		t.Fatalf("write tmp: %v", err)
	}
	sum := sigv4.HashBytes(payload)

	uri, err := target.PutAndVerify(ctx, "usage/2026-10/usage_logs_2026-10-01.jsonl.zst", tmpPath, int64(len(payload)), sum, "application/zstd")
	if err != nil {
		t.Fatalf("PutAndVerify: %v", err)
	}
	if uri != "s3://cold-bucket/gw/usage/2026-10/usage_logs_2026-10-01.jsonl.zst" {
		t.Fatalf("unexpected s3 uri: %s", uri)
	}

	// HEAD verification mismatch must reject so Archive-Before-Purge will NOT delete hot rows.
	mu.Lock()
	tamperHeadSize = true
	mu.Unlock()
	if _, err := target.PutAndVerify(ctx, "usage/2026-10/usage_logs_2026-10-02.jsonl.zst", tmpPath, int64(len(payload)), sum, "application/zstd"); err == nil {
		t.Fatalf("expected error when S3 HEAD Content-Length does not match")
	}
}
