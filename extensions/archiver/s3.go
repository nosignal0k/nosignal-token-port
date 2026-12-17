package archiver

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/nosignal0k/nosignal-token-port/internal/security"
	"github.com/nosignal0k/nosignal-token-port/pkg/sigv4"
)

// S3Config configures the pure-Go SigV4 S3-compatible cold archive target
// (Cloudflare R2, AWS S3, Aliyun OSS, MinIO, etc.).
type S3Config struct {
	Endpoint        string
	Region          string
	Bucket          string
	Prefix          string
	AccessKeyID     string
	SecretAccessKey string
	ForcePathStyle  bool
}

// S3Target uploads cold archive artifacts via pure-Go AWS SigV4 PUT and verifies
// object persistence and byte length via a subsequent signed HEAD request.
type S3Target struct {
	cfg    S3Config
	signer *sigv4.Signer
	client *http.Client
	nowFn  func() time.Time
}

func NewS3Target(cfg S3Config, httpClient *http.Client) (*S3Target, error) {
	cfg.Endpoint = strings.TrimRight(strings.TrimSpace(cfg.Endpoint), "/")
	cfg.Region = strings.TrimSpace(cfg.Region)
	if cfg.Region == "" {
		cfg.Region = "auto"
	}
	cfg.Bucket = strings.Trim(strings.TrimSpace(cfg.Bucket), "/")
	cfg.Prefix = strings.Trim(strings.TrimSpace(cfg.Prefix), "/")
	cfg.AccessKeyID = strings.TrimSpace(cfg.AccessKeyID)
	cfg.SecretAccessKey = strings.TrimSpace(cfg.SecretAccessKey)

	if cfg.Endpoint == "" {
		return nil, fmt.Errorf("s3_endpoint is required")
	}
	u, err := url.Parse(cfg.Endpoint)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return nil, fmt.Errorf("invalid s3_endpoint %q", cfg.Endpoint)
	}
	if cfg.Bucket == "" {
		return nil, fmt.Errorf("s3_bucket is required")
	}
	if cfg.AccessKeyID == "" || cfg.SecretAccessKey == "" {
		return nil, fmt.Errorf("s3_access_key_id and s3_secret_access_key are required")
	}

	if httpClient == nil {
		httpClient = &http.Client{
			Timeout: 5 * time.Minute,
			CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
				return http.ErrUseLastResponse
			},
		}
	}

	return &S3Target{
		cfg: cfg,
		signer: &sigv4.Signer{
			Creds: sigv4.Credentials{
				AccessKeyID:     cfg.AccessKeyID,
				SecretAccessKey: cfg.SecretAccessKey,
			},
			Region:  cfg.Region,
			Service: "s3",
		},
		client: httpClient,
		nowFn:  time.Now,
	}, nil
}

func (s *S3Target) Type() string {
	return "s3"
}

func (s *S3Target) objectKey(relPath string) string {
	cleanRel := strings.TrimLeft(strings.ReplaceAll(relPath, "\\", "/"), "/")
	if s.cfg.Prefix == "" {
		return cleanRel
	}
	return s.cfg.Prefix + "/" + cleanRel
}

func (s *S3Target) buildObjectURL(key string) (string, error) {
	u, err := url.Parse(s.cfg.Endpoint)
	if err != nil {
		return "", err
	}
	basePath := strings.TrimRight(u.Path, "/")
	cleanKey := strings.TrimLeft(key, "/")
	if s.cfg.ForcePathStyle {
		if cleanKey == "" {
			u.Path = basePath + "/" + s.cfg.Bucket
		} else {
			u.Path = basePath + "/" + s.cfg.Bucket + "/" + cleanKey
		}
	} else {
		u.Host = s.cfg.Bucket + "." + u.Host
		if cleanKey == "" {
			u.Path = basePath + "/"
		} else {
			u.Path = basePath + "/" + cleanKey
		}
	}
	return u.String(), nil
}

// Probe tests bucket reachability and SigV4 credentials with a lightweight signed HEAD /{bucket}.
func (s *S3Target) Probe(ctx context.Context) error {
	targetURL, err := s.buildObjectURL("")
	if err != nil {
		return fmt.Errorf("build s3 probe url: %w", err)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodHead, targetURL, nil)
	if err != nil {
		return fmt.Errorf("create s3 probe request: %w", err)
	}
	if err := s.signer.Sign(req, sigv4.EmptyPayloadSHA256, s.nowFn()); err != nil {
		return fmt.Errorf("sign s3 probe request: %w", err)
	}
	resp, err := s.client.Do(req)
	if err != nil {
		return fmt.Errorf("s3 probe request failed: %s", security.RedactSecrets(err.Error()))
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))

	if resp.StatusCode >= 200 && resp.StatusCode < 300 {
		return nil
	}
	return fmt.Errorf("s3 bucket probe returned HTTP %d", resp.StatusCode)
}

func (s *S3Target) PutAndVerify(ctx context.Context, relPath string, localTmpPath string, expectedSize int64, expectedSHA256 string, contentType string) (string, error) {
	key := s.objectKey(relPath)
	targetURL, err := s.buildObjectURL(key)
	if err != nil {
		return "", fmt.Errorf("build s3 object url: %w", err)
	}

	f, err := os.Open(localTmpPath)
	if err != nil {
		return "", fmt.Errorf("open archive temp file: %w", err)
	}
	defer f.Close()

	req, err := http.NewRequestWithContext(ctx, http.MethodPut, targetURL, f)
	if err != nil {
		return "", fmt.Errorf("create s3 put request: %w", err)
	}
	req.ContentLength = expectedSize
	if contentType == "" {
		contentType = "application/zstd"
	}
	req.Header.Set("Content-Type", contentType)
	req.Header.Set("X-Amz-Meta-Sha256", strings.ToLower(expectedSHA256))

	if err := s.signer.Sign(req, strings.ToLower(expectedSHA256), s.nowFn()); err != nil {
		return "", fmt.Errorf("sign s3 put request: %w", err)
	}

	resp, err := s.client.Do(req)
	if err != nil {
		return "", fmt.Errorf("s3 put failed: %s", security.RedactSecrets(err.Error()))
	}
	bodyBytes, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
	_ = resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return "", fmt.Errorf("s3 put returned HTTP %d: %s", resp.StatusCode, security.RedactSecrets(strings.TrimSpace(string(bodyBytes))))
	}

	// Archive-Before-Purge verification: signed HEAD must confirm object exists with exact size.
	headReq, err := http.NewRequestWithContext(ctx, http.MethodHead, targetURL, nil)
	if err != nil {
		return "", fmt.Errorf("create s3 head request: %w", err)
	}
	if err := s.signer.Sign(headReq, sigv4.EmptyPayloadSHA256, s.nowFn()); err != nil {
		return "", fmt.Errorf("sign s3 head request: %w", err)
	}
	headResp, err := s.client.Do(headReq)
	if err != nil {
		return "", fmt.Errorf("s3 verify head failed: %s", security.RedactSecrets(err.Error()))
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(headResp.Body, 4096))
	_ = headResp.Body.Close()
	if headResp.StatusCode < 200 || headResp.StatusCode >= 300 {
		return "", fmt.Errorf("s3 verify head returned HTTP %d", headResp.StatusCode)
	}

	clStr := strings.TrimSpace(headResp.Header.Get("Content-Length"))
	if clStr == "" {
		return "", fmt.Errorf("s3 verify head missing Content-Length header")
	}
	gotLen, err := strconv.ParseInt(clStr, 10, 64)
	if err != nil || gotLen != expectedSize {
		return "", fmt.Errorf("s3 verify size mismatch: head Content-Length=%q, want %d", clStr, expectedSize)
	}

	return fmt.Sprintf("s3://%s/%s", s.cfg.Bucket, key), nil
}
