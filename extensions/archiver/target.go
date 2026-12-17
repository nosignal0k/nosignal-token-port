package archiver

import "context"

// Target abstracts a cold archive destination (local/NAS directory or S3-compatible object storage).
// Implementations MUST enforce Archive-Before-Purge verification before returning nil error.
type Target interface {
	Type() string
	PutAndVerify(ctx context.Context, relPath string, localTmpPath string, expectedSize int64, expectedSHA256 string, contentType string) (artifactPath string, err error)
	Probe(ctx context.Context) error
}
