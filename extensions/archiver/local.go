package archiver

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
)

// LocalTarget stores verified .zst cold archives and .sha256 sidecar files in a local or NAS directory.
type LocalTarget struct {
	RootDir string
}

func NewLocalTarget(rootDir string) (*LocalTarget, error) {
	dir := strings.TrimSpace(rootDir)
	if dir == "" {
		return nil, fmt.Errorf("local archive directory cannot be empty")
	}
	return &LocalTarget{RootDir: filepath.Clean(dir)}, nil
}

func (l *LocalTarget) Type() string {
	return "local"
}

func (l *LocalTarget) Probe(_ context.Context) error {
	if err := os.MkdirAll(l.RootDir, 0o750); err != nil {
		return fmt.Errorf("create local archive dir %q: %w", l.RootDir, err)
	}
	f, err := os.CreateTemp(l.RootDir, ".probe-*")
	if err != nil {
		return fmt.Errorf("local archive dir %q is not writable: %w", l.RootDir, err)
	}
	name := f.Name()
	_ = f.Close()
	_ = os.Remove(name)
	return nil
}

func (l *LocalTarget) PutAndVerify(_ context.Context, relPath string, localTmpPath string, expectedSize int64, expectedSHA256 string, _ string) (string, error) {
	cleanRel := filepath.Clean(strings.TrimLeft(relPath, "/"))
	if cleanRel == "." || strings.HasPrefix(cleanRel, "..") {
		return "", fmt.Errorf("invalid archive relative path %q", relPath)
	}
	dstPath := filepath.Join(l.RootDir, cleanRel)
	dstDir := filepath.Dir(dstPath)
	if err := os.MkdirAll(dstDir, 0o750); err != nil {
		return "", fmt.Errorf("create local archive subdir %q: %w", dstDir, err)
	}

	// Copy to a staging file inside dstDir so final rename is atomic on the same filesystem.
	stageFile, err := os.CreateTemp(dstDir, ".stage-*.tmp")
	if err != nil {
		return "", fmt.Errorf("create staging file: %w", err)
	}
	stagePath := stageFile.Name()
	cleanupStage := func() {
		_ = stageFile.Close()
		_ = os.Remove(stagePath)
	}

	src, err := os.Open(localTmpPath)
	if err != nil {
		cleanupStage()
		return "", fmt.Errorf("open archive temp file: %w", err)
	}
	written, err := io.Copy(stageFile, src)
	_ = src.Close()
	if err != nil {
		cleanupStage()
		return "", fmt.Errorf("copy archive to local staging: %w", err)
	}
	if written != expectedSize {
		cleanupStage()
		return "", fmt.Errorf("staging size mismatch: wrote %d bytes, want %d", written, expectedSize)
	}
	if err := stageFile.Sync(); err != nil {
		cleanupStage()
		return "", fmt.Errorf("fsync staging archive: %w", err)
	}
	if err := stageFile.Close(); err != nil {
		_ = os.Remove(stagePath)
		return "", fmt.Errorf("close staging archive: %w", err)
	}

	if err := os.Rename(stagePath, dstPath); err != nil {
		_ = os.Remove(stagePath)
		return "", fmt.Errorf("atomic rename archive to %q: %w", dstPath, err)
	}

	// Read-back verification before declaring success (Archive-Before-Purge guarantee).
	actualSize, actualSHA, err := hashLocalFile(dstPath)
	if err != nil {
		return "", fmt.Errorf("verify archived local file %q: %w", dstPath, err)
	}
	if actualSize != expectedSize || !strings.EqualFold(actualSHA, expectedSHA256) {
		return "", fmt.Errorf("local archive integrity mismatch for %q: size=%d/%d sha256=%s/%s",
			dstPath, actualSize, expectedSize, actualSHA, expectedSHA256)
	}

	// Write standard .sha256 sidecar manifest for offline auditing.
	sidecar := fmt.Sprintf("%s  %s\n", strings.ToLower(expectedSHA256), filepath.Base(dstPath))
	if err := os.WriteFile(dstPath+".sha256", []byte(sidecar), 0o640); err != nil {
		return "", fmt.Errorf("write sha256 sidecar: %w", err)
	}

	return dstPath, nil
}

func hashLocalFile(path string) (int64, string, error) {
	f, err := os.Open(path)
	if err != nil {
		return 0, "", err
	}
	defer f.Close()
	h := sha256.New()
	n, err := io.Copy(h, f)
	if err != nil {
		return 0, "", err
	}
	return n, hex.EncodeToString(h.Sum(nil)), nil
}
