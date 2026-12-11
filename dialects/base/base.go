package base

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/nosignal0k/nosignal-token-port/pkg/spi"
)

const (
	chunkBufSize      = 32 * 1024
	maxNonStreamTap   = 2 * 1024 * 1024
	maxSSELineCarry   = 512 * 1024
)

// BufferPool reuses 32KB buffers on the streaming forwarding hot path.
var BufferPool = sync.Pool{
	New: func() any {
		b := make([]byte, chunkBufSize)
		return &b
	},
}

// BaseHTTPDialect provides reusable HTTP/SSE forwarding, URL joining, header filtering,
// and default error classification for built-in and custom 4th dialects.
type BaseHTTPDialect struct{}

// ClassifyError provides standard HTTP status classification for custom dialects.
func (BaseHTTPDialect) ClassifyError(statusCode int, headers http.Header, body []byte) spi.ClassifiedError {
	return DefaultClassifyError(statusCode, headers, body)
}

// FormatGatewayError emits a generic JSON error envelope for custom dialects.
func (BaseHTTPDialect) FormatGatewayError(statusCode int, code, message string) (string, []byte) {
	b, _ := json.Marshal(map[string]any{
		"error": map[string]any{
			"code":    code,
			"message": message,
			"status":  statusCode,
		},
	})
	return "application/json", b
}

// StreamCopyResult captures forwarding telemetry and abort state.
type StreamCopyResult struct {
	BytesWritten   int64
	TTFTMs         int64
	WroteFirstByte bool
	ClientAborted  bool
	IdleTimedOut   bool
	Err            error
}

// StreamCopy forwards upstreamBody to w using pooled 32KB buffers, enforcing per-chunk read idle
// timeout (with ZERO overall streaming duration cap) and downstream write deadlines.
func StreamCopy(
	ctx context.Context,
	w http.ResponseWriter,
	upstreamBody io.ReadCloser,
	tap spi.StreamTap,
	streamIdleTimeout time.Duration,
	downstreamWriteTimeout time.Duration,
	isStream bool,
	startedAt time.Time,
) StreamCopyResult {
	var res StreamCopyResult
	bufPtr := BufferPool.Get().(*[]byte)
	buf := *bufPtr
	defer BufferPool.Put(bufPtr)

	rc := http.NewResponseController(w)

	var idleTimedOut atomic.Bool
	var timer *time.Timer
	if isStream && streamIdleTimeout > 0 {
		timer = time.AfterFunc(streamIdleTimeout, func() {
			idleTimedOut.Store(true)
			_ = upstreamBody.Close()
		})
		defer timer.Stop()
	}

	var nonStreamBuf bytes.Buffer
	for {
		if timer != nil {
			timer.Reset(streamIdleTimeout)
		}
		n, readErr := upstreamBody.Read(buf)
		if n > 0 {
			chunk := buf[:n]
			if !res.WroteFirstByte {
				res.WroteFirstByte = true
				res.TTFTMs = time.Since(startedAt).Milliseconds()
				if res.TTFTMs < 0 {
					res.TTFTMs = 0
				}
			}

			if tap != nil {
				if isStream {
					tap.OnChunk(chunk)
				} else if nonStreamBuf.Len() < maxNonStreamTap {
					remain := maxNonStreamTap - nonStreamBuf.Len()
					if len(chunk) > remain {
						nonStreamBuf.Write(chunk[:remain])
					} else {
						nonStreamBuf.Write(chunk)
					}
				}
			}

			if downstreamWriteTimeout > 0 {
				if err := rc.SetWriteDeadline(time.Now().Add(downstreamWriteTimeout)); err != nil && !errors.Is(err, http.ErrNotSupported) {
					// Ignore unsupported write deadlines on mock ResponseWriters.
				}
			}
			wn, writeErr := w.Write(chunk)
			res.BytesWritten += int64(wn)
			if isStream {
				_ = rc.Flush()
			}
			if writeErr != nil {
				res.ClientAborted = true
				res.Err = writeErr
				return res
			}
		}

		if readErr != nil {
			if errors.Is(readErr, io.EOF) {
				break
			}
			if idleTimedOut.Load() {
				res.IdleTimedOut = true
				res.Err = fmt.Errorf("upstream stream idle timeout after %s", streamIdleTimeout)
				return res
			}
			if ctx.Err() != nil {
				res.ClientAborted = true
				res.Err = ctx.Err()
				return res
			}
			res.Err = readErr
			return res
		}
	}

	if !isStream && tap != nil && nonStreamBuf.Len() > 0 {
		tap.OnResponseBody(nonStreamBuf.Bytes())
	}
	return res
}

// JoinBaseURL joins a channel baseURL (which may include path prefixes like /anthropic or /compatible-mode/v1)
// with an incoming protocol request path and raw query string, avoiding duplicate /v1 or /v1beta prefixes.
func JoinBaseURL(baseURL, reqPath, rawQuery string) (string, error) {
	u, err := url.Parse(strings.TrimSpace(baseURL))
	if err != nil {
		return "", fmt.Errorf("parse base_url %q: %w", baseURL, err)
	}
	basePath := strings.TrimRight(u.Path, "/")
	inPath := reqPath
	if !strings.HasPrefix(inPath, "/") {
		inPath = "/" + inPath
	}

	// Deduplicate overlapping /v1 or /v1beta version segments cleanly.
	for _, ver := range []string{"/v1beta", "/v1"} {
		if strings.HasSuffix(basePath, ver) && (inPath == ver || strings.HasPrefix(inPath, ver+"/")) {
			inPath = strings.TrimPrefix(inPath, ver)
			if inPath == "" {
				inPath = "/"
			}
			break
		}
	}

	u.Path = basePath + inPath
	u.RawPath = ""
	u.RawQuery = rawQuery
	return u.String(), nil
}

var hopByHopHeaders = map[string]struct{}{
	"connection":          {},
	"keep-alive":          {},
	"proxy-authenticate":  {},
	"proxy-authorization": {},
	"te":                  {},
	"trailers":            {},
	"transfer-encoding":   {},
	"upgrade":             {},
	"host":                {},
	"content-length":      {},
}

// CopyFilteredHeaders copies headers from src to dst, dropping hop-by-hop headers and any stripKeys.
func CopyFilteredHeaders(dst, src http.Header, stripKeys ...string) {
	strip := make(map[string]struct{}, len(stripKeys))
	for _, k := range stripKeys {
		strip[strings.ToLower(strings.TrimSpace(k))] = struct{}{}
	}
	// Also strip headers listed in Connection header.
	for _, v := range src.Values("Connection") {
		for _, part := range strings.Split(v, ",") {
			if tok := strings.ToLower(strings.TrimSpace(part)); tok != "" {
				strip[tok] = struct{}{}
			}
		}
	}

	for k, vals := range src {
		lk := strings.ToLower(k)
		if _, isHop := hopByHopHeaders[lk]; isHop {
			continue
		}
		if _, drop := strip[lk]; drop {
			continue
		}
		for _, v := range vals {
			dst.Add(k, v)
		}
	}
}

// ExtractBearerToken parses "Authorization: Bearer <token>".
func ExtractBearerToken(h http.Header) (string, bool) {
	auth := strings.TrimSpace(h.Get("Authorization"))
	if len(auth) < 7 || !strings.EqualFold(auth[:7], "Bearer ") {
		return "", false
	}
	tok := strings.TrimSpace(auth[7:])
	return tok, tok != ""
}

// SSELineBuffer splits arbitrary streamed byte chunks into complete newline-delimited lines.
type SSELineBuffer struct {
	carry []byte
}

// Write feeds a chunk and invokes onLine for every complete line.
func (b *SSELineBuffer) Write(p []byte, onLine func(line []byte)) {
	for len(p) > 0 {
		idx := bytes.IndexByte(p, '\n')
		if idx < 0 {
			if len(b.carry)+len(p) <= maxSSELineCarry {
				b.carry = append(b.carry, p...)
			}
			return
		}
		var line []byte
		if len(b.carry) > 0 {
			if len(b.carry)+idx <= maxSSELineCarry {
				b.carry = append(b.carry, p[:idx]...)
				line = b.carry
			}
			b.carry = b.carry[:0]
		} else {
			line = p[:idx]
		}
		line = bytes.TrimSuffix(line, []byte{'\r'})
		if len(line) > 0 {
			onLine(line)
		}
		p = p[idx+1:]
	}
}

// Flush emits any remaining buffered trailing line.
func (b *SSELineBuffer) Flush(onLine func(line []byte)) {
	if len(b.carry) == 0 {
		return
	}
	line := bytes.TrimSuffix(b.carry, []byte{'\r'})
	b.carry = b.carry[:0]
	if len(line) > 0 {
		onLine(line)
	}
}
