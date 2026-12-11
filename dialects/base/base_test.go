package base

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestJoinBaseURLDeduplicatesVersion(t *testing.T) {
	cases := []struct {
		baseURL  string
		reqPath  string
		rawQuery string
		want     string
	}{
		{"https://api.openai.com", "/v1/chat/completions", "", "https://api.openai.com/v1/chat/completions"},
		{"https://api.deepseek.com/anthropic", "/v1/messages", "", "https://api.deepseek.com/anthropic/v1/messages"},
		{"https://dashscope.aliyuncs.com/compatible-mode/v1", "/v1/chat/completions", "", "https://dashscope.aliyuncs.com/compatible-mode/v1/chat/completions"},
		{"https://generativelanguage.googleapis.com", "/v1beta/models/gemini-2.5-pro:streamGenerateContent", "alt=sse", "https://generativelanguage.googleapis.com/v1beta/models/gemini-2.5-pro:streamGenerateContent?alt=sse"},
		{"https://generativelanguage.googleapis.com/v1beta/", "/v1beta/models", "", "https://generativelanguage.googleapis.com/v1beta/models"},
	}
	for _, tc := range cases {
		got, err := JoinBaseURL(tc.baseURL, tc.reqPath, tc.rawQuery)
		if err != nil {
			t.Fatalf("JoinBaseURL(%q, %q): %v", tc.baseURL, tc.reqPath, err)
		}
		if got != tc.want {
			t.Fatalf("JoinBaseURL(%q, %q) = %q, want %q", tc.baseURL, tc.reqPath, got, tc.want)
		}
	}
}

func TestSSELineBufferHandlesArbitrarySplits(t *testing.T) {
	var buf SSELineBuffer
	var lines []string
	collect := func(l []byte) { lines = append(lines, string(l)) }

	buf.Write([]byte("event: message_st"), collect)
	buf.Write([]byte("art\r\ndata: {\"a\":1}\n\ndata: "), collect)
	buf.Write([]byte("{\"b\":2}"), collect)
	buf.Flush(collect)

	want := []string{"event: message_start", `data: {"a":1}`, `data: {"b":2}`}
	if len(lines) != len(want) {
		t.Fatalf("got %v, want %v", lines, want)
	}
	for i := range want {
		if lines[i] != want[i] {
			t.Fatalf("line[%d] = %q, want %q", i, lines[i], want[i])
		}
	}
}

func TestStreamCopyIdleTimeout(t *testing.T) {
	pr, pw := io.Pipe()
	go func() {
		_, _ = pw.Write([]byte("data: first\n\n"))
		// Stall intentionally longer than idle timeout without closing.
	}()

	rec := httptest.NewRecorder()
	res := StreamCopy(context.Background(), rec, pr, nil, 80*time.Millisecond, time.Second, true, time.Now())
	if !res.WroteFirstByte {
		t.Fatal("expected first byte written before idle stall")
	}
	if !res.IdleTimedOut {
		t.Fatalf("expected IdleTimedOut=true, got %+v", res)
	}
	if !strings.Contains(rec.Body.String(), "data: first") {
		t.Fatalf("expected first chunk flushed, got %q", rec.Body.String())
	}
	_ = pw.Close()
}

func TestParseRetryAfterVariants(t *testing.T) {
	h := http.Header{}
	h.Set("Retry-After", "45")
	if got := ParseRetryAfter(h); got != 45*time.Second {
		t.Fatalf("got %v, want 45s", got)
	}

	h2 := http.Header{}
	h2.Set("x-ratelimit-reset-requests", "1m30s")
	if got := ParseRetryAfter(h2, "x-ratelimit-reset-requests"); got != 90*time.Second {
		t.Fatalf("got %v, want 90s", got)
	}
}
