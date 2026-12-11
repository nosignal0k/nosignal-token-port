package base

import "testing"

func TestTextTokenEstimator(t *testing.T) {
	if got := EstimateTextTokens(""); got != 0 {
		t.Fatalf("empty string should estimate 0, got %d", got)
	}
	en := EstimateTextTokens("Hello world, this is a simple English sentence for token estimation.")
	if en < 12 || en > 25 {
		t.Fatalf("unexpected English estimate: %d", en)
	}
	zh := EstimateTextTokens("这是一个用于测试中文流式断连兜底估算的句子，包含二十多个汉字。")
	if zh < 15 || zh > 35 {
		t.Fatalf("unexpected CJK estimate: %d", zh)
	}
	reqEst := EstimateRequestBodyTokens([]byte(`{"model":"gpt-4o","messages":[{"role":"user","content":"Hello world from gateway"}]}`))
	if reqEst < 5 {
		t.Fatalf("unexpected request body estimate: %d", reqEst)
	}
}
