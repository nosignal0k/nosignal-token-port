package base

import (
	"unicode"
	"unicode/utf8"
)

// TextTokenCounter incrementally counts ASCII vs non-ASCII/CJK runes without retaining response text in memory.
type TextTokenCounter struct {
	asciiChars int64
	cjkRunes   int64
	otherRunes int64
}

// AddString accumulates character stats from s.
func (c *TextTokenCounter) AddString(s string) {
	for _, r := range s {
		if r < utf8.RuneSelf {
			c.asciiChars++
		} else if isCJK(r) {
			c.cjkRunes++
		} else {
			c.otherRunes++
		}
	}
}

// AddBytes accumulates character stats from raw UTF-8 bytes.
func (c *TextTokenCounter) AddBytes(b []byte) {
	c.AddString(string(b))
}

// Estimate returns a fast heuristic token count:
//   - ASCII / code text: ~4 chars per token
//   - CJK ideographs: ~1.5 runes per token
//   - Other Unicode: ~2 runes per token
func (c *TextTokenCounter) Estimate() int64 {
	if c.asciiChars == 0 && c.cjkRunes == 0 && c.otherRunes == 0 {
		return 0
	}
	est := (c.asciiChars+3)/4 + (c.cjkRunes*2+2)/3 + (c.otherRunes+1)/2
	if est < 1 {
		return 1
	}
	return est
}

// EstimateTextTokens estimates tokens for a standalone string.
func EstimateTextTokens(s string) int64 {
	var c TextTokenCounter
	c.AddString(s)
	return c.Estimate()
}

// EstimateRequestBodyTokens provides a fast fallback input token estimate from a raw JSON request body.
// Structural JSON punctuation is discounted slightly (~25%) to approximate real prompt token counts.
func EstimateRequestBodyTokens(body []byte) int64 {
	if len(body) == 0 {
		return 0
	}
	var c TextTokenCounter
	c.AddBytes(body)
	raw := c.Estimate()
	est := (raw * 3) / 4
	if est < 1 {
		return 1
	}
	return est
}

func isCJK(r rune) bool {
	return unicode.Is(unicode.Han, r) ||
		unicode.Is(unicode.Hiragana, r) ||
		unicode.Is(unicode.Katakana, r) ||
		unicode.Is(unicode.Hangul, r)
}
