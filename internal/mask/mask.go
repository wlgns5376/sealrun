// Package mask replaces secret values in a byte stream with placeholders.
//
// Every secret contributes up to three patterns: the raw value, its
// standard base64 encoding, and its URL query escaping. Longer patterns
// win over shorter ones so a secret that is a substring of another is
// never reported under the wrong name. The Writer masks across chunk
// boundaries by holding back the last max(len(pattern))-1 bytes until
// more input arrives or Close is called.
package mask

import (
	"bytes"
	"encoding/base64"
	"io"
	"net/url"
	"sort"
)

// Secret pairs a logical name with the value that must not leak.
type Secret struct {
	Name  string
	Value string
}

// Placeholder returns the text written in place of a secret.
func Placeholder(name string) string { return "[sealrun:" + name + "]" }

type pattern struct {
	text []byte
	repl []byte
}

// Masker holds the compiled patterns. It is safe to share between writers.
type Masker struct {
	pats   []pattern
	maxLen int
}

// New compiles patterns for the given secrets. Empty values are ignored.
// When two secrets produce the same pattern the first one wins.
func New(secrets []Secret) *Masker {
	m := &Masker{}
	seen := map[string]bool{}
	for _, s := range secrets {
		if s.Value == "" {
			continue
		}
		repl := []byte(Placeholder(s.Name))
		for _, v := range []string{
			s.Value,
			base64.StdEncoding.EncodeToString([]byte(s.Value)),
			url.QueryEscape(s.Value),
		} {
			if seen[v] {
				continue
			}
			seen[v] = true
			m.pats = append(m.pats, pattern{text: []byte(v), repl: repl})
			if len(v) > m.maxLen {
				m.maxLen = len(v)
			}
		}
	}
	sort.SliceStable(m.pats, func(i, j int) bool {
		return len(m.pats[i].text) > len(m.pats[j].text)
	})
	return m
}

// NewWriter returns a Writer that masks everything written to it before
// forwarding to w. Call Close to flush the held-back tail.
func (m *Masker) NewWriter(w io.Writer) *Writer {
	return &Writer{m: m, w: w}
}

// Writer is a streaming masking writer. It is not safe for concurrent use.
type Writer struct {
	m   *Masker
	w   io.Writer
	buf []byte
}

// Write masks p and forwards the safe prefix to the underlying writer.
// It always reports len(p) consumed unless the underlying write fails.
func (w *Writer) Write(p []byte) (int, error) {
	w.buf = append(w.buf, p...)
	if err := w.drain(false); err != nil {
		return 0, err
	}
	return len(p), nil
}

// Close flushes the held-back tail. It does not close the underlying writer.
func (w *Writer) Close() error {
	return w.drain(true)
}

// drain emits every byte whose masking outcome is already decided. When
// flush is false the last maxLen-1 bytes stay buffered because a pattern
// may still complete when more input arrives.
func (w *Writer) drain(flush bool) error {
	var out []byte
	for {
		safe := len(w.buf)
		if !flush && w.m.maxLen > 1 {
			safe -= w.m.maxLen - 1
		}
		if safe <= 0 {
			break
		}
		start, p := w.m.earliest(w.buf, safe)
		if p == nil {
			out = append(out, w.buf[:safe]...)
			w.buf = w.buf[safe:]
			break
		}
		out = append(out, w.buf[:start]...)
		out = append(out, p.repl...)
		w.buf = w.buf[start+len(p.text):]
	}
	if len(out) == 0 {
		return nil
	}
	_, err := w.w.Write(out)
	return err
}

// earliest finds the leftmost match starting before limit. Ties on the
// start position go to the longest pattern because pats is sorted by
// length descending and only a strictly earlier start replaces the pick.
func (m *Masker) earliest(buf []byte, limit int) (int, *pattern) {
	best := -1
	var bestP *pattern
	for i := range m.pats {
		p := &m.pats[i]
		idx := bytes.Index(buf, p.text)
		if idx < 0 || idx >= limit {
			continue
		}
		if best < 0 || idx < best {
			best, bestP = idx, p
		}
	}
	return best, bestP
}
