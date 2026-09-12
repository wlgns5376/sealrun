package mask

import (
	"bytes"
	"encoding/base64"
	"math/rand"
	"net/url"
	"strings"
	"testing"
)

func maskAll(m *Masker, in string, chunk int) string {
	var out bytes.Buffer
	w := m.NewWriter(&out)
	for i := 0; i < len(in); i += chunk {
		end := i + chunk
		if end > len(in) {
			end = len(in)
		}
		if _, err := w.Write([]byte(in[i:end])); err != nil {
			panic(err)
		}
	}
	if err := w.Close(); err != nil {
		panic(err)
	}
	return out.String()
}

func TestWriter(t *testing.T) {
	long := Secret{Name: "long", Value: "supersecret-value"}
	short := Secret{Name: "short", Value: "secret-value"}
	plus := Secret{Name: "plus", Value: "a+b/c d?"}

	cases := []struct {
		name    string
		secrets []Secret
		in      string
		want    string
	}{
		{"raw", []Secret{short}, "pw=secret-value;", "pw=[sealrun:short];"},
		{"no match", []Secret{short}, "nothing here", "nothing here"},
		{"empty input", []Secret{short}, "", ""},
		{"base64", []Secret{short},
			base64.StdEncoding.EncodeToString([]byte("secret-value")),
			"[sealrun:short]"},
		{"url", []Secret{plus}, "q=" + url.QueryEscape("a+b/c d?"), "q=[sealrun:plus]"},
		{"url raw", []Secret{plus}, "a+b/c d?", "[sealrun:plus]"},
		{"longest first", []Secret{short, long},
			"supersecret-value and secret-value",
			"[sealrun:long] and [sealrun:short]"},
		{"longest first reversed order", []Secret{long, short},
			"supersecret-value and secret-value",
			"[sealrun:long] and [sealrun:short]"},
		{"adjacent", []Secret{short}, "secret-valuesecret-value", "[sealrun:short][sealrun:short]"},
		{"overlapping self", []Secret{{Name: "aa", Value: "aaaaaaaa"}},
			"aaaaaaaaaaaa", "[sealrun:aa]aaaa"},
		{"prefix only", []Secret{short}, "secret-valu", "secret-valu"},
		{"same value two names", []Secret{{Name: "a", Value: "duplicated"}, {Name: "b", Value: "duplicated"}},
			"duplicated", "[sealrun:a]"},
		{"empty value ignored", []Secret{{Name: "e", Value: ""}, short},
			"x secret-value", "x [sealrun:short]"},
		{"no secrets", nil, "plain text", "plain text"},
		{"multiline", []Secret{short}, "line1 secret-value\nline2 secret-value\n",
			"line1 [sealrun:short]\nline2 [sealrun:short]\n"},
	}
	for _, tc := range cases {
		m := New(tc.secrets)
		for _, chunk := range []int{1, 2, 3, 5, 7, 16, 1 << 20} {
			got := maskAll(m, tc.in, chunk)
			if got != tc.want {
				t.Errorf("%s (chunk %d): got %q, want %q", tc.name, chunk, got, tc.want)
			}
		}
	}
}

func TestPlaceholder(t *testing.T) {
	if got := Placeholder("db/user-api"); got != "[sealrun:db/user-api]" {
		t.Fatalf("got %q", got)
	}
}

func TestWriteReturnsLen(t *testing.T) {
	m := New([]Secret{{Name: "s", Value: "secret-value"}})
	w := m.NewWriter(&bytes.Buffer{})
	n, err := w.Write([]byte("secret-val"))
	if err != nil || n != 10 {
		t.Fatalf("n=%d err=%v", n, err)
	}
}

type failWriter struct{}

func (failWriter) Write([]byte) (int, error) { return 0, errBoom }

var errBoom = &writeErr{}

type writeErr struct{}

func (*writeErr) Error() string { return "boom" }

func TestUnderlyingError(t *testing.T) {
	m := New([]Secret{{Name: "s", Value: "secret-value"}})
	w := m.NewWriter(failWriter{})
	if _, err := w.Write([]byte("long enough to flush something")); err == nil {
		t.Fatal("want error from Write")
	}
	w = m.NewWriter(failWriter{})
	if _, err := w.Write([]byte("x")); err != nil {
		t.Fatalf("nothing flushed yet, got %v", err)
	}
	if err := w.Close(); err == nil {
		t.Fatal("want error from Close")
	}
}

func TestHoldBackDoesNotLeakPartial(t *testing.T) {
	m := New([]Secret{{Name: "s", Value: "secret-value"}})
	var out bytes.Buffer
	w := m.NewWriter(&out)
	_, _ = w.Write([]byte("before secret-"))
	_, _ = w.Write([]byte("value after"))
	_ = w.Close()
	if got := out.String(); got != "before [sealrun:s] after" {
		t.Fatalf("got %q", got)
	}
}

var fuzzSecrets = []Secret{
	{Name: "a", Value: "hunter22"},
	{Name: "b", Value: "hunter22-extended"},
	{Name: "c", Value: "p@ss word/+="},
	{Name: "d", Value: "xyzxyzxyz"},
}

func FuzzWriter(f *testing.F) {
	f.Add([]byte("hunter22 hunter22-extended p@ss word/+= xyzxyzxyzxyz"), int64(1))
	f.Add([]byte(base64.StdEncoding.EncodeToString([]byte("hunter22"))), int64(2))
	f.Add([]byte(url.QueryEscape("p@ss word/+=")), int64(3))
	f.Add([]byte(""), int64(0))
	f.Fuzz(func(t *testing.T, data []byte, seed int64) {
		m := New(fuzzSecrets)
		want := maskAll(m, string(data), len(data)+1)

		rng := rand.New(rand.NewSource(seed))
		var out bytes.Buffer
		w := m.NewWriter(&out)
		for i := 0; i < len(data); {
			n := 1 + rng.Intn(8)
			if i+n > len(data) {
				n = len(data) - i
			}
			if _, err := w.Write(data[i : i+n]); err != nil {
				t.Fatal(err)
			}
			i += n
		}
		if err := w.Close(); err != nil {
			t.Fatal(err)
		}
		if got := out.String(); got != want {
			t.Fatalf("chunked %q != whole %q", got, want)
		}
		for _, p := range m.pats {
			if strings.Contains(want, string(p.text)) {
				t.Fatalf("pattern %q leaked in %q", p.text, want)
			}
		}
		if !containsAny(data, m) && want != string(data) {
			t.Fatalf("no secret in input but output changed: %q -> %q", data, want)
		}
	})
}

func containsAny(data []byte, m *Masker) bool {
	for _, p := range m.pats {
		if bytes.Contains(data, p.text) {
			return true
		}
	}
	return false
}
