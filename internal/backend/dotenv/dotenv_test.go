package dotenv

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/wlgns5376/sealrun/internal/backend"
)

func writeFile(t *testing.T, body string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "vars")
	if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestParse(t *testing.T) {
	body := `
# comment
PLAIN=hello
export EXPORTED=world
SPACED = padded
TRAILING=value # trailing comment
HASH_IN_VALUE=a#b
SINGLE='keep $this "as is" \n'
DOUBLE="line1\nline2 \"quoted\" back\\slash"
EMPTY=
EQUALS=a=b=c
URL=https://example.com/path?x=1&y=2
DUP=first
DUP=second
`
	p := writeFile(t, body)
	f, err := os.Open(p)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	vars, err := Parse(f)
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]string{
		"PLAIN":         "hello",
		"EXPORTED":      "world",
		"SPACED":        "padded",
		"TRAILING":      "value",
		"HASH_IN_VALUE": "a#b",
		"SINGLE":        `keep $this "as is" \n`,
		"DOUBLE":        "line1\nline2 \"quoted\" back\\slash",
		"EMPTY":         "",
		"EQUALS":        "a=b=c",
		"URL":           "https://example.com/path?x=1&y=2",
		"DUP":           "second",
	}
	for k, w := range want {
		if got, ok := vars[k]; !ok || got != w {
			t.Errorf("%s = %q (ok=%v), want %q", k, got, ok, w)
		}
	}
	if len(vars) != len(want) {
		t.Errorf("got %d vars, want %d", len(vars), len(want))
	}
}

func TestParseErrors(t *testing.T) {
	tests := []struct{ name, body, want string }{
		{"no equals", "JUSTAKEY", "expected KEY=VALUE"},
		{"empty key", "=value", "empty key"},
		{"unterminated single", "A='abc", "unterminated single quote"},
		{"unterminated double", `A="abc`, "unterminated double quote"},
		{"dangling escape", `A="abc\`, "dangling escape"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			f, err := os.Open(writeFile(t, tc.body))
			if err != nil {
				t.Fatal(err)
			}
			defer f.Close()
			_, err = Parse(f)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Errorf("want %q, got %v", tc.want, err)
			}
		})
	}
}

func TestResolve(t *testing.T) {
	b := New(writeFile(t, "DB_PASSWORD=s3cret-value\n"))
	ctx := context.Background()

	got, err := b.Resolve(ctx, "DB_PASSWORD", "")
	if err != nil || got != "s3cret-value" {
		t.Errorf("got %q, %v", got, err)
	}

	_, err = b.Resolve(ctx, "MISSING", "")
	if !errors.Is(err, backend.ErrNotFound) {
		t.Errorf("want ErrNotFound, got %v", err)
	}

	_, err = b.Resolve(ctx, "DB_PASSWORD", "field")
	if err == nil || !strings.Contains(err.Error(), "field") {
		t.Errorf("want field error, got %v", err)
	}

	_, err = New(filepath.Join(t.TempDir(), "nope")).Resolve(ctx, "X", "")
	if !errors.Is(err, os.ErrNotExist) {
		t.Errorf("want ErrNotExist, got %v", err)
	}
}
