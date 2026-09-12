// Package dotenv resolves secrets from a KEY=VALUE file.
//
// Supported syntax: blank lines, "#" comments, an optional "export " prefix,
// unquoted values (trailing " # comment" stripped), single-quoted values
// (literal) and double-quoted values (with \n, \t, \", \\ escapes).
package dotenv

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/wlgns5376/sealrun/internal/backend"
)

// Backend reads a dotenv file on every Resolve call.
type Backend struct {
	Path string
}

// New returns a Backend for the given file.
func New(path string) *Backend { return &Backend{Path: path} }

// Resolve returns the value of key. field must be empty.
func (b *Backend) Resolve(_ context.Context, key, field string) (string, error) {
	if field != "" {
		return "", errors.New("dotenv backend does not support field")
	}
	f, err := os.Open(b.Path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	vars, err := Parse(f)
	if err != nil {
		return "", fmt.Errorf("%s: %w", b.Path, err)
	}
	v, ok := vars[key]
	if !ok {
		return "", fmt.Errorf("%s: %q: %w", b.Path, key, backend.ErrNotFound)
	}
	return v, nil
}

// Parse reads dotenv syntax from r. Later duplicates override earlier ones.
func Parse(r io.Reader) (map[string]string, error) {
	vars := map[string]string{}
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 0, 64*1024), 1024*1024)
	line := 0
	for sc.Scan() {
		line++
		raw := strings.TrimSpace(sc.Text())
		if raw == "" || strings.HasPrefix(raw, "#") {
			continue
		}
		raw = strings.TrimPrefix(raw, "export ")
		k, v, ok := strings.Cut(raw, "=")
		if !ok {
			return nil, fmt.Errorf("line %d: expected KEY=VALUE", line)
		}
		k = strings.TrimSpace(k)
		if k == "" {
			return nil, fmt.Errorf("line %d: empty key", line)
		}
		val, err := parseValue(strings.TrimSpace(v))
		if err != nil {
			return nil, fmt.Errorf("line %d: %w", line, err)
		}
		vars[k] = val
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	return vars, nil
}

func parseValue(v string) (string, error) {
	if v == "" {
		return "", nil
	}
	switch v[0] {
	case '\'':
		end := strings.IndexByte(v[1:], '\'')
		if end < 0 {
			return "", errors.New("unterminated single quote")
		}
		return v[1 : 1+end], nil
	case '"':
		var sb strings.Builder
		for i := 1; i < len(v); i++ {
			c := v[i]
			switch c {
			case '"':
				return sb.String(), nil
			case '\\':
				i++
				if i >= len(v) {
					return "", errors.New("dangling escape")
				}
				switch v[i] {
				case 'n':
					sb.WriteByte('\n')
				case 't':
					sb.WriteByte('\t')
				case 'r':
					sb.WriteByte('\r')
				default:
					sb.WriteByte(v[i])
				}
			default:
				sb.WriteByte(c)
			}
		}
		return "", errors.New("unterminated double quote")
	}
	if i := strings.Index(v, " #"); i >= 0 {
		v = v[:i]
	}
	return strings.TrimSpace(v), nil
}
