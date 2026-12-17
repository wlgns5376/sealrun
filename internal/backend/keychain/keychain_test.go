package keychain

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/wlgns5376/sealrun/internal/backend"
)

func TestResolve(t *testing.T) {
	tests := []struct {
		name    string
		service string
		field   string
		stdout  string
		stderr  string
		exit    int
		runErr  error
		want    string
		wantErr error
		wantMsg string
		wantSvc string
	}{
		{name: "value", service: "myapp", stdout: "testdata-secret\n", want: "testdata-secret", wantSvc: "myapp"},
		{name: "default service", stdout: "testdata-secret\n", want: "testdata-secret", wantSvc: DefaultService},
		{name: "keeps inner newline", stdout: "line1\nline2\n", want: "line1\nline2", wantSvc: DefaultService},
		{name: "not found", exit: 44, stderr: "security: SecKeychainSearchCopyNext: The specified item could not be found in the keychain.\n", wantErr: backend.ErrNotFound, wantSvc: DefaultService},
		{name: "other failure", exit: 36, stderr: "security: User interaction is not allowed.\nmore\n", wantMsg: "security exit 36: security: User interaction is not allowed.", wantSvc: DefaultService},
		{name: "tool missing", runErr: errors.New("no such file"), wantMsg: "no such file", wantSvc: DefaultService},
		{name: "field rejected", field: "password", wantMsg: "does not support field"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			var got []string
			run := func(_ context.Context, args ...string) ([]byte, []byte, int, error) {
				got = args
				return []byte(tc.stdout), []byte(tc.stderr), tc.exit, tc.runErr
			}
			v, err := NewWithRunner(tc.service, run).Resolve(context.Background(), "db/password", tc.field)
			if tc.wantSvc != "" {
				want := []string{"find-generic-password", "-s", tc.wantSvc, "-a", "db/password", "-w"}
				if !slices.Equal(got, want) {
					t.Fatalf("args = %v, want %v", got, want)
				}
			} else if got != nil {
				t.Fatalf("security was called with %v", got)
			}
			switch {
			case tc.wantErr != nil:
				if !errors.Is(err, tc.wantErr) {
					t.Fatalf("err = %v, want %v", err, tc.wantErr)
				}
			case tc.wantMsg != "":
				if err == nil || !strings.Contains(err.Error(), tc.wantMsg) {
					t.Fatalf("err = %v, want it to contain %q", err, tc.wantMsg)
				}
			default:
				if err != nil || v != tc.want {
					t.Fatalf("got %q, %v; want %q", v, err, tc.want)
				}
			}
		})
	}
}
