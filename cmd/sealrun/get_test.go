package main

import (
	"context"
	"errors"
	"os"
	"strings"
	"testing"
	"time"
)

func TestGetStdout(t *testing.T) {
	a, out, _ := fixture(t)
	if code := execute(a, []string{"get", "x", "--stdout"}); code != 0 {
		t.Fatalf("code = %d", code)
	}
	if got := out.String(); got != "testdata-secret-x\n" {
		t.Fatalf("stdout = %q", got)
	}
	data, _ := os.ReadFile(a.auditPath)
	line := string(data)
	for _, want := range []string{`"cmd":"get"`, `"names":["x"]`, `"exposed":true`, `"exit":0`} {
		if !strings.Contains(line, want) {
			t.Errorf("audit missing %s: %s", want, line)
		}
	}
	if strings.Contains(line, "testdata-secret") {
		t.Fatal("audit line contains the value")
	}
}

func TestGetClipboard(t *testing.T) {
	a, out, errb := fixture(t)
	var scheduled string
	var delay time.Duration
	a.clipClearAfter = 7 * time.Second
	a.scheduleClear = func(v string, d time.Duration) error { scheduled, delay = v, d; return nil }
	// Copy itself uses pbcopy; keep the developer's clipboard intact.
	a.copy = func(context.Context, string) error { return nil }
	if code := execute(a, []string{"get", "x"}); code != 0 {
		t.Fatalf("code = %d: %s", code, errb.String())
	}
	if out.Len() != 0 {
		t.Fatalf("stdout must stay empty, got %q", out.String())
	}
	if scheduled != "testdata-secret-x" || delay != 7*time.Second {
		t.Fatalf("scheduleClear(%q, %s)", scheduled, delay)
	}
	if !strings.Contains(errb.String(), "copied to clipboard; cleared in 7s") {
		t.Fatalf("stderr = %q", errb.String())
	}
	data, _ := os.ReadFile(a.auditPath)
	if !strings.Contains(string(data), `"exposed":false`) {
		t.Fatalf("audit: %s", data)
	}
}

func TestGetErrors(t *testing.T) {
	cases := []struct {
		name string
		args []string
		want int
	}{
		{"unknown", []string{"get", "nope"}, 64},
		{"missing key", []string{"get", "gone"}, 64},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			a, _, _ := fixture(t)
			appendConfig(t, a, "\n[secrets.\"gone\"]\nbackend = \"dotenv\"\nkey = \"NOPE\"\n")
			if got := execute(a, tc.args); got != tc.want {
				t.Errorf("code = %d, want %d", got, tc.want)
			}
		})
	}
	t.Run("aws auth", func(t *testing.T) {
		noAWS(t)
		a, _, _ := fixture(t)
		appendConfig(t, a, "\n[secrets.\"aws/db\"]\nbackend = \"awssm\"\nkey = \"dev/db\"\n")
		if got := execute(a, []string{"get", "aws/db", "--stdout"}); got != 65 {
			t.Errorf("code = %d, want 65", got)
		}
		data, _ := os.ReadFile(a.auditPath)
		if !strings.Contains(string(data), `"exit":65`) {
			t.Fatalf("audit: %s", data)
		}
	})
}

func TestRunApproval(t *testing.T) {
	cases := []struct {
		name     string
		ok       bool
		err      error
		want     int
		approved string
	}{
		{"allow", true, nil, 0, `"approved":true`},
		{"deny", false, nil, 66, `"approved":false`},
		{"dialog error", false, errors.New("no GUI session"), 66, `"approved":false`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			a, _, _ := fixture(t)
			var gotNames []string
			var gotCmd string
			var gotAgent bool
			a.approve = func(_ context.Context, names []string, command string, agent bool) (bool, error) {
				gotNames, gotCmd, gotAgent = names, command, agent
				return tc.ok, tc.err
			}
			code := execute(a, []string{"run", "--agent", "--only", "admin", "--", "sh", "-c", "exit 0"})
			if code != tc.want {
				t.Fatalf("code = %d, want %d", code, tc.want)
			}
			if len(gotNames) != 1 || gotNames[0] != "admin" || gotCmd != "sh -c exit 0" || !gotAgent {
				t.Fatalf("approve called with %v %q agent=%v", gotNames, gotCmd, gotAgent)
			}
			data, _ := os.ReadFile(a.auditPath)
			if !strings.Contains(string(data), tc.approved) {
				t.Fatalf("audit: %s", data)
			}
		})
	}
}
