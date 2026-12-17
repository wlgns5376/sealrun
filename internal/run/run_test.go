package run

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/wlgns5376/sealrun/internal/backend"
	"github.com/wlgns5376/sealrun/internal/config"
)

type mockBackend struct {
	values map[string]string
	err    error
	calls  int
}

func (m *mockBackend) Resolve(_ context.Context, key, _ string) (string, error) {
	m.calls++
	if m.err != nil {
		return "", m.err
	}
	v, ok := m.values[key]
	if !ok {
		return "", backend.ErrNotFound
	}
	return v, nil
}

const testConfig = `
version = 1

[secrets."db/password"]
backend = "dotenv"
key = "DB_PASSWORD"

[secrets."short"]
backend = "dotenv"
key = "SHORT"

[secrets."short/ok"]
backend = "dotenv"
key = "SHORT"
mask = false

[secrets."plain"]
backend = "dotenv"
key = "PLAIN"
mask = false

[secrets."admin"]
backend = "dotenv"
key = "ADMIN"
approve = true

[secrets."aws"]
backend = "awssm"
key = "prod/x"
`

func loadConfig(t *testing.T) *config.Config {
	t.Helper()
	path := filepath.Join(t.TempDir(), "cfg.toml")
	if err := os.WriteFile(path, []byte(testConfig), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := config.Load(path, "")
	if err != nil {
		t.Fatal(err)
	}
	return cfg
}

func newOpts(t *testing.T, args ...string) (Options, *bytes.Buffer, *bytes.Buffer) {
	t.Helper()
	var out, errb bytes.Buffer
	be := &mockBackend{values: map[string]string{
		"DB_PASSWORD": "hunter22-secret",
		"SHORT":       "abc",
		"PLAIN":       "testdata-secret-plain",
		"ADMIN":       "admin-secret-value",
	}}
	return Options{
		Config:   loadConfig(t),
		Backends: map[string]backend.Backend{config.BackendDotenv: be},
		Args:     args,
		Env:      []string{"PATH=" + os.Getenv("PATH"), "DB_PASSWORD=old"},
		Stdout:   &out,
		Stderr:   &errb,
	}, &out, &errb
}

func code(t *testing.T, err error) int {
	t.Helper()
	var e *Error
	if !errors.As(err, &e) {
		t.Fatalf("error is not *Error: %v", err)
	}
	return e.Code
}

// TestRunShortOutputSurvivesExit repeats a one-line masked write. Reading
// StdoutPipe and then calling Wait drops bytes still buffered when the
// child exits; under the race detector that came back as an empty string
// (TestDiscover/nearest_file_wins on CI).
func TestRunShortOutputSurvivesExit(t *testing.T) {
	const rounds = 80
	for i := 0; i < rounds; i++ {
		opts, out, errb := newOpts(t, "sh", "-c", `printf '%s\n' "$DB_PASSWORD"; printf '%s\n' "$DB_PASSWORD" >&2`)
		opts.Only = []string{"db/password"}
		res, err := Run(context.Background(), opts)
		if err != nil {
			t.Fatalf("round %d: %v", i, err)
		}
		if res.Exit != 0 {
			t.Fatalf("round %d: exit = %d", i, res.Exit)
		}
		const want = "[sealrun:db/password]\n"
		if got := out.String(); got != want {
			t.Fatalf("round %d: stdout = %q, want %q", i, got, want)
		}
		if got := errb.String(); got != want {
			t.Fatalf("round %d: stderr = %q, want %q", i, got, want)
		}
		if strings.Contains(out.String()+errb.String(), "hunter22-secret") {
			t.Fatalf("round %d: value leaked", i)
		}
	}
}

func TestRunMasksOutput(t *testing.T) {
	opts, out, errb := newOpts(t, "sh", "-c", `echo "pw=$DB_PASSWORD"; echo "$DB_PASSWORD" >&2; exit 3`)
	opts.Only = []string{"db/password"}
	res, err := Run(context.Background(), opts)
	if err != nil {
		t.Fatal(err)
	}
	if res.Exit != 3 {
		t.Errorf("exit = %d", res.Exit)
	}
	if got := out.String(); got != "pw=[sealrun:db/password]\n" {
		t.Errorf("stdout = %q", got)
	}
	if got := errb.String(); got != "[sealrun:db/password]\n" {
		t.Errorf("stderr = %q", got)
	}
	if strings.Join(res.Names, ",") != "db/password" {
		t.Errorf("names = %v", res.Names)
	}
}

func TestRunNoMask(t *testing.T) {
	opts, out, _ := newOpts(t, "sh", "-c", `echo "$DB_PASSWORD"`)
	opts.Only = []string{"db/password"}
	opts.NoMask = true
	if _, err := Run(context.Background(), opts); err != nil {
		t.Fatal(err)
	}
	if got := out.String(); got != "hunter22-secret\n" {
		t.Errorf("stdout = %q", got)
	}
}

func TestRunErrors(t *testing.T) {
	cases := []struct {
		name string
		mut  func(*Options)
		want int
	}{
		{"no args", func(o *Options) { o.Args = nil }, ExitConfig},
		{"agent+nomask", func(o *Options) { o.Agent, o.NoMask = true, true }, ExitConfig},
		{"unknown only", func(o *Options) { o.Only = []string{"nope"} }, ExitConfig},
		{"short unmaskable", func(o *Options) { o.Only = []string{"short"} }, ExitUnmaskable},
		{"backend missing", func(o *Options) { o.Only = []string{"aws"} }, ExitConfig},
		{"not found", func(o *Options) {
			o.Backends[config.BackendDotenv] = &mockBackend{}
			o.Only = []string{"db/password"}
		}, ExitConfig},
		{"auth", func(o *Options) {
			o.Backends[config.BackendDotenv] = &mockBackend{err: backend.ErrAuth}
			o.Only = []string{"db/password"}
		}, ExitAuth},
		{"approve unavailable", func(o *Options) { o.Only = []string{"admin"} }, ExitDenied},
		{"approve denied", func(o *Options) {
			o.Only = []string{"admin"}
			o.Approve = func([]string, bool) (bool, error) { return false, nil }
		}, ExitDenied},
		{"approve error", func(o *Options) {
			o.Only = []string{"admin"}
			o.Approve = func([]string, bool) (bool, error) { return false, errors.New("no gui") }
		}, ExitDenied},
		{"command not found", func(o *Options) {
			o.Only = []string{"db/password"}
			o.Args = []string{"definitely-not-a-command-xyz"}
		}, ExitNotFound},
		{"env-file missing", func(o *Options) { o.EnvFile = "/nonexistent/refs" }, ExitConfig},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			opts, _, _ := newOpts(t, "true")
			tc.mut(&opts)
			_, err := Run(context.Background(), opts)
			if err == nil {
				t.Fatal("want error")
			}
			if got := code(t, err); got != tc.want {
				t.Errorf("code = %d, want %d (%v)", got, tc.want, err)
			}
		})
	}
}

func TestRunShortWithMaskFalse(t *testing.T) {
	opts, out, _ := newOpts(t, "sh", "-c", `echo "$SHORT_OK"`)
	opts.Only = []string{"short/ok"}
	if _, err := Run(context.Background(), opts); err != nil {
		t.Fatal(err)
	}
	if got := out.String(); got != "abc\n" {
		t.Errorf("stdout = %q", got)
	}
}

func TestAuditCommandMasksUnmaskedSecret(t *testing.T) {
	const secret = "testdata-secret-plain"
	opts, out, _ := newOpts(t, "echo", secret)
	opts.Only = []string{"plain"}
	res, err := Run(context.Background(), opts)
	if err != nil {
		t.Fatal(err)
	}
	if got := out.String(); got != secret+"\n" {
		t.Fatalf("stdout = %q, want the value (mask = false)", got)
	}
	if strings.Contains(res.Command, secret) || strings.Contains(res.Command, "testdata-secret") {
		t.Fatalf("audit command contains the value: %q", res.Command)
	}
	if res.Command != "echo [sealrun:plain]" {
		t.Errorf("command = %q", res.Command)
	}
	if !res.Exposed {
		t.Error("exposed = false, want true")
	}

	opts, out, _ = newOpts(t, "echo", "hunter22-secret")
	opts.Only = []string{"db/password"}
	opts.NoMask = true
	res, err = Run(context.Background(), opts)
	if err != nil {
		t.Fatal(err)
	}
	if got := out.String(); got != "hunter22-secret\n" {
		t.Fatalf("stdout = %q", got)
	}
	if strings.Contains(res.Command, "hunter22-secret") {
		t.Fatalf("audit command contains the value: %q", res.Command)
	}
	if res.Command != "echo [sealrun:db/password]" {
		t.Errorf("command = %q", res.Command)
	}
}

func TestRunAuditFields(t *testing.T) {
	long := strings.Repeat("a", MaxCommandLen)
	tests := []struct {
		name        string
		only        string
		noMask      bool
		args        []string
		wantExposed bool
		wantCommand string
	}{
		{"masked", "db/password", false, []string{"echo", "hunter22-secret"}, false, "echo [sealrun:db/password]"},
		{"no-mask", "db/password", true, []string{"true"}, true, "true"},
		{"mask false", "short/ok", false, []string{"true"}, true, "true"},
		{"long command", "db/password", false, []string{"echo", long}, false, "echo " + long[:MaxCommandLen-5] + "..."},
		{"not resolved", "nope", false, []string{"echo", "hunter22-secret"}, false, ""},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			opts, _, _ := newOpts(t, tc.args...)
			opts.Only = []string{tc.only}
			opts.NoMask = tc.noMask
			res, _ := Run(context.Background(), opts)
			if res.Exposed != tc.wantExposed {
				t.Errorf("exposed = %v, want %v", res.Exposed, tc.wantExposed)
			}
			if res.Command != tc.wantCommand {
				t.Errorf("command = %.80q, want %.80q", res.Command, tc.wantCommand)
			}
			if strings.Contains(res.Command, "hunter22-secret") {
				t.Fatal("command contains the value")
			}
		})
	}
}

func TestRunApproved(t *testing.T) {
	opts, _, _ := newOpts(t, "true")
	opts.Only = []string{"admin", "db/password"}
	opts.Agent = true
	var gotNames []string
	var gotAgent bool
	opts.Approve = func(names []string, agent bool) (bool, error) {
		gotNames, gotAgent = names, agent
		return true, nil
	}
	res, err := Run(context.Background(), opts)
	if err != nil {
		t.Fatal(err)
	}
	if res.Approved == nil || !*res.Approved || !gotAgent || strings.Join(gotNames, ",") != "admin" {
		t.Errorf("approved=%v agent=%v names=%v", res.Approved, gotAgent, gotNames)
	}
}

func TestRunAllAndAgentWarning(t *testing.T) {
	opts, _, errb := newOpts(t, "true")
	opts.Agent = true // no --only: every secret, including "aws" without a backend
	_, err := Run(context.Background(), opts)
	if err == nil || code(t, err) != ExitConfig {
		t.Fatalf("want exit 64 for unavailable backend, got %v", err)
	}
	if !strings.Contains(errb.String(), "--agent without --only") {
		t.Errorf("stderr = %q", errb.String())
	}
}

func TestRunEnvFile(t *testing.T) {
	refs := filepath.Join(t.TempDir(), "refs")
	content := "PLAIN=hello\nMYSQL_PWD=sealrun://db/password\n"
	if err := os.WriteFile(refs, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	opts, out, _ := newOpts(t, "sh", "-c", `echo "$PLAIN $MYSQL_PWD $DB_PASSWORD"`)
	opts.Only = []string{"db/password"}
	opts.EnvFile = refs
	res, err := Run(context.Background(), opts)
	if err != nil {
		t.Fatal(err)
	}
	if got := out.String(); got != "hello [sealrun:db/password] [sealrun:db/password]\n" {
		t.Errorf("stdout = %q", got)
	}
	if strings.Join(res.Names, ",") != "db/password" {
		t.Errorf("names = %v", res.Names)
	}
	be := opts.Backends[config.BackendDotenv].(*mockBackend)
	if be.calls != 1 {
		t.Errorf("backend called %d times, want 1 (cached)", be.calls)
	}

	bad := filepath.Join(t.TempDir(), "bad")
	_ = os.WriteFile(bad, []byte("X=sealrun://nope\n"), 0o600)
	opts.EnvFile = bad
	_, err = Run(context.Background(), opts)
	if err == nil || code(t, err) != ExitConfig {
		t.Errorf("unknown ref: %v", err)
	}
}

func TestRunForwardsSignal(t *testing.T) {
	opts, _, _ := newOpts(t, "sleep", "30")
	opts.Only = []string{"db/password"}
	type result struct {
		res Result
		err error
	}
	ch := make(chan result, 1)
	go func() {
		res, err := Run(context.Background(), opts)
		ch <- result{res, err}
	}()
	time.Sleep(300 * time.Millisecond) // let the child start
	if err := syscall.Kill(os.Getpid(), syscall.SIGINT); err != nil {
		t.Fatal(err)
	}
	select {
	case r := <-ch:
		if r.err != nil {
			t.Fatal(r.err)
		}
		if r.res.Exit != 130 {
			t.Errorf("exit = %d, want 130", r.res.Exit)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("child was not interrupted")
	}
}

func TestSetEnv(t *testing.T) {
	env := setEnv([]string{"A=1", "B=2"}, "A", "x")
	if strings.Join(env, " ") != "A=x B=2" {
		t.Errorf("%v", env)
	}
	env = setEnv(env, "C", "3")
	if strings.Join(env, " ") != "A=x B=2 C=3" {
		t.Errorf("%v", env)
	}
}
