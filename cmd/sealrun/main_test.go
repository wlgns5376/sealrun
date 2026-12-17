package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/wlgns5376/sealrun/internal/config"
)

// fixture copies testdata/project into a temp dir, chdirs there and
// returns an app wired to buffers.
func fixture(t *testing.T) (*app, *bytes.Buffer, *bytes.Buffer) {
	t.Helper()
	src, err := filepath.Abs(filepath.Join("..", "..", "testdata", "project"))
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	for _, name := range []string{config.ProjectFile, "secrets.env"} {
		data, err := os.ReadFile(filepath.Join(src, name))
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, name), data, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	wd, _ := os.Getwd()
	if err := os.Chdir(dir); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chdir(wd) })

	var out, errb bytes.Buffer
	return &app{
		projectPath: config.ProjectFile,
		globalPath:  filepath.Join(dir, "no-global.toml"),
		auditPath:   filepath.Join(dir, "audit.jsonl"),
		stdin:       strings.NewReader(""),
		stdout:      &out,
		stderr:      &errb,
	}, &out, &errb
}

func TestRunMasks(t *testing.T) {
	a, out, _ := fixture(t)
	code := execute(a, []string{"run", "--only", "x", "--", "sh", "-c", "echo $X"})
	if code != 0 {
		t.Fatalf("code = %d", code)
	}
	if got := out.String(); got != "[sealrun:x]\n" {
		t.Fatalf("stdout = %q", got)
	}
	data, err := os.ReadFile(a.auditPath)
	if err != nil {
		t.Fatal(err)
	}
	line := string(data)
	if strings.Contains(line, "testdata-secret-x") {
		t.Fatal("audit line contains the secret value")
	}
	for _, want := range []string{`"cmd":"run"`, `"names":["x"]`, `"exec":"sh"`, `"command":"sh -c echo $X"`, `"exposed":false`, `"exit":0`, `"agent":false`} {
		if !strings.Contains(line, want) {
			t.Errorf("audit line missing %s: %s", want, line)
		}
	}
}

func TestRunExitCodes(t *testing.T) {
	cases := []struct {
		name string
		args []string
		want int
	}{
		{"child status", []string{"run", "--only", "x", "--", "sh", "-c", "exit 7"}, 7},
		{"short", []string{"run", "--only", "short", "--", "true"}, 67},
		{"mask=false short", []string{"run", "--only", "flag", "--", "true"}, 0},
		{"approve unavailable", []string{"run", "--only", "admin", "--", "true"}, 66},
		{"unknown name", []string{"run", "--only", "nope", "--", "true"}, 64},
		{"agent+no-mask", []string{"run", "--agent", "--no-mask", "--only", "x", "--", "true"}, 64},
		{"no command", []string{"run", "--only", "x"}, 64},
		{"not found", []string{"run", "--only", "x", "--", "no-such-binary-xyz"}, 127},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			a, _, _ := fixture(t)
			if got := execute(a, tc.args); got != tc.want {
				t.Errorf("code = %d, want %d", got, tc.want)
			}
		})
	}
}

func TestRunWithoutConfig(t *testing.T) {
	a, _, errb := fixture(t)
	_ = os.Remove(config.ProjectFile)
	// A .git here is the trust boundary, so a .seal in the developer's
	// home is not treated as configuration.
	if err := os.Mkdir(".git", 0o700); err != nil {
		t.Fatal(err)
	}
	if got := execute(a, []string{"run", "--", "true"}); got != 64 {
		t.Fatalf("code = %d", got)
	}
	if !strings.Contains(errb.String(), "no configuration file") {
		t.Errorf("stderr = %q", errb.String())
	}
}

func TestSealFileWithoutConfig(t *testing.T) {
	a, out, _ := fixture(t)
	_ = os.Remove(config.ProjectFile)
	// Stop the .seal walk at this fixture so the developer's home .seal
	// cannot add a key or fail the run.
	if err := os.Mkdir(".git", 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(".seal", []byte("SEAL_TOKEN=testdata-secret-seal\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if code := execute(a, []string{"run", "--", "sh", "-c", "echo $SEAL_TOKEN"}); code != 0 {
		t.Fatalf("code = %d", code)
	}
	if got := out.String(); got != "[sealrun:seal_token]\n" {
		t.Fatalf("stdout = %q", got)
	}
}

func TestSealParseErrorWithoutConfig(t *testing.T) {
	a, _, errb := fixture(t)
	_ = os.Remove(config.ProjectFile)
	if err := os.Mkdir(".git", 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(".seal", []byte("testdata-secret-without-key\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if got := execute(a, []string{"run", "--", "true"}); got != 64 {
		t.Fatalf("code = %d", got)
	}
	msg := errb.String()
	if !strings.Contains(msg, "expected KEY=VALUE") {
		t.Fatalf("stderr = %q", msg)
	}
	if strings.Contains(msg, "no configuration file") {
		t.Fatalf("parse error was replaced: %s", msg)
	}
	if strings.Contains(msg, "testdata-secret") {
		t.Fatalf("stderr leaks a value: %s", msg)
	}
}

func TestList(t *testing.T) {
	a, out, _ := fixture(t)
	if code := execute(a, []string{"list"}); code != 0 {
		t.Fatalf("code = %d", code)
	}
	got := out.String()
	for _, want := range []string{"NAME", "db/password", "MYSQL_PWD", "project"} {
		if !strings.Contains(got, want) {
			t.Errorf("missing %q in:\n%s", want, got)
		}
	}
	if strings.Contains(got, "testdata-secret") {
		t.Error("list leaked a value")
	}
}

func TestDescribe(t *testing.T) {
	a, out, _ := fixture(t)
	_ = execute(a, []string{"run", "--only", "db/password", "--", "true"})
	out.Reset()
	if code := execute(a, []string{"describe", "db/password"}); code != 0 {
		t.Fatalf("code = %d", code)
	}
	got := out.String()
	for _, want := range []string{"length:", "12", "shape:", "mixed", "env:", "MYSQL_PWD", "last used:"} {
		if !strings.Contains(got, want) {
			t.Errorf("missing %q in:\n%s", want, got)
		}
	}
	if strings.Contains(got, "p@ss") || strings.Contains(got, "never") {
		t.Errorf("unexpected output:\n%s", got)
	}
	out.Reset()
	_ = execute(a, []string{"describe", "x"})
	if !strings.Contains(out.String(), "last used: never") {
		t.Errorf("x should be unused:\n%s", out.String())
	}
	if code := execute(a, []string{"describe", "nope"}); code != 64 {
		t.Errorf("unknown: code = %d", code)
	}
}

func TestShape(t *testing.T) {
	cases := map[string]string{
		"":                 "empty",
		"https://x.y/hook": "url",
		"deadBEEF00":       "hex",
		"hunter22x":        "alphanumeric",
		"aGVsbG8gd29ybGQ=": "base64",
		"p@ss word":        "mixed",
		"abc+/x=":          "mixed", // length not a multiple of 4
	}
	for in, want := range cases {
		if got := shape(in); got != want {
			t.Errorf("shape(%q) = %s, want %s", in, got, want)
		}
	}
}

func TestInitAndAdd(t *testing.T) {
	a, out, _ := fixture(t)
	if code := execute(a, []string{"init"}); code != 64 {
		t.Fatalf("init over existing file: code = %d", code)
	}
	_ = os.Remove(config.ProjectFile)

	if code := execute(a, []string{"init"}); code != 0 {
		t.Fatalf("init: code = %d", code)
	}
	if !strings.Contains(out.String(), "0 secret(s)") {
		t.Errorf("init output = %q", out.String())
	}
	cfg, err := config.Load(config.ProjectFile, "")
	if err != nil {
		t.Fatal(err)
	}
	if len(cfg.Backends) != 0 || len(cfg.Secrets()) != 0 {
		t.Errorf("plain init declared something: %+v %+v", cfg.Backends, cfg.Secrets())
	}

	out.Reset()
	code := execute(a, []string{"add", "db/migrate", "--backend", "awssm", "--key", "prod/db-admin", "--field", "password", "--env", "FLYWAY_PASSWORD", "--approve"})
	if code != 0 {
		t.Fatalf("add: code = %d", code)
	}
	cfg, err = config.Load(config.ProjectFile, "")
	if err != nil {
		t.Fatal(err)
	}
	s, ok := cfg.Get("db/migrate")
	if !ok || s.Env != "FLYWAY_PASSWORD" || s.Field != "password" || !s.Approve {
		t.Errorf("added = %+v ok=%v", s, ok)
	}

	if code := execute(a, []string{"add", "db/migrate", "--backend", "awssm", "--key", "k"}); code != 64 {
		t.Errorf("duplicate add: code = %d", code)
	}
	before, _ := os.ReadFile(config.ProjectFile)
	if code := execute(a, []string{"add", "Bad Name", "--backend", "awssm", "--key", "k"}); code != 64 {
		t.Errorf("invalid add: code = %d", code)
	}
	if code := execute(a, []string{"add", "df", "--backend", "dotenv", "--key", "K", "--field", "f"}); code != 64 {
		t.Errorf("dotenv field add: code = %d", code)
	}
	if code := execute(a, []string{"add", "np", "--backend", "awssm.prod", "--key", "k"}); code != 64 {
		t.Errorf("undefined named backend add: code = %d", code)
	}
	after, _ := os.ReadFile(config.ProjectFile)
	if !bytes.Equal(before, after) {
		t.Error("rejected add modified the file")
	}
	if _, err := os.Stat(config.ProjectFile + ".tmp"); err == nil {
		t.Error("temp file left behind")
	}
	if code := execute(a, []string{"add", "x", "--key", "k"}); code != 64 {
		t.Errorf("missing --backend: code = %d", code)
	}
}

func TestInitDotenvFlag(t *testing.T) {
	a, out, errb := fixture(t)
	_ = os.Remove(config.ProjectFile)
	if err := os.MkdirAll("tests", 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join("tests", "secrets.env"), []byte("DB_PASSWORD=testdata-secret-tests-db\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if code := execute(a, []string{"init", "--dotenv", "secrets.env", "--dotenv", "tests/secrets.env"}); code != 0 {
		t.Fatalf("init: code = %d\n%s", code, errb.String())
	}
	if !strings.Contains(out.String(), "5 secret(s)") {
		t.Errorf("init output = %q", out.String())
	}
	data, _ := os.ReadFile(config.ProjectFile)
	if strings.Contains(out.String(), "testdata-secret") || strings.Contains(string(data), "testdata-secret") {
		t.Error("init leaked a value")
	}
	if strings.Contains(string(data), "\n[secrets.") {
		t.Errorf("init wrote a mapping:\n%s", data)
	}
	cfg, err := config.Load(config.ProjectFile, "")
	if err != nil {
		t.Fatal(err)
	}
	if got := cfg.Backends["dotenv.secrets"].Path; got != "secrets.env" {
		t.Errorf("dotenv backend = %+v", cfg.Backends)
	}
	if got := cfg.Backends["dotenv.tests/secrets"].Path; got != filepath.Join("tests", "secrets.env") {
		t.Errorf("tests/secrets path = %q", got)
	}

	// Keys are usable without a mapping; the env var is the key itself.
	out.Reset()
	code := execute(a, []string{"run", "--only", "tests/secrets/db_password", "--", "sh", "-c", "echo $DB_PASSWORD"})
	if code != 0 || out.String() != "[sealrun:tests/secrets/db_password]\n" {
		t.Errorf("run: code = %d stdout = %q", code, out.String())
	}
	// Both declared files provide DB_PASSWORD: a run without --only cannot choose.
	errb.Reset()
	if code := execute(a, []string{"run", "--", "true"}); code != 64 || !strings.Contains(errb.String(), `env "DB_PASSWORD" is provided by both`) {
		t.Errorf("ambiguous env: code = %d stderr = %q", code, errb.String())
	}
}

func TestDiscover(t *testing.T) {
	a, out, errb := fixture(t)
	_ = os.Remove(config.ProjectFile)
	wd, _ := os.Getwd()
	a.projectPath = filepath.Join(wd, config.ProjectFile)
	for file, content := range map[string]string{
		".secret":                "API_TOKEN=testdata-secret-root\n",
		"apps/a/.secret":         "API_TOKEN=testdata-secret-a\nONLY_A=testdata-secret-only-a\n",
		"apps/b/.secret":         "API_TOKEN=testdata-secret-b\n",
		"node_modules/x/.secret": "IGNORED=testdata-secret-ignored\n",
		"apps/a/.env":            "PORT=3000\n",
	} {
		if err := os.MkdirAll(filepath.Dir(file), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(file, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if code := execute(a, []string{"init", "--discover", ".secret"}); code != 0 {
		t.Fatalf("init: code = %d\n%s", code, errb.String())
	}
	if !strings.Contains(out.String(), "4 secret(s)") {
		t.Errorf("init output = %q", out.String())
	}

	out.Reset()
	if code := execute(a, []string{"list"}); code != 0 {
		t.Fatalf("list: code = %d\n%s", code, errb.String())
	}
	got := squash(out.String())
	for _, want := range []string{
		"api_token dotenv:.secret API_TOKEN no yes auto",
		"apps/a/api_token dotenv:apps/a/.secret API_TOKEN no yes auto",
		"apps/a/only_a dotenv:apps/a/.secret ONLY_A",
		"apps/b/api_token dotenv:apps/b/.secret API_TOKEN",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("list missing %q:\n%s", want, got)
		}
	}
	if strings.Contains(got, "ignored") || strings.Contains(got, "port") || strings.Contains(got, "testdata-secret") {
		t.Errorf("list shows too much:\n%s", got)
	}

	const echo = "echo $API_TOKEN $ONLY_A $PORT"
	tests := []struct {
		name string
		dir  string
		args []string
		code int
		want string
	}{
		{"root injects its own file only", ".", []string{"run", "--", "sh", "-c", echo}, 0, "[sealrun:api_token]\n"},
		{"nearest file wins", "apps/a", []string{"run", "--", "sh", "-c", echo}, 0, "[sealrun:apps/a/api_token] [sealrun:apps/a/only_a]\n"},
		{"other directory by name", "apps/a", []string{"run", "--only", "apps/b/api_token", "--", "sh", "-c", echo}, 0, "[sealrun:apps/b/api_token]\n"},
		{"same env twice", ".", []string{"run", "--only", "api_token,apps/b/api_token", "--", "true"}, 64, ""},
		{"describe", "apps/b", []string{"describe", "apps/a/only_a"}, 0, ""},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if err := os.Chdir(filepath.Join(wd, tc.dir)); err != nil {
				t.Fatal(err)
			}
			out.Reset()
			if code := execute(a, tc.args); code != tc.code {
				t.Fatalf("code = %d\n%s", code, errb.String())
			}
			if tc.want != "" && out.String() != tc.want {
				t.Errorf("stdout = %q, want %q", out.String(), tc.want)
			}
			if strings.Contains(out.String()+errb.String(), "testdata-secret") {
				t.Error("a value leaked")
			}
		})
	}
}

func TestDotenvBackendName(t *testing.T) {
	tests := []struct{ in, want string }{
		{".env", ""},
		{"secrets.env", "secrets"},
		{"tests/secrets.env", "tests/secrets"},
		{".env.local", "local"},
		{"config/.env", "config"},
		{"./Prod.Secrets.env", "prod_secrets"},
	}
	for _, tc := range tests {
		t.Run(tc.in, func(t *testing.T) {
			if got := dotenvBackendName(tc.in); got != tc.want {
				t.Errorf("got %q, want %q", got, tc.want)
			}
		})
	}
}

func TestAddWithoutConfig(t *testing.T) {
	a, _, errb := fixture(t)
	_ = os.Remove(config.ProjectFile)
	if code := execute(a, []string{"add", "n", "--backend", "dotenv", "--key", "K"}); code != 64 {
		t.Fatalf("code = %d", code)
	}
	if !strings.Contains(errb.String(), "sealrun init") {
		t.Errorf("stderr = %q", errb.String())
	}
}
