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
	if got := execute(a, []string{"run", "--", "true"}); got != 64 {
		t.Fatalf("code = %d", got)
	}
	if !strings.Contains(errb.String(), "no configuration file") {
		t.Errorf("stderr = %q", errb.String())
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
	_ = os.Rename("secrets.env", config.DefaultDotenvPath)

	if code := execute(a, []string{"init"}); code != 0 {
		t.Fatalf("init: code = %d", code)
	}
	if !strings.Contains(out.String(), "4 dotenv mapping") {
		t.Errorf("init output = %q", out.String())
	}
	cfg, err := config.Load(config.ProjectFile, "")
	if err != nil {
		t.Fatal(err)
	}
	s, ok := cfg.Get("db_password")
	if !ok || s.Env != "DB_PASSWORD" || s.Backend != config.BackendDotenv || s.Key != "DB_PASSWORD" {
		t.Errorf("mapping = %+v ok=%v", s, ok)
	}
	if got := cfg.Backends["dotenv"].Path; got != config.DefaultDotenvPath {
		t.Errorf("dotenv backend = %+v", cfg.Backends["dotenv"])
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
	s, ok = cfg.Get("db/migrate")
	if !ok || s.Env != "FLYWAY_PASSWORD" || s.Field != "password" || !s.Approve {
		t.Errorf("added = %+v ok=%v", s, ok)
	}
	if _, ok := cfg.Get("db_password"); !ok {
		t.Error("existing mappings were lost")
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
	a, out, _ := fixture(t)
	_ = os.Remove(config.ProjectFile)
	if code := execute(a, []string{"init", "--dotenv", "secrets.env"}); code != 0 {
		t.Fatalf("init: code = %d", code)
	}
	if !strings.Contains(out.String(), "4 dotenv mapping") {
		t.Errorf("init output = %q", out.String())
	}
	if strings.Contains(out.String(), "testdata-secret") {
		t.Error("init leaked a value")
	}
	cfg, err := config.Load(config.ProjectFile, "")
	if err != nil {
		t.Fatal(err)
	}
	if got := cfg.Backends["dotenv.secrets"].Path; got != "secrets.env" {
		t.Errorf("dotenv backend = %+v", cfg.Backends)
	}
	if s, ok := cfg.Get("db_password"); !ok || s.Key != "DB_PASSWORD" || s.Backend != "dotenv.secrets" {
		t.Errorf("mapping = %+v ok=%v", s, ok)
	}
	data, _ := os.ReadFile(config.ProjectFile)
	if strings.Contains(string(data), "testdata-secret") {
		t.Error("config file contains a value")
	}
}

func TestInitSeveralDotenvFiles(t *testing.T) {
	a, out, errb := fixture(t)
	_ = os.Remove(config.ProjectFile)
	if err := os.MkdirAll("tests", 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join("tests", "secrets.env"), []byte("DB_PASSWORD=testdata-secret-tests-db\nAPI_TOKEN=testdata-secret-token\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if code := execute(a, []string{"init", "--dotenv", "secrets.env", "--dotenv", "tests/secrets.env"}); code != 0 {
		t.Fatalf("init: code = %d\n%s", code, errb.String())
	}
	if !strings.Contains(out.String(), "6 dotenv mapping") {
		t.Errorf("init output = %q", out.String())
	}
	cfg, err := config.Load(config.ProjectFile, "")
	if err != nil {
		t.Fatal(err)
	}
	tests := []struct {
		name, backend, key, env string
	}{
		{"x", "dotenv.secrets", "X", "X"},
		{"secrets/db_password", "dotenv.secrets", "DB_PASSWORD", "SECRETS_DB_PASSWORD"},
		{"tests/secrets/db_password", "dotenv.tests/secrets", "DB_PASSWORD", "TESTS_SECRETS_DB_PASSWORD"},
		{"api_token", "dotenv.tests/secrets", "API_TOKEN", "API_TOKEN"},
	}
	for _, tc := range tests {
		s, ok := cfg.Get(tc.name)
		if !ok || s.Backend != tc.backend || s.Key != tc.key || s.Env != tc.env {
			t.Errorf("%s: got %+v ok=%v", tc.name, s, ok)
		}
	}
	if got := cfg.Backends["dotenv.tests/secrets"].Path; got != filepath.Join("tests", "secrets.env") {
		t.Errorf("tests/secrets path = %q", got)
	}

	out.Reset()
	code := execute(a, []string{"run", "--only", "tests/secrets/db_password", "--", "sh", "-c", "echo $TESTS_SECRETS_DB_PASSWORD"})
	if code != 0 || out.String() != "[sealrun:tests/secrets/db_password]\n" {
		t.Errorf("run: code = %d stdout = %q", code, out.String())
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
