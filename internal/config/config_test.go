package config

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func write(t *testing.T, dir, name, body string) string {
	t.Helper()
	p := filepath.Join(dir, name)
	if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

const projectTOML = `
version = 1

[backend.awssm]
region = "ap-northeast-2"
profile = "login"

[backend.dotenv]

[secrets."db/password"]
backend = "awssm"
key = "prod/user-api/db"
field = "password"

[secrets."db/migrate"]
backend = "awssm"
key = "prod/user-api/db-admin"
field = "password"
env = "FLYWAY_PASSWORD"
approve = true

[secrets."feature/flag"]
backend = "ssm"
key = "/dev/flags/x"
mask = false
`

const globalTOML = `
version = 1

[backend.ssm]
region = "us-east-1"

[backend.awssm]
region = "us-east-1"

[secrets."db/password"]
backend = "dotenv"
key = "SHOULD_BE_SHADOWED"

[secrets."slack/webhook"]
backend = "dotenv"
key = "SLACK_WEBHOOK_URL"
`

func TestLoadMerge(t *testing.T) {
	dir := t.TempDir()
	proj := write(t, dir, ProjectFile, projectTOML)
	glob := write(t, dir, "global.toml", globalTOML)

	cfg, err := Load(proj, glob)
	if err != nil {
		t.Fatal(err)
	}

	// Project backends win; global fills missing sections.
	if got := cfg.Backends["awssm"].Region; got != "ap-northeast-2" {
		t.Errorf("awssm region = %q, want project value", got)
	}
	if got := cfg.Backends["ssm"].Region; got != "us-east-1" {
		t.Errorf("ssm should come from global, got %+v", cfg.Backends["ssm"])
	}
	if want := filepath.Join(dir, DefaultDotenvPath); cfg.Backends["dotenv"].Path != want {
		t.Errorf("dotenv path should default to %q, got %+v", want, cfg.Backends["dotenv"])
	}

	names := []string{}
	for _, s := range cfg.Secrets() {
		names = append(names, s.Name)
	}
	if got := strings.Join(names, ","); got != "db/migrate,db/password,feature/flag,slack/webhook" {
		t.Errorf("names = %s", got)
	}

	tests := []struct {
		name          string
		backend, env  string
		source        string
		approve       bool
		maskSpecified bool
		maskEnabled   bool
	}{
		{"db/password", "awssm", "DB_PASSWORD", "project", false, false, true},
		{"db/migrate", "awssm", "FLYWAY_PASSWORD", "project", true, false, true},
		{"feature/flag", "ssm", "FEATURE_FLAG", "project", false, true, false},
		{"slack/webhook", "dotenv", "SLACK_WEBHOOK", "global", false, false, true},
	}
	for _, tc := range tests {
		s, ok := cfg.Get(tc.name)
		if !ok {
			t.Errorf("%s: missing", tc.name)
			continue
		}
		if s.Backend != tc.backend || s.Env != tc.env || s.Source != tc.source || s.Approve != tc.approve ||
			s.MaskSpecified() != tc.maskSpecified || s.MaskEnabled() != tc.maskEnabled {
			t.Errorf("%s: got %+v", tc.name, s)
		}
	}
	if s, _ := cfg.Get("db/password"); s.Key == "SHOULD_BE_SHADOWED" {
		t.Error("global secret shadowed project secret")
	}
}

func TestLoadNamedBackends(t *testing.T) {
	root := t.TempDir()
	projDir := filepath.Join(root, "proj")
	globDir := filepath.Join(root, "glob")
	for _, d := range []string{projDir, globDir} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	proj := write(t, projDir, ProjectFile, `
version = 1

[backend.awssm]
region = "ap-northeast-2"

[backend.awssm.prod]
profile = "prod"

[backend.dotenv."tests/secrets"]
path = "tests/secrets.env"

[backend.keychain.work]
service = "work-app"

[secrets."db/password"]
backend = "awssm.prod"
key = "prod/db"

[secrets."test/token"]
backend = "dotenv.tests/secrets"
key = "TOKEN"

[secrets."flag"]
backend = "ssm"
key = "/flag"

[secrets."kc/token"]
backend = "keychain"
key = "token"
`)
	glob := write(t, globDir, "config.toml", `
version = 1

[backend.awssm.prod]
profile = "shadowed"

[backend.dotenv.shared]
path = "shared.env"

[secrets."shared/key"]
backend = "dotenv.shared"
key = "KEY"

[secrets."local"]
backend = "dotenv"
key = "LOCAL"
`)
	cfg, err := Load(proj, glob)
	if err != nil {
		t.Fatal(err)
	}
	tests := []struct {
		id   string
		want Backend
	}{
		{"awssm", Backend{Kind: "awssm", Region: "ap-northeast-2"}},
		{"awssm.prod", Backend{Kind: "awssm", Name: "prod", Profile: "prod"}},
		{"dotenv.tests/secrets", Backend{Kind: "dotenv", Name: "tests/secrets", Path: filepath.Join(projDir, "tests", "secrets.env")}},
		{"dotenv.shared", Backend{Kind: "dotenv", Name: "shared", Path: filepath.Join(globDir, "shared.env")}},
		// Undeclared defaults: ssm used by a project secret, dotenv by a
		// global one (so its .env sits next to the global file).
		{"keychain.work", Backend{Kind: "keychain", Name: "work", Service: "work-app"}},
		{"ssm", Backend{Kind: "ssm"}},
		{"keychain", Backend{Kind: "keychain"}},
		{"dotenv", Backend{Kind: "dotenv", Path: filepath.Join(globDir, DefaultDotenvPath)}},
	}
	for _, tc := range tests {
		t.Run(tc.id, func(t *testing.T) {
			got, ok := cfg.Backends[tc.id]
			if !ok || got != tc.want {
				t.Errorf("got %+v ok=%v, want %+v", got, ok, tc.want)
			}
			if ok && got.ID() != tc.id {
				t.Errorf("ID() = %q", got.ID())
			}
		})
	}
	if len(cfg.Backends) != len(tests) {
		t.Errorf("backends = %+v", cfg.Backends)
	}
}

func TestLoadBackendErrors(t *testing.T) {
	tests := []struct {
		name string
		toml string
		want string
	}{
		{"undefined named", `version=1
[secrets.a]
backend="awssm.prod"
key="k"`, `backend "awssm.prod" is not defined`},
		{"reserved name", `version=1
[backend.awssm.region]
profile="x"`, `"region" is a setting of [backend.awssm]`},
		{"invalid name", `version=1
[backend.dotenv."Bad Name"]
path="x"`, "invalid backend name"},
		{"named dotenv without path", `version=1
[backend.dotenv.x]`, "[backend.dotenv.x]: path is required"},
		{"non-string setting", `version=1
[backend.ssm.x]
region=1`, "[backend.ssm.x] region: want a string"},
		{"discover not a list", `version=1
[backend.dotenv]
discover=".secret"`, "discover: want a list of file names"},
		{"discover with a path", `version=1
[backend.dotenv]
discover=["apps/.secret"]`, "is not a file name"},
		{"discover on a named instance", `version=1
[backend.dotenv.x]
path="x.env"
discover=[".secret"]`, "discover belongs in [backend.dotenv]"},
		{"unknown kind in secret", `version=1
[secrets.a]
backend="vault.x"
key="k"`, `unknown backend "vault.x"`},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			p := write(t, t.TempDir(), ProjectFile, tc.toml)
			_, err := Load(p, "")
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Errorf("want error containing %q, got %v", tc.want, err)
			}
		})
	}
}

func TestFindProject(t *testing.T) {
	root := t.TempDir()
	deep := filepath.Join(root, "a", "b")
	if err := os.MkdirAll(deep, 0o700); err != nil {
		t.Fatal(err)
	}
	if got := FindProject(deep); got != ProjectFile {
		t.Errorf("no file: got %q", got)
	}
	want := write(t, root, ProjectFile, "version = 1\n")
	tests := []struct{ dir, want string }{
		{root, want},
		{deep, want},
	}
	for _, tc := range tests {
		t.Run(tc.dir, func(t *testing.T) {
			if got := FindProject(tc.dir); got != tc.want {
				t.Errorf("got %q, want %q", got, tc.want)
			}
		})
	}
	nearer := write(t, filepath.Join(root, "a"), ProjectFile, "version = 1\n")
	if got := FindProject(deep); got != nearer {
		t.Errorf("nearest: got %q, want %q", got, nearer)
	}
}

func TestLoadOnlyGlobal(t *testing.T) {
	dir := t.TempDir()
	glob := write(t, dir, "global.toml", globalTOML)
	cfg, err := Load(filepath.Join(dir, "missing.toml"), glob)
	if err != nil {
		t.Fatal(err)
	}
	if len(cfg.Secrets()) != 2 {
		t.Errorf("want 2 secrets, got %d", len(cfg.Secrets()))
	}
}

func TestLoadNotFound(t *testing.T) {
	dir := t.TempDir()
	_, err := Load(filepath.Join(dir, "a"), filepath.Join(dir, "b"))
	if !errors.Is(err, ErrNotFound) {
		t.Errorf("want ErrNotFound, got %v", err)
	}
	if _, err := Load("", ""); !errors.Is(err, ErrNotFound) {
		t.Errorf("empty paths: want ErrNotFound, got %v", err)
	}
}

func TestLoadErrors(t *testing.T) {
	tests := []struct {
		name string
		toml string
		want string
	}{
		{"bad toml", `version = `, "toml"},
		{"bad version", `version = 2`, "unsupported version 2"},
		{"missing version", `[secrets.a]
backend="dotenv"
key="A"`, "unsupported version 0"},
		{"bad name", `version=1
[secrets."Bad Name"]
backend="dotenv"
key="A"`, "invalid name"},
		{"no backend", `version=1
[secrets.a]
key="A"`, "backend is required"},
		{"unknown backend", `version=1
[secrets.a]
backend="vault"
key="A"`, `unknown backend "vault"`},
		{"no key", `version=1
[secrets.a]
backend="dotenv"`, "key is required"},
		{"dotenv field", `version=1
[secrets.a]
backend="dotenv"
key="A"
field="x"`, "not supported by the dotenv backend"},
		{"keychain field", `version=1
[secrets.a]
backend="keychain"
key="A"
field="x"`, "not supported by the keychain backend"},
		{"bad env", `version=1
[secrets.a]
backend="dotenv"
key="A"
env="1abc"`, `invalid env name "1abc"`},
		{"dup env", `version=1
[secrets."a/b"]
backend="dotenv"
key="A"
[secrets."a-b"]
backend="dotenv"
key="B"`, "used by both"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			p := write(t, dir, ProjectFile, tc.toml)
			_, err := Load(p, "")
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Errorf("want error containing %q, got %v", tc.want, err)
			}
		})
	}
}

func TestEnvName(t *testing.T) {
	tests := map[string]string{
		"db/password":   "DB_PASSWORD",
		"slack-webhook": "SLACK_WEBHOOK",
		"a/b-c/d_e":     "A_B_C_D_E",
		"x":             "X",
	}
	for in, want := range tests {
		if got := EnvName(in); got != want {
			t.Errorf("EnvName(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestDefaultGlobalPath(t *testing.T) {
	t.Setenv("XDG_CONFIG_HOME", "/tmp/xdg")
	if got := DefaultGlobalPath(); got != "/tmp/xdg/sealrun/config.toml" {
		t.Errorf("got %q", got)
	}
	t.Setenv("XDG_CONFIG_HOME", "")
	if got := DefaultGlobalPath(); !strings.HasSuffix(got, "/.config/sealrun/config.toml") {
		t.Errorf("got %q", got)
	}
}
