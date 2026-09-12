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
	if got := cfg.Backends.AWSSM.Region; got != "ap-northeast-2" {
		t.Errorf("awssm region = %q, want project value", got)
	}
	if cfg.Backends.SSM == nil || cfg.Backends.SSM.Region != "us-east-1" {
		t.Errorf("ssm should come from global, got %+v", cfg.Backends.SSM)
	}
	if cfg.Backends.Dotenv == nil || cfg.Backends.Dotenv.Path != DefaultDotenvPath {
		t.Errorf("dotenv path should default to %q, got %+v", DefaultDotenvPath, cfg.Backends.Dotenv)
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
