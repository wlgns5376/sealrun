package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// tree writes files (path → content) under a fresh directory and returns
// it with symlinks resolved, so it compares equal to a working directory.
func tree(t *testing.T, files map[string]string) string {
	t.Helper()
	root, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	for name, content := range files {
		p := filepath.Join(root, name)
		if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return root
}

func names(ss []Secret) string {
	var out []string
	for _, s := range ss {
		out = append(out, s.Name+"="+s.Env)
	}
	return strings.Join(out, " ")
}

func TestAutoDeclared(t *testing.T) {
	root := tree(t, map[string]string{
		ProjectFile: `version = 1

[backend.dotenv]
path = "main.env"

[backend.dotenv.ci]
path = "ci.env"

[secrets."db/password"]
backend = "dotenv"
key = "DB_PASSWORD"
env = "MYSQL_PWD"

[secrets."ci/token"]
backend = "awssm"
key = "prod/ci"
`,
		"main.env": "DB_PASSWORD=testdata-secret-db\nAPI_KEY=testdata-secret-api\nbad-key=testdata-secret-bad\n",
		"ci.env":   "TOKEN=testdata-secret-ci\nDEPLOY_KEY=testdata-secret-deploy\n",
	})
	cfg, err := Load(filepath.Join(root, ProjectFile), "")
	if err != nil {
		t.Fatal(err)
	}
	all, err := cfg.All(root)
	if err != nil {
		t.Fatal(err)
	}
	// DB_PASSWORD is mapped explicitly, ci/token is taken by an explicit
	// name, bad-key is not an environment variable name.
	if got, want := names(all), "api_key=API_KEY ci/deploy_key=DEPLOY_KEY ci/token=CI_TOKEN db/password=MYSQL_PWD"; got != want {
		t.Errorf("All = %s\nwant  %s", got, want)
	}
	def, err := cfg.Defaults(root)
	if err != nil || names(def) != names(all) {
		t.Errorf("Defaults = %s, %v", names(def), err)
	}
	s, ok, err := cfg.Find("ci/deploy_key", root)
	if err != nil || !ok || s.Backend != "dotenv.ci" || s.Key != "DEPLOY_KEY" || s.Source != SourceAuto || s.File != filepath.Join(root, "ci.env") {
		t.Errorf("Find = %+v ok=%v err=%v", s, ok, err)
	}
	if _, ok, _ := cfg.Find("nope", root); ok {
		t.Error("Find found an unknown name")
	}
}

func TestAutoUndeclaredDefault(t *testing.T) {
	root := tree(t, map[string]string{
		ProjectFile: "version = 1\n\n[secrets.a]\nbackend = \"dotenv\"\nkey = \"A\"\n",
		".env":      "A=testdata-secret-a\nPORT=3000\n",
	})
	cfg, err := Load(filepath.Join(root, ProjectFile), "")
	if err != nil {
		t.Fatal(err)
	}
	all, err := cfg.All(root)
	if err != nil || names(all) != "a=A" {
		t.Errorf("All = %s, %v; a file nobody declared must not be auto-mapped", names(all), err)
	}
}

func TestAutoDiscover(t *testing.T) {
	root := tree(t, map[string]string{
		ProjectFile:              "version = 1\n\n[backend.dotenv]\ndiscover = [\".secret\"]\n",
		".secret":                "TOKEN=testdata-secret-root\nROOT_ONLY=testdata-secret-ro\n",
		"apps/API/.secret":       "TOKEN=testdata-secret-api\n",
		"apps/web/.secret":       "TOKEN=testdata-secret-web\n",
		"apps/web/.env":          "PORT=3000\n",
		".git/.secret":           "HIDDEN=testdata-secret-hidden\n",
		"node_modules/p/.secret": "DEP=testdata-secret-dep\n",
		"apps/API/src/keep":      "",
	})
	cfg, err := Load(filepath.Join(root, ProjectFile), "")
	if err != nil {
		t.Fatal(err)
	}
	tests := []struct {
		name string
		cwd  string
		want string
	}{
		{"root", ".", "root_only=ROOT_ONLY token=TOKEN"},
		{"nearest wins", "apps/API", "apps/api/token=TOKEN root_only=ROOT_ONLY"},
		{"deeper directory", "apps/API/src", "apps/api/token=TOKEN root_only=ROOT_ONLY"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, err := cfg.Defaults(filepath.Join(root, tc.cwd))
			if err != nil || names(got) != tc.want {
				t.Errorf("Defaults = %s, %v\nwant       %s", names(got), err, tc.want)
			}
		})
	}
	all, err := cfg.All(filepath.Join(root, "apps", "web"))
	if err != nil {
		t.Fatal(err)
	}
	if got, want := names(all), "apps/api/token=TOKEN apps/web/token=TOKEN root_only=ROOT_ONLY token=TOKEN"; got != want {
		t.Errorf("All = %s\nwant  %s", got, want)
	}
	s, ok, err := cfg.Find("apps/web/token", root)
	if err != nil || !ok || s.Backend != "dotenv:apps/web/.secret" || s.File != filepath.Join(root, "apps", "web", ".secret") {
		t.Errorf("Find = %+v ok=%v err=%v", s, ok, err)
	}
}

func TestAutoDefaultName(t *testing.T) {
	files := map[string]string{
		".seal":          "TOKEN=testdata-secret-root\n",
		"apps/api/.seal": "TOKEN=testdata-secret-api\nAPI_KEY=testdata-secret-key\n",
		"apps/web/.seal": "WEB=testdata-secret-web\n",
		".secret":        "OTHER=testdata-secret-other\n",
	}
	tests := []struct {
		name     string
		config   string // empty: no configuration file at all
		defaults string // from apps/api
		all      string
	}{
		{"project file without discover", "version = 1\n",
			"apps/api/api_key=API_KEY apps/api/token=TOKEN",
			"apps/api/api_key=API_KEY apps/api/token=TOKEN apps/web/web=WEB token=TOKEN"},
		{"discover replaces the default name", "version = 1\n\n[backend.dotenv]\ndiscover = [\".secret\"]\n",
			"other=OTHER", "other=OTHER"},
		{"empty discover turns it off", "version = 1\n\n[backend.dotenv]\ndiscover = []\n", "", ""},
		// Parents only, no prefix, the nearest file wins; apps/web is
		// never reached because nothing is walked.
		{"no file", "", "api_key=API_KEY token=TOKEN", "api_key=API_KEY token=TOKEN"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			root := tree(t, files)
			cfg := Default()
			if tc.config != "" {
				p := filepath.Join(root, ProjectFile)
				if err := os.WriteFile(p, []byte(tc.config), 0o600); err != nil {
					t.Fatal(err)
				}
				var err error
				if cfg, err = Load(p, ""); err != nil {
					t.Fatal(err)
				}
			}
			cwd := filepath.Join(root, "apps", "api")
			def, err := cfg.Defaults(cwd)
			if err != nil || names(def) != tc.defaults {
				t.Errorf("Defaults = %s, %v\nwant       %s", names(def), err, tc.defaults)
			}
			all, err := cfg.All(cwd)
			if err != nil || names(all) != tc.all {
				t.Errorf("All = %s, %v\nwant  %s", names(all), err, tc.all)
			}
			if tc.config == "" {
				s, ok, err := cfg.Find("token", cwd)
				if err != nil || !ok || s.File != filepath.Join(cwd, ".seal") {
					t.Errorf("Find = %+v ok=%v err=%v", s, ok, err)
				}
			}
		})
	}
}

func TestAutoErrors(t *testing.T) {
	tests := []struct {
		name  string
		files map[string]string
		want  string
	}{
		{"two names in one directory", map[string]string{
			ProjectFile: "version = 1\n\n[backend.dotenv]\ndiscover = [\".secret\", \".secrets\"]\n",
			".secret":   "TOKEN=testdata-secret-1\n",
			".secrets":  "TOKEN=testdata-secret-2\n",
		}, `secret "token" is defined by both`},
		{"two declared files, one env", map[string]string{
			ProjectFile: "version = 1\n\n[backend.dotenv.a]\npath = \"a.env\"\n\n[backend.dotenv.b]\npath = \"b.env\"\n",
			"a.env":     "TOKEN=testdata-secret-1\n",
			"b.env":     "TOKEN=testdata-secret-2\n",
		}, `env "TOKEN" is provided by both "a/token" and "b/token"`},
		{"broken file", map[string]string{
			ProjectFile: "version = 1\n\n[backend.dotenv]\npath = \"x.env\"\n",
			"x.env":     "testdata-secret-without-key\n",
		}, "line 1: expected KEY=VALUE"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			root := tree(t, tc.files)
			cfg, err := Load(filepath.Join(root, ProjectFile), "")
			if err != nil {
				t.Fatal(err)
			}
			_, err = cfg.Defaults(root)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("err = %v, want it to contain %q", err, tc.want)
			}
			if strings.Contains(err.Error(), "testdata-secret") {
				t.Fatalf("error leaks a value: %v", err)
			}
		})
	}
}
