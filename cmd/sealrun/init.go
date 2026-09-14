package main

import (
	"errors"
	"fmt"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"github.com/spf13/cobra"

	"github.com/wlgns5376/sealrun/internal/backend/dotenv"
	"github.com/wlgns5376/sealrun/internal/config"
	"github.com/wlgns5376/sealrun/internal/run"
)

const initBackends = `version = 1

# [backend.awssm]
# region = "ap-northeast-2"
# profile = "login"

# [backend.awssm.prod]         # named instance: backend = "awssm.prod"
# profile = "prod"

# [backend.ssm]
# region = "ap-northeast-2"
`

const initSecrets = `
# [secrets."db/password"]
# backend = "awssm"
# key = "prod/user-api/db"
# field = "password"
# env = "DB_PASSWORD"
# approve = false
# mask = true
`

func newInitCmd(a *app) *cobra.Command {
	var dotenvFiles []string
	cmd := &cobra.Command{
		Use:   "init",
		Short: "Create " + config.ProjectFile + " (keys of existing dotenv files are mapped automatically)",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if _, err := os.Stat(a.projectPath); err == nil {
				return &run.Error{Code: run.ExitConfig, Err: fmt.Errorf("%s already exists", a.projectPath)}
			}
			type mapped struct {
				id, prefix string
				keys       []string
			}
			var files []mapped
			seen := map[string]int{} // lower-cased key → number of files holding it
			var b strings.Builder
			b.WriteString(initBackends)
			for _, f := range dotenvFiles {
				name := dotenvBackendName(f)
				m := mapped{id: config.BackendDotenv, prefix: config.BackendDotenv}
				table := "[backend.dotenv]"
				if name != "" {
					m.id, m.prefix = config.BackendDotenv+"."+name, name
					table = "[backend.dotenv." + tomlString(name) + "]"
				}
				fmt.Fprintf(&b, "\n%s\npath = %s\n", table, tomlString(f))
				keys, err := dotenvKeys(filepath.Join(filepath.Dir(a.projectPath), f))
				if err != nil {
					return &run.Error{Code: run.ExitConfig, Err: err}
				}
				m.keys = keys
				files = append(files, m)
				for _, k := range keys {
					seen[strings.ToLower(k)]++
				}
			}
			b.WriteString(initSecrets)
			n := 0
			for _, m := range files {
				for _, k := range m.keys {
					name, env := strings.ToLower(k), k
					if seen[name] > 1 {
						// The same key in several files: prefix the name with
						// the backend and derive a distinct env var from it.
						name, env = m.prefix+"/"+name, ""
					}
					b.WriteString(secretSnippet(name, m.id, k, "", env, false))
					n++
				}
			}
			if err := os.WriteFile(a.projectPath, []byte(b.String()), 0o644); err != nil {
				return &run.Error{Code: run.ExitConfig, Err: err}
			}
			if _, err := config.Load(a.projectPath, ""); err != nil {
				_ = os.Remove(a.projectPath)
				return &run.Error{Code: run.ExitConfig, Err: err}
			}
			fmt.Fprintf(a.stdout, "created %s (%d dotenv mapping(s))\n", a.projectPath, n)
			return nil
		},
	}
	cmd.Flags().StringArrayVar(&dotenvFiles, "dotenv", []string{config.DefaultDotenvPath}, "dotenv file to declare as a backend and map keys from (repeatable)")
	return cmd
}

var invalidNameChars = regexp.MustCompile(`[^a-z0-9_-]`)

// dotenvBackendName derives a backend instance name from a dotenv path:
// ".env" → "" (default instance), "secrets.env" → "secrets",
// "tests/secrets.env" → "tests/secrets", ".env.local" → "local",
// "config/.env" → "config".
func dotenvBackendName(file string) string {
	dir, base := path.Split(filepath.ToSlash(filepath.Clean(file)))
	switch {
	case base == ".env":
		base = ""
	case strings.HasPrefix(base, ".env."):
		base = strings.TrimPrefix(base, ".env.")
	default:
		base = strings.TrimSuffix(base, ".env")
	}
	var segs []string
	for _, s := range strings.Split(dir+base, "/") {
		if s = invalidNameChars.ReplaceAllString(strings.ToLower(s), "_"); s != "" {
			segs = append(segs, s)
		}
	}
	return strings.Join(segs, "/")
}

// dotenvKeys returns the sorted keys of path, or nil when it is absent.
func dotenvKeys(path string) ([]string, error) {
	f, err := os.Open(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	defer f.Close()
	vars, err := dotenv.Parse(f)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	keys := make([]string, 0, len(vars))
	for k := range vars {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys, nil
}

func tomlString(s string) string { return strconv.Quote(s) }

// secretSnippet renders one [secrets."name"] table.
func secretSnippet(name, backend, key, field, env string, approve bool) string {
	var b strings.Builder
	fmt.Fprintf(&b, "\n[secrets.%s]\n", tomlString(name))
	fmt.Fprintf(&b, "backend = %s\n", tomlString(backend))
	fmt.Fprintf(&b, "key = %s\n", tomlString(key))
	if field != "" {
		fmt.Fprintf(&b, "field = %s\n", tomlString(field))
	}
	if env != "" && env != config.EnvName(name) {
		fmt.Fprintf(&b, "env = %s\n", tomlString(env))
	}
	if approve {
		b.WriteString("approve = true\n")
	}
	return b.String()
}

func newAddCmd(a *app) *cobra.Command {
	var (
		backendName, key, field, env string
		approve                      bool
	)
	cmd := &cobra.Command{
		Use:   "add <name>",
		Short: "Add a secret mapping to " + config.ProjectFile + " (the value itself is never written)",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			name := args[0]
			orig, err := os.ReadFile(a.projectPath)
			if err != nil {
				return &run.Error{Code: run.ExitConfig, Err: fmt.Errorf("%s: %w (run `sealrun init` first)", a.projectPath, err)}
			}
			cfg, err := config.Load(a.projectPath, "")
			if err != nil {
				return &run.Error{Code: run.ExitConfig, Err: err}
			}
			if _, exists := cfg.Get(name); exists {
				return &run.Error{Code: run.ExitConfig, Err: fmt.Errorf("secret %q already exists in %s", name, a.projectPath)}
			}
			next := append(append([]byte{}, orig...), secretSnippet(name, backendName, key, field, env, approve)...)
			tmp := a.projectPath + ".tmp"
			if err := os.WriteFile(tmp, next, 0o644); err != nil {
				return &run.Error{Code: run.ExitConfig, Err: err}
			}
			defer os.Remove(tmp)
			if _, err := config.Load(tmp, ""); err != nil {
				return &run.Error{Code: run.ExitConfig, Err: fmt.Errorf("invalid mapping: %w", err)}
			}
			if err := os.Rename(tmp, a.projectPath); err != nil {
				return &run.Error{Code: run.ExitConfig, Err: err}
			}
			fmt.Fprintf(a.stdout, "added %s to %s\n", name, a.projectPath)
			return nil
		},
	}
	cmd.Flags().StringVar(&backendName, "backend", "", "backend: awssm, ssm, dotenv or a named instance such as awssm.prod")
	cmd.Flags().StringVar(&key, "key", "", "key in the backend")
	cmd.Flags().StringVar(&field, "field", "", "JSON field inside the secret (awssm/ssm only)")
	cmd.Flags().StringVar(&env, "env", "", "environment variable name (default: derived from name)")
	cmd.Flags().BoolVar(&approve, "approve", false, "require interactive approval on every use")
	_ = cmd.MarkFlagRequired("backend")
	_ = cmd.MarkFlagRequired("key")
	return cmd
}
