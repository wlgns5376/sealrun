package main

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"

	"github.com/spf13/cobra"

	"github.com/wlgns5376/sealrun/internal/backend/dotenv"
	"github.com/wlgns5376/sealrun/internal/config"
	"github.com/wlgns5376/sealrun/internal/run"
)

const initTemplate = `version = 1

# [backend.awssm]
# region = "ap-northeast-2"
# profile = "login"

# [backend.ssm]
# region = "ap-northeast-2"

[backend.dotenv]
path = %s

# [secrets."db/password"]
# backend = "awssm"
# key = "prod/user-api/db"
# field = "password"
# env = "DB_PASSWORD"
# approve = false
# mask = true
`

func newInitCmd(a *app) *cobra.Command {
	return &cobra.Command{
		Use:   "init",
		Short: "Create " + config.ProjectFile + " (keys of an existing dotenv file are mapped automatically)",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if _, err := os.Stat(a.projectPath); err == nil {
				return &run.Error{Code: run.ExitConfig, Err: fmt.Errorf("%s already exists", a.projectPath)}
			}
			dotenvPath := filepath.Join(filepath.Dir(a.projectPath), config.DefaultDotenvPath)
			var b strings.Builder
			fmt.Fprintf(&b, initTemplate, tomlString(config.DefaultDotenvPath))

			keys, err := dotenvKeys(dotenvPath)
			if err != nil {
				return &run.Error{Code: run.ExitConfig, Err: err}
			}
			for _, k := range keys {
				b.WriteString(secretSnippet(strings.ToLower(k), config.BackendDotenv, k, "", k, false))
			}
			if err := os.WriteFile(a.projectPath, []byte(b.String()), 0o644); err != nil {
				return &run.Error{Code: run.ExitConfig, Err: err}
			}
			if _, err := config.Load(a.projectPath, ""); err != nil {
				_ = os.Remove(a.projectPath)
				return &run.Error{Code: run.ExitConfig, Err: err}
			}
			fmt.Fprintf(a.stdout, "created %s (%d dotenv mapping(s))\n", a.projectPath, len(keys))
			return nil
		},
	}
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
	cmd.Flags().StringVar(&backendName, "backend", "", "backend: awssm, ssm or dotenv")
	cmd.Flags().StringVar(&key, "key", "", "key in the backend")
	cmd.Flags().StringVar(&field, "field", "", "JSON field inside the secret (awssm/ssm only)")
	cmd.Flags().StringVar(&env, "env", "", "environment variable name (default: derived from name)")
	cmd.Flags().BoolVar(&approve, "approve", false, "require interactive approval on every use")
	_ = cmd.MarkFlagRequired("backend")
	_ = cmd.MarkFlagRequired("key")
	return cmd
}
