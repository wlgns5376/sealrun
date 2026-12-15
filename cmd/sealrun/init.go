package main

import (
	"fmt"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"

	"github.com/spf13/cobra"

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

# [backend.keychain]           # macOS Keychain; key = account name
# service = "sealrun"

# Every key of a file named .seal, in any project directory, is a secret;
# no [secrets] entry is needed. Keep only secrets in these files and keep
# them out of git.
# [backend.dotenv]
# path = ".env"                # one more file, wherever it is
# discover = [".secret"]       # look for this name instead of .seal
`

const initSecrets = `
# [secrets."db/password"]      # explicit mapping: other backends, approve, mask, rename
# backend = "awssm"
# key = "prod/user-api/db"
# field = "password"
# env = "DB_PASSWORD"
# approve = false
# mask = true
`

func newInitCmd(a *app) *cobra.Command {
	var dotenvFiles, discover []string
	cmd := &cobra.Command{
		Use:   "init",
		Short: "Create " + config.ProjectFile + " (keys of the dotenv files it names need no mapping)",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if _, err := os.Stat(a.projectPath); err == nil {
				return &run.Error{Code: run.ExitConfig, Err: fmt.Errorf("%s already exists", a.projectPath)}
			}
			// [backend.dotenv] holds both the default file and discover.
			var def, named strings.Builder
			for _, f := range dotenvFiles {
				if name := dotenvBackendName(f); name != "" {
					fmt.Fprintf(&named, "\n[backend.dotenv.%s]\npath = %s\n", tomlString(name), tomlString(f))
				} else {
					fmt.Fprintf(&def, "path = %s\n", tomlString(f))
				}
			}
			if len(discover) > 0 {
				quoted := make([]string, len(discover))
				for i, n := range discover {
					quoted[i] = tomlString(n)
				}
				fmt.Fprintf(&def, "discover = [%s]\n", strings.Join(quoted, ", "))
			}
			var b strings.Builder
			b.WriteString(initBackends)
			if def.Len() > 0 {
				b.WriteString("\n[backend.dotenv]\n" + def.String())
			}
			b.WriteString(named.String())
			b.WriteString(initSecrets)
			if err := os.WriteFile(a.projectPath, []byte(b.String()), 0o644); err != nil {
				return &run.Error{Code: run.ExitConfig, Err: err}
			}
			cfg, err := config.Load(a.projectPath, "")
			var secrets []config.Secret
			if err == nil {
				secrets, err = cfg.All(cwd())
			}
			if err != nil {
				_ = os.Remove(a.projectPath)
				return &run.Error{Code: run.ExitConfig, Err: err}
			}
			fmt.Fprintf(a.stdout, "created %s (%d secret(s) found in dotenv files)\n", a.projectPath, len(secrets))
			return nil
		},
	}
	cmd.Flags().StringArrayVar(&dotenvFiles, "dotenv", nil, "dotenv file whose keys become secrets (repeatable)")
	cmd.Flags().StringArrayVar(&discover, "discover", nil, "dotenv file name to look for in every project directory instead of .seal (repeatable)")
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
	cmd.Flags().StringVar(&backendName, "backend", "", "backend: awssm, ssm, dotenv, keychain or a named instance such as awssm.prod")
	cmd.Flags().StringVar(&key, "key", "", "key in the backend")
	cmd.Flags().StringVar(&field, "field", "", "JSON field inside the secret (awssm/ssm only)")
	cmd.Flags().StringVar(&env, "env", "", "environment variable name (default: derived from name)")
	cmd.Flags().BoolVar(&approve, "approve", false, "require interactive approval on every use")
	_ = cmd.MarkFlagRequired("backend")
	_ = cmd.MarkFlagRequired("key")
	return cmd
}
