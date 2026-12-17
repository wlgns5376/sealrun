// Command sealrun runs commands with secrets injected as environment
// variables while keeping the secret values out of the caller's view.
package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"time"

	"github.com/spf13/cobra"

	"github.com/wlgns5376/sealrun/internal/approve"
	"github.com/wlgns5376/sealrun/internal/audit"
	"github.com/wlgns5376/sealrun/internal/backend"
	"github.com/wlgns5376/sealrun/internal/backend/awssm"
	"github.com/wlgns5376/sealrun/internal/backend/dotenv"
	"github.com/wlgns5376/sealrun/internal/backend/keychain"
	"github.com/wlgns5376/sealrun/internal/backend/ssm"
	"github.com/wlgns5376/sealrun/internal/clip"
	"github.com/wlgns5376/sealrun/internal/config"
	"github.com/wlgns5376/sealrun/internal/run"
)

var version = "dev"

// childExit carries a child's own exit status through cobra without a
// message.
type childExit int

func (c childExit) Error() string { return fmt.Sprintf("exit %d", int(c)) }

func main() {
	os.Exit(execute(newApp(), os.Args[1:]))
}

// newApp wires the real environment: config paths, audit log, clipboard
// and approval dialog.
func newApp() *app {
	wd, _ := os.Getwd()
	return &app{
		projectPath:    config.FindProject(wd),
		globalPath:     config.DefaultGlobalPath(),
		auditPath:      audit.DefaultPath(),
		settingsPath:   defaultSettingsPath(),
		homeDir:        homeDir(),
		approve:        approve.Default.Ask,
		clipClearAfter: clip.ClearAfter,
		copy:           clip.Copy,
		scheduleClear:  clip.ScheduleClear,
		security:       keychain.Security,
		gitIgnored:     gitIgnored,
		stdin:          os.Stdin,
		stdout:         os.Stdout,
		stderr:         os.Stderr,
	}
}

// execute runs the CLI and returns the process exit code.
func execute(a *app, args []string) int {
	root := newRootCmd(a)
	root.SetArgs(args)
	root.SetOut(a.stdout)
	root.SetErr(a.stderr)
	err := root.Execute()
	if err == nil {
		return 0
	}
	var ce childExit
	if errors.As(err, &ce) {
		return int(ce)
	}
	fmt.Fprintln(a.stderr, "sealrun:", err)
	var re *run.Error
	if errors.As(err, &re) {
		return re.Code
	}
	return run.ExitConfig
}

// app holds the paths and streams every subcommand uses.
type app struct {
	projectPath string
	globalPath  string
	auditPath   string
	// settingsPath is Claude Code's settings.json, checked by doctor for
	// the guard hook.
	settingsPath string
	// homeDir is where install-skill writes (~/.claude, ~/.codex).
	homeDir string
	// approve asks the human for consent; nil means unavailable (exit 66).
	approve func(ctx context.Context, names []string, command string, agent bool) (bool, error)
	// clipClearAfter is the delay before get empties the clipboard and
	// scheduleClear starts the detached process that does it.
	clipClearAfter time.Duration
	copy           func(ctx context.Context, value string) error
	scheduleClear  func(value string, after time.Duration) error
	// security runs the macOS `security` tool for the keychain backend.
	security keychain.Runner
	// gitIgnored reports whether git ignores a dotenv file; ok is false
	// outside a repository. nil skips doctor's check.
	gitIgnored func(ctx context.Context, path string) (ignored, ok bool)
	stdin      io.Reader
	stdout     io.Writer
	stderr     io.Writer
}

func (a *app) loadConfig() (*config.Config, error) {
	cfg, err := a.load()
	if err != nil {
		return nil, &run.Error{Code: run.ExitConfig, Err: err}
	}
	return cfg, nil
}

// load reads the configuration files. Without any file, .seal files in
// the working directory or its parents are enough to go on. A failure
// while reading those files is returned as itself; ErrNotFound is only
// the case where no file and no .seal was found.
func (a *app) load() (*config.Config, error) {
	cfg, err := config.Load(a.projectPath, a.globalPath)
	if !errors.Is(err, config.ErrNotFound) {
		return cfg, err
	}
	cfg = config.Default()
	found, ferr := cfg.All(cwd())
	if ferr != nil {
		return nil, ferr
	}
	if len(found) == 0 {
		return nil, err
	}
	return cfg, nil
}

// backends instantiates the backends the configuration can use. AWS
// clients are created lazily, so listing secrets never loads credentials.
func (a *app) backends(cfg *config.Config) map[string]backend.Backend {
	out := make(map[string]backend.Backend, len(cfg.Backends))
	for id, b := range cfg.Backends {
		switch b.Kind {
		case config.BackendDotenv:
			out[id] = dotenv.New(b.Path)
		case config.BackendAWSSM:
			out[id] = awssm.New(b.Region, b.Profile)
		case config.BackendSSM:
			out[id] = ssm.New(b.Region)
		case config.BackendKeychain:
			out[id] = keychain.NewWithRunner(b.Service, a.security)
		}
	}
	return out
}

// cwd is the directory auto-mapped dotenv files are looked up from.
func cwd() string {
	wd, _ := os.Getwd()
	return wd
}

// find looks up one secret by name, explicit or auto-mapped.
func find(cfg *config.Config, name string) (config.Secret, error) {
	s, ok, err := cfg.Find(name, cwd())
	if err != nil {
		return s, &run.Error{Code: run.ExitConfig, Err: err}
	}
	if !ok {
		return s, &run.Error{Code: run.ExitConfig, Err: fmt.Errorf("unknown secret %q", name)}
	}
	return s, nil
}

func homeDir() string {
	home, err := os.UserHomeDir()
	if err != nil {
		return ""
	}
	return home
}

// defaultSettingsPath returns ~/.claude/settings.json.
func defaultSettingsPath() string {
	if home := homeDir(); home != "" {
		return filepath.Join(home, ".claude", "settings.json")
	}
	return ""
}

func (a *app) audit(e audit.Event) {
	if err := audit.Append(a.auditPath, e); err != nil {
		fmt.Fprintln(a.stderr, "sealrun: warning: audit log:", err)
	}
}

func newRootCmd(a *app) *cobra.Command {
	cmd := &cobra.Command{
		Use:           "sealrun",
		Short:         "Run commands with secrets injected, without exposing the values",
		Version:       version,
		SilenceUsage:  true,
		SilenceErrors: true,
	}
	cmd.AddCommand(
		newRunCmd(a),
		newListCmd(a),
		newDescribeCmd(a),
		newInitCmd(a),
		newAddCmd(a),
		newDoctorCmd(a),
		newGetCmd(a),
		newClipClearCmd(a),
		newInstallSkillCmd(a),
	)
	return cmd
}
