// Command sealrun runs commands with secrets injected as environment
// variables while keeping the secret values out of the caller's view.
package main

import (
	"errors"
	"fmt"
	"io"
	"os"

	"github.com/spf13/cobra"

	"github.com/wlgns5376/sealrun/internal/audit"
	"github.com/wlgns5376/sealrun/internal/backend"
	"github.com/wlgns5376/sealrun/internal/backend/dotenv"
	"github.com/wlgns5376/sealrun/internal/config"
	"github.com/wlgns5376/sealrun/internal/run"
)

var version = "dev"

// childExit carries a child's own exit status through cobra without a
// message.
type childExit int

func (c childExit) Error() string { return fmt.Sprintf("exit %d", int(c)) }

func main() {
	a := &app{
		projectPath: config.ProjectFile,
		globalPath:  config.DefaultGlobalPath(),
		auditPath:   audit.DefaultPath(),
		stdin:       os.Stdin,
		stdout:      os.Stdout,
		stderr:      os.Stderr,
	}
	os.Exit(execute(a, os.Args[1:]))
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
	stdin       io.Reader
	stdout      io.Writer
	stderr      io.Writer
}

func (a *app) loadConfig() (*config.Config, error) {
	cfg, err := config.Load(a.projectPath, a.globalPath)
	if err != nil {
		return nil, &run.Error{Code: run.ExitConfig, Err: err}
	}
	return cfg, nil
}

// backends instantiates the backends the configuration can use. AWS
// backends are added in a later milestone.
func (a *app) backends(cfg *config.Config) map[string]backend.Backend {
	path := config.DefaultDotenvPath
	if cfg.Backends.Dotenv != nil {
		path = cfg.Backends.Dotenv.Path
	}
	return map[string]backend.Backend{
		config.BackendDotenv: dotenv.New(path),
	}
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
	)
	return cmd
}
