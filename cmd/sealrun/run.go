package main

import (
	"os"
	"strings"

	"github.com/spf13/cobra"

	"github.com/wlgns5376/sealrun/internal/audit"
	"github.com/wlgns5376/sealrun/internal/run"
)

func newRunCmd(a *app) *cobra.Command {
	var (
		only    []string
		envFile string
		agent   bool
		noMask  bool
	)
	cmd := &cobra.Command{
		Use:   "run [flags] -- command [args...]",
		Short: "Run a command with secrets injected into its environment",
		Long: `Resolves the configured secrets, injects them as environment variables
and executes the command directly (no shell). The command's stdout and
stderr are masked: every secret value, its base64 form and its URL-escaped
form are replaced with [sealrun:<name>].

Exit codes: the child's status is passed through. 64 configuration error,
65 backend authentication, 66 approval denied, 67 value too short to mask
(set mask = false), 127 command not found.`,
		Args: cobra.MinimumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			cfg, err := a.loadConfig()
			if err != nil {
				return err
			}
			cwd, _ := os.Getwd()
			var ask func([]string, bool) (bool, error)
			if a.approve != nil {
				ask = func(names []string, agent bool) (bool, error) {
					return a.approve(cmd.Context(), names, strings.Join(args, " "), agent)
				}
			}
			res, err := run.Run(cmd.Context(), run.Options{
				Config:   cfg,
				Backends: a.backends(cfg),
				Only:     only,
				EnvFile:  envFile,
				Agent:    agent,
				NoMask:   noMask,
				Approve:  ask,
				Args:     args,
				Stdin:    a.stdin,
				Stdout:   a.stdout,
				Stderr:   a.stderr,
			})
			code := res.Exit
			var re *run.Error
			if err != nil {
				re, _ = err.(*run.Error)
				if re != nil {
					code = re.Code
				}
			}
			a.audit(audit.Event{
				Cmd:      "run",
				Names:    res.Names,
				Exec:     args[0],
				Command:  res.Command,
				Agent:    agent,
				Approved: res.Approved,
				Exposed:  res.Exposed,
				Exit:     code,
				CWD:      cwd,
			})
			if err != nil {
				return err
			}
			if code != 0 {
				return childExit(code)
			}
			return nil
		},
	}
	cmd.Flags().StringSliceVar(&only, "only", nil, "inject only these logical names (comma-separated)")
	cmd.Flags().StringVar(&envFile, "env-file", "", "file with KEY=sealrun://name lines to inject; other lines pass through")
	cmd.Flags().BoolVar(&agent, "agent", false, "mark the run as requested by an AI agent (masking forced, audited)")
	cmd.Flags().BoolVar(&noMask, "no-mask", false, "disable output masking (not allowed with --agent)")
	return cmd
}
