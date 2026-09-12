package main

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/wlgns5376/sealrun/internal/audit"
	"github.com/wlgns5376/sealrun/internal/backend"
	"github.com/wlgns5376/sealrun/internal/clip"
	"github.com/wlgns5376/sealrun/internal/run"
)

func newGetCmd(a *app) *cobra.Command {
	var toStdout bool
	cmd := &cobra.Command{
		Use:   "get <name>",
		Short: "Copy a secret to the clipboard for 30 seconds (for humans)",
		Long: `Resolves one secret and copies it to the clipboard. After 30 seconds the
clipboard is emptied if it still holds the value. --stdout prints the
value instead and is recorded in the audit log as an exposure.`,
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			cfg, err := a.loadConfig()
			if err != nil {
				return err
			}
			name := args[0]
			s, ok := cfg.Get(name)
			if !ok {
				return &run.Error{Code: run.ExitConfig, Err: fmt.Errorf("unknown secret %q", name)}
			}
			cwd, _ := os.Getwd()
			ev := audit.Event{Cmd: "get", Names: []string{name}, Exposed: toStdout, CWD: cwd}

			b, ok := a.backends(cfg)[s.Backend]
			if !ok {
				ev.Exit = run.ExitConfig
				a.audit(ev)
				return &run.Error{Code: run.ExitConfig, Err: fmt.Errorf("backend %q is not available", s.Backend)}
			}
			v, err := b.Resolve(cmd.Context(), s.Key, s.Field)
			if err != nil {
				code := run.ExitConfig
				if errors.Is(err, backend.ErrAuth) {
					code = run.ExitAuth
				}
				ev.Exit = code
				a.audit(ev)
				return &run.Error{Code: code, Err: fmt.Errorf("secret %q: %w", name, err)}
			}

			if toStdout {
				a.audit(ev)
				fmt.Fprintln(a.stdout, v)
				return nil
			}
			if err := a.copyToClipboard(cmd.Context(), v); err != nil {
				ev.Exit = run.ExitConfig
				a.audit(ev)
				return &run.Error{Code: run.ExitConfig, Err: err}
			}
			a.audit(ev)
			fmt.Fprintf(a.stderr, "sealrun: %s copied to clipboard; cleared in %s\n", name, a.clipClearAfter)
			return nil
		},
	}
	cmd.Flags().BoolVar(&toStdout, "stdout", false, "print the value to stdout instead of the clipboard (audited as exposed)")
	return cmd
}

// copyToClipboard copies v and schedules the delayed clear.
func (a *app) copyToClipboard(ctx context.Context, v string) error {
	if err := a.copy(ctx, v); err != nil {
		return err
	}
	return a.scheduleClear(v, a.clipClearAfter)
}

// newClipClearCmd is the hidden helper spawned by get. It reads the hash of
// the copied value from stdin, waits, and clears the clipboard if it still
// holds that value.
func newClipClearCmd(a *app) *cobra.Command {
	var after time.Duration
	cmd := &cobra.Command{
		Use:    "clip-clear",
		Hidden: true,
		Args:   cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			line, err := bufio.NewReader(a.stdin).ReadString('\n')
			if err != nil && line == "" {
				return &run.Error{Code: run.ExitConfig, Err: fmt.Errorf("clip-clear: read hash: %w", err)}
			}
			want := strings.TrimSpace(line)
			if len(want) != 64 {
				return &run.Error{Code: run.ExitConfig, Err: errors.New("clip-clear: expected a sha256 hex on stdin")}
			}
			cleared, err := clip.ClearIfMatches(cmd.Context(), want, after)
			if err != nil {
				return &run.Error{Code: run.ExitConfig, Err: err}
			}
			if cleared {
				fmt.Fprintln(a.stderr, "sealrun: clipboard cleared")
			}
			return nil
		},
	}
	cmd.Flags().DurationVar(&after, "after", clip.ClearAfter, "delay before clearing")
	return cmd
}
