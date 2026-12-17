package main

import (
	"fmt"
	"regexp"
	"text/tabwriter"
	"time"

	"github.com/spf13/cobra"

	"github.com/wlgns5376/sealrun/internal/audit"
	"github.com/wlgns5376/sealrun/internal/run"
)

func newListCmd(a *app) *cobra.Command {
	return &cobra.Command{
		Use:   "list",
		Short: "List configured secrets (names only, never values)",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			cfg, err := a.loadConfig()
			if err != nil {
				return err
			}
			w := tabwriter.NewWriter(a.stdout, 2, 8, 2, ' ', 0)
			fmt.Fprintln(w, "NAME\tBACKEND\tENV\tAPPROVE\tMASK\tSOURCE")
			secrets, err := cfg.All(cwd())
			if err != nil {
				return &run.Error{Code: run.ExitConfig, Err: err}
			}
			for _, s := range secrets {
				fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\t%s\n",
					s.Name, s.Backend, s.Env, yesNo(s.Approve), yesNo(s.MaskEnabled()), s.Source)
			}
			return w.Flush()
		},
	}
}

func yesNo(b bool) string {
	if b {
		return "yes"
	}
	return "no"
}

var (
	urlRe    = regexp.MustCompile(`^[a-zA-Z][a-zA-Z0-9+.-]*://`)
	hexRe    = regexp.MustCompile(`^[0-9a-fA-F]+$`)
	alnumRe  = regexp.MustCompile(`^[A-Za-z0-9]+$`)
	base64Re = regexp.MustCompile(`^[A-Za-z0-9+/]+={0,2}$`)
)

// shape classifies a value without revealing it.
func shape(v string) string {
	switch {
	case v == "":
		return "empty"
	case urlRe.MatchString(v):
		return "url"
	case hexRe.MatchString(v):
		return "hex"
	case alnumRe.MatchString(v):
		return "alphanumeric"
	case base64Re.MatchString(v) && len(v)%4 == 0:
		return "base64"
	default:
		return "mixed"
	}
}

func newDescribeCmd(a *app) *cobra.Command {
	return &cobra.Command{
		Use:   "describe <name>",
		Short: "Show a secret's mapping, value length and shape (never the value)",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			cfg, err := a.loadConfig()
			if err != nil {
				return err
			}
			s, err := find(cfg, args[0])
			if err != nil {
				return err
			}
			w := tabwriter.NewWriter(a.stdout, 0, 8, 1, ' ', 0)
			fmt.Fprintf(w, "name:\t%s\n", s.Name)
			fmt.Fprintf(w, "backend:\t%s\n", s.Backend)
			fmt.Fprintf(w, "key:\t%s\n", s.Key)
			if s.Field != "" {
				fmt.Fprintf(w, "field:\t%s\n", s.Field)
			}
			fmt.Fprintf(w, "env:\t%s\n", s.Env)
			fmt.Fprintf(w, "approve:\t%s\n", yesNo(s.Approve))
			fmt.Fprintf(w, "mask:\t%s\n", yesNo(s.MaskEnabled()))
			fmt.Fprintf(w, "source:\t%s\n", s.Source)

			b, ok := run.BackendFor(a.backends(cfg), s)
			if !ok {
				fmt.Fprintf(w, "value:\tbackend %q not available\n", s.Backend)
			} else if v, err := b.Resolve(cmd.Context(), s.Key, s.Field); err != nil {
				fmt.Fprintf(w, "value:\terror: %v\n", err)
			} else {
				fmt.Fprintf(w, "length:\t%d\n", len(v))
				fmt.Fprintf(w, "shape:\t%s\n", shape(v))
			}

			ts, used, err := audit.LastUsed(a.auditPath, s.Name)
			switch {
			case err != nil:
				fmt.Fprintf(w, "last used:\terror: %v\n", err)
			case used:
				fmt.Fprintf(w, "last used:\t%s\n", ts.Local().Format(time.RFC3339))
			default:
				fmt.Fprintln(w, "last used:\tnever")
			}
			return w.Flush()
		},
	}
}
