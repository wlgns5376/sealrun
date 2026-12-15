package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/spf13/cobra"

	"github.com/wlgns5376/sealrun/internal/audit"
	"github.com/wlgns5376/sealrun/internal/backend"
	"github.com/wlgns5376/sealrun/internal/backend/keychain"
	"github.com/wlgns5376/sealrun/internal/config"
	"github.com/wlgns5376/sealrun/internal/run"
)

// hookMarker is the file name doctor looks for in Claude Code's settings.
const hookMarker = "sealrun-guard.sh"

// resolveTimeout bounds each backend call so a hung network does not
// stall the whole report.
const resolveTimeout = 15 * time.Second

func newDoctorCmd(a *app) *cobra.Command {
	return &cobra.Command{
		Use:   "doctor",
		Short: "Check configuration, backend access and hook installation",
		Long: `Loads the configuration, resolves every secret through its backend and
reports whether each one is usable, without printing any value. Also
reports whether the Claude Code guard hook is installed.

Exit codes: 0 all secrets resolve, 65 at least one backend needs
authentication (run aws login), 64 any other problem.`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			code := a.doctor(cmd.Context())
			if code != 0 {
				return childExit(code)
			}
			return nil
		},
	}
}

func (a *app) doctor(ctx context.Context) int {
	w := tabwriter.NewWriter(a.stdout, 2, 8, 2, ' ', 0)

	fmt.Fprintf(w, "config\t%s\t%s\n", fileStatus(a.projectPath), "project")
	fmt.Fprintf(w, "config\t%s\t%s\n", fileStatus(a.globalPath), "global")
	cfg, err := a.load()
	if err != nil {
		fmt.Fprintf(w, "config\tFAIL\t%v\n", err)
		w.Flush()
		return run.ExitConfig
	}
	secrets, err := cfg.All(cwd())
	if err != nil {
		fmt.Fprintf(w, "config\tFAIL\t%v\n", err)
		w.Flush()
		return run.ExitConfig
	}
	hs, hd := hookStatus(a.settingsPath)
	fmt.Fprintf(w, "hook\t%s\t%s\n", hs, hd)

	printBackends(w, cfg)
	a.warnTracked(ctx, w, secrets)
	w.Flush()

	backends := a.backends(cfg)
	worst := 0
	var names []string
	w = tabwriter.NewWriter(a.stdout, 2, 8, 2, ' ', 0)
	defer w.Flush()
	fmt.Fprintln(w, "\nSECRET\tBACKEND\tSTATUS")
	for _, s := range secrets {
		names = append(names, s.Name)
		status, code := checkSecret(ctx, cfg, backends, s)
		fmt.Fprintf(w, "%s\t%s\t%s\n", s.Name, s.Backend, status)
		worst = worstOf(worst, code)
	}
	a.audit(audit.Event{Cmd: "doctor", Names: names, Exit: worst, CWD: cwd()})
	return worst
}

// checkSecret resolves one secret and describes the outcome. The value
// itself never leaves this function.
func checkSecret(ctx context.Context, cfg *config.Config, backends map[string]backend.Backend, s config.Secret) (string, int) {
	b, ok := run.BackendFor(backends, s)
	if !ok {
		return fmt.Sprintf("FAIL backend %q not available", s.Backend), run.ExitConfig
	}
	ctx, cancel := context.WithTimeout(ctx, resolveTimeout)
	defer cancel()
	v, err := b.Resolve(ctx, s.Key, s.Field)
	switch {
	case errors.Is(err, backend.ErrAuth):
		return "AUTH " + authHint(profileFor(cfg, s)) + ": " + trimErr(err), run.ExitAuth
	case errors.Is(err, backend.ErrNotFound):
		return "FAIL not found: " + trimErr(err), run.ExitConfig
	case err != nil:
		return "FAIL " + trimErr(err), run.ExitConfig
	}
	if len(v) < config.MinMaskableLen && !s.MaskSpecified() {
		return fmt.Sprintf("FAIL value is %d chars (< %d); set mask = false or use a longer value", len(v), config.MinMaskableLen), run.ExitUnmaskable
	}
	mask := "masked"
	if !s.MaskEnabled() {
		mask = "unmasked"
	}
	return fmt.Sprintf("ok (len %d, %s)", len(v), mask), 0
}

// warnTracked prints a line for every auto-mapped dotenv file git does
// not ignore: such a file is one `git add` away from being committed.
func (a *app) warnTracked(ctx context.Context, w *tabwriter.Writer, secrets []config.Secret) {
	if a.gitIgnored == nil {
		return
	}
	var files []string
	for _, s := range secrets {
		if s.File != "" && !slices.Contains(files, s.File) {
			files = append(files, s.File)
		}
	}
	sort.Strings(files)
	for _, f := range files {
		if ignored, ok := a.gitIgnored(ctx, f); ok && !ignored {
			fmt.Fprintf(w, "dotenv\tWARN\t%s is not ignored by git; add it to .gitignore\n", f)
		}
	}
}

// gitIgnored asks git whether it ignores path. A tracked file counts as
// not ignored.
func gitIgnored(ctx context.Context, path string) (ignored, ok bool) {
	err := exec.CommandContext(ctx, "git", "-C", filepath.Dir(path), "check-ignore", "-q", "--", path).Run()
	if err == nil {
		return true, true
	}
	var ee *exec.ExitError
	if errors.As(err, &ee) && ee.ExitCode() == 1 {
		return false, true
	}
	return false, false // not a repository, or no git
}

// authHint tells the user which profile to log in to.
func authHint(profile string) string {
	if profile == "" {
		return "run `aws login`"
	}
	return fmt.Sprintf("run `aws login --profile %s`", profile)
}

// profileFor returns the AWS profile the secret's backend uses: the
// configured awssm profile, else AWS_PROFILE, else empty (default chain).
func profileFor(cfg *config.Config, s config.Secret) string {
	if b := cfg.Backends[s.Backend]; b.Kind == config.BackendAWSSM && b.Profile != "" {
		return b.Profile
	}
	return os.Getenv("AWS_PROFILE")
}

func printBackends(w *tabwriter.Writer, cfg *config.Config) {
	if len(cfg.Discover) > 0 {
		fmt.Fprintf(w, "discover\t%s\tdotenv file names searched in the project\n", strings.Join(cfg.Discover, " "))
	}
	ids := make([]string, 0, len(cfg.Backends))
	for id := range cfg.Backends {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	for _, id := range ids {
		switch b := cfg.Backends[id]; b.Kind {
		case config.BackendDotenv:
			fmt.Fprintf(w, "backend\t%s\tpath=%s %s\n", id, b.Path, fileStatus(b.Path))
		case config.BackendAWSSM:
			fmt.Fprintf(w, "backend\t%s\tregion=%s profile=%s\n", id, orDefault(b.Region), orDefault(b.Profile))
		case config.BackendSSM:
			fmt.Fprintf(w, "backend\t%s\tregion=%s\n", id, orDefault(b.Region))
		case config.BackendKeychain:
			service := b.Service
			if service == "" {
				service = keychain.DefaultService
			}
			fmt.Fprintf(w, "backend\t%s\tservice=%s\n", id, service)
		}
	}
}

func orDefault(s string) string {
	if s == "" {
		return "(default)"
	}
	return s
}

func fileStatus(path string) string {
	if path == "" {
		return "absent"
	}
	if _, err := os.Stat(path); err != nil {
		return "absent " + path
	}
	return "ok " + path
}

// hookStatus reports whether settings.json references the guard hook.
func hookStatus(settingsPath string) (string, string) {
	if settingsPath == "" {
		return "absent", "settings path unknown"
	}
	data, err := os.ReadFile(settingsPath)
	if err != nil {
		return "absent", settingsPath
	}
	if strings.Contains(string(data), hookMarker) {
		return "ok", "guard hook referenced in " + settingsPath
	}
	return "missing", "guard hook not referenced in " + settingsPath + " (see hooks/" + hookMarker + ")"
}

// trimErr keeps the first line of an SDK error and drops the credential
// chain preamble so the reason (expired session, missing profile) is
// what the user reads.
func trimErr(err error) string {
	msg := err.Error()
	if i := strings.IndexByte(msg, '\n'); i >= 0 {
		msg = msg[:i]
	}
	const preamble = "failed to refresh cached credentials, "
	if i := strings.LastIndex(msg, preamble); i >= 0 {
		msg = msg[i+len(preamble):]
	}
	return msg
}

// worstOf ranks exit codes: auth (65) outranks everything so the user is
// told to log in first; any other failure outranks success.
func worstOf(a, b int) int {
	switch {
	case a == run.ExitAuth || b == run.ExitAuth:
		return run.ExitAuth
	case a != 0:
		return a
	default:
		return b
	}
}
