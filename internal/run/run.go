// Package run resolves secrets, injects them into a child process and
// masks the child's output.
package run

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/signal"
	"sort"
	"strings"
	"syscall"

	"github.com/wlgns5376/sealrun/internal/backend"
	"github.com/wlgns5376/sealrun/internal/backend/dotenv"
	"github.com/wlgns5376/sealrun/internal/config"
	"github.com/wlgns5376/sealrun/internal/mask"
)

// Exit codes owned by sealrun itself. A child's exit status is passed
// through unchanged.
const (
	ExitConfig     = 64 // configuration or usage error
	ExitAuth       = 65 // backend authentication missing or expired
	ExitDenied     = 66 // approval denied, timed out or unavailable
	ExitUnmaskable = 67 // value shorter than MinMaskableLen without mask=false
	ExitNotFound   = 127
)

// RefScheme prefixes a value in --env-file that refers to a logical name.
const RefScheme = "sealrun://"

// Error carries the exit code sealrun should terminate with.
type Error struct {
	Code int
	Err  error
}

func (e *Error) Error() string { return e.Err.Error() }
func (e *Error) Unwrap() error { return e.Err }

func fail(code int, format string, a ...any) *Error {
	return &Error{Code: code, Err: fmt.Errorf(format, a...)}
}

// Options controls one run.
type Options struct {
	Config *config.Config
	// Backends maps a backend name (config.BackendDotenv, ...) to an
	// implementation. A secret whose backend is missing is a config error.
	Backends map[string]backend.Backend
	// Only restricts injection to these logical names. Empty means all.
	Only []string
	// EnvFile, when set, is a dotenv-style file whose "sealrun://name"
	// values are resolved; other lines are passed through as plain variables.
	EnvFile string
	Agent   bool
	NoMask  bool
	// Approve is consulted once when any selected secret has approve=true.
	// nil means approval is unavailable and such a run is denied.
	Approve func(names []string, agent bool) (bool, error)
	Args    []string
	Env     []string // base environment; nil means os.Environ()
	// Dir is the directory auto-mapped dotenv files are looked up from;
	// empty means the working directory.
	Dir    string
	Stdin  io.Reader
	Stdout io.Writer
	Stderr io.Writer
}

// MaxCommandLen caps Result.Command so an audit line stays far below the
// log reader's line limit.
const MaxCommandLen = 1024

// Result describes what happened, for the audit log.
type Result struct {
	Exit     int
	Names    []string
	Approved *bool
	// Exposed is true when the child ran with at least one secret whose
	// output was not masked (--no-mask or mask = false).
	Exposed bool
	// Command is the command line with every resolved secret value
	// replaced, including secrets with mask = false, cut at
	// MaxCommandLen. Output masking is separate. It stays empty until
	// every secret has resolved.
	Command string
}

type resolved struct {
	secret config.Secret
	env    string
	value  string
}

// Run executes opts.Args. A non-nil error is always an *Error whose Code
// is the exit status to use. The child's own status is returned in
// Result.Exit with a nil error.
func Run(ctx context.Context, opts Options) (Result, error) {
	var res Result
	if len(opts.Args) == 0 {
		return res, fail(ExitConfig, "no command given")
	}
	if opts.Agent && opts.NoMask {
		return res, fail(ExitConfig, "--no-mask cannot be combined with --agent")
	}
	if opts.Agent && len(opts.Only) == 0 {
		fmt.Fprintln(opts.Stderr, "sealrun: warning: --agent without --only injects every secret")
	}

	items, err := selectItems(opts)
	if err != nil {
		return res, err
	}
	for _, it := range items {
		res.Names = append(res.Names, it.secret.Name)
	}
	res.Names = uniqueSorted(res.Names)

	if err := resolveAll(ctx, opts, items); err != nil {
		return res, err
	}

	var secrets []mask.Secret
	// commandSecrets redacts the audit log even when output masking is
	// off (mask = false, and --no-mask). The output masker stays as it was.
	var commandSecrets []mask.Secret
	exposed := false
	for _, it := range items {
		s := it.secret
		if s.Name == "" {
			continue
		}
		if it.value != "" {
			commandSecrets = append(commandSecrets, mask.Secret{Name: s.Name, Value: it.value})
		}
		if !s.MaskEnabled() {
			exposed = true
			continue
		}
		if len(it.value) < config.MinMaskableLen && !s.MaskSpecified() {
			return res, fail(ExitUnmaskable, "secret %q is shorter than %d characters; set mask = false to allow it", s.Name, config.MinMaskableLen)
		}
		secrets = append(secrets, mask.Secret{Name: s.Name, Value: it.value})
		if opts.NoMask {
			exposed = true
		}
	}
	m := mask.New(secrets)
	res.Command = commandLine(opts.Args, mask.New(commandSecrets))

	var need []string
	for _, it := range items {
		if it.secret.Approve {
			need = append(need, it.secret.Name)
		}
	}
	if len(need) > 0 {
		need = uniqueSorted(need)
		if opts.Approve == nil {
			return res, fail(ExitDenied, "secrets %v require approval, which is not available", need)
		}
		ok, err := opts.Approve(need, opts.Agent)
		res.Approved = &ok
		if err != nil {
			return res, fail(ExitDenied, "approval failed: %w", err)
		}
		if !ok {
			return res, fail(ExitDenied, "approval denied for %v", need)
		}
	}

	env := opts.Env
	if env == nil {
		env = os.Environ()
	}
	for _, it := range items {
		env = setEnv(env, it.env, it.value)
	}

	res.Exposed = exposed
	code, err := execute(ctx, opts, env, m)
	res.Exit = code
	return res, err
}

// commandLine joins args for the audit log with every resolved secret
// value replaced and the result cut at MaxCommandLen.
func commandLine(args []string, m *mask.Masker) string {
	var b strings.Builder
	w := m.NewWriter(&b)
	_, _ = w.Write([]byte(strings.Join(args, " ")))
	_ = w.Close()
	s := b.String()
	if len(s) > MaxCommandLen {
		s = s[:MaxCommandLen] + "..."
	}
	return s
}

// selectItems picks the secrets to inject and the env names they go to.
func selectItems(opts Options) ([]resolved, error) {
	cfg := opts.Config
	dir := opts.Dir
	if dir == "" {
		dir, _ = os.Getwd()
	}
	var items []resolved
	if len(opts.Only) == 0 {
		secrets, err := cfg.Defaults(dir)
		if err != nil {
			return nil, fail(ExitConfig, "%w", err)
		}
		for _, s := range secrets {
			items = append(items, resolved{secret: s, env: s.Env})
		}
	} else {
		byEnv := map[string]string{}
		for _, name := range opts.Only {
			s, ok, err := cfg.Find(name, dir)
			if err != nil {
				return nil, fail(ExitConfig, "%w", err)
			}
			if !ok {
				return nil, fail(ExitConfig, "unknown secret %q", name)
			}
			if other, dup := byEnv[s.Env]; dup && other != s.Name {
				return nil, fail(ExitConfig, "env %q is used by both %q and %q", s.Env, other, s.Name)
			}
			byEnv[s.Env] = s.Name
			items = append(items, resolved{secret: s, env: s.Env})
		}
	}
	if opts.EnvFile == "" {
		return items, nil
	}
	f, err := os.Open(opts.EnvFile)
	if err != nil {
		return nil, fail(ExitConfig, "%s: %w", opts.EnvFile, err)
	}
	defer f.Close()
	vars, err := dotenv.Parse(f)
	if err != nil {
		return nil, fail(ExitConfig, "%s: %w", opts.EnvFile, err)
	}
	keys := make([]string, 0, len(vars))
	for k := range vars {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		v := vars[k]
		if !strings.HasPrefix(v, RefScheme) {
			items = append(items, resolved{env: k, value: v})
			continue
		}
		name := strings.TrimPrefix(v, RefScheme)
		s, ok, err := cfg.Find(name, dir)
		if err != nil {
			return nil, fail(ExitConfig, "%w", err)
		}
		if !ok {
			return nil, fail(ExitConfig, "%s: %s: unknown secret %q", opts.EnvFile, k, name)
		}
		items = append(items, resolved{secret: s, env: k})
	}
	return items, nil
}

func resolveAll(ctx context.Context, opts Options, items []resolved) error {
	cache := map[string]string{}
	for i := range items {
		s := items[i].secret
		if s.Name == "" {
			continue // plain env-file variable
		}
		if v, ok := cache[s.Name]; ok {
			items[i].value = v
			continue
		}
		b, ok := BackendFor(opts.Backends, s)
		if !ok || b == nil {
			return fail(ExitConfig, "secret %q: backend %q is not available", s.Name, s.Backend)
		}
		v, err := b.Resolve(ctx, s.Key, s.Field)
		switch {
		case errors.Is(err, backend.ErrAuth):
			return fail(ExitAuth, "secret %q: %w", s.Name, err)
		case err != nil:
			return fail(ExitConfig, "secret %q: %w", s.Name, err)
		}
		cache[s.Name] = v
		items[i].value = v
	}
	return nil
}

// BackendFor returns the backend that resolves s: the dotenv file an
// auto-mapped secret was found in, otherwise its configured backend.
func BackendFor(backends map[string]backend.Backend, s config.Secret) (backend.Backend, bool) {
	if s.File != "" {
		return dotenv.New(s.File), true
	}
	b, ok := backends[s.Backend]
	return b, ok
}

// quietWriter hides a destination write error. os/exec turns a copy error
// into the command's result when the child itself exited 0, and a closed
// stdout (a pager that quit, a broken pipe) must not replace that status.
type quietWriter struct{ dst io.Writer }

func (q quietWriter) Write(p []byte) (int, error) {
	_, _ = q.dst.Write(p)
	return len(p), nil
}

// execute starts the child, forwards SIGINT/SIGTERM to it and maps its
// termination to an exit code.
//
// Masked stdout and stderr are handed to os/exec as writers. It copies
// the pipes itself and does not close them until that copy has finished.
// Reading StdoutPipe or StderrPipe from another goroutine and calling
// Wait first is not safe: Wait closes those read ends as soon as the
// child exits and discards bytes still sitting in the pipe, so a short
// write can disappear entirely and the caller sees an empty stream.
func execute(ctx context.Context, opts Options, env []string, m *mask.Masker) (int, error) {
	cmd := exec.CommandContext(ctx, opts.Args[0], opts.Args[1:]...)
	cmd.Env = env
	cmd.Stdin = opts.Stdin

	var closers []*mask.Writer
	if opts.NoMask {
		cmd.Stdout = opts.Stdout
		cmd.Stderr = opts.Stderr
	} else {
		outW := m.NewWriter(quietWriter{dst: opts.Stdout})
		errW := m.NewWriter(quietWriter{dst: opts.Stderr})
		cmd.Stdout = outW
		cmd.Stderr = errW
		closers = []*mask.Writer{outW, errW}
	}

	if err := cmd.Start(); err != nil {
		if errors.Is(err, exec.ErrNotFound) || errors.Is(err, os.ErrNotExist) {
			return ExitNotFound, fail(ExitNotFound, "%s: %w", opts.Args[0], err)
		}
		return ExitConfig, fail(ExitConfig, "%s: %w", opts.Args[0], err)
	}

	sigs := make(chan os.Signal, 2)
	signal.Notify(sigs, syscall.SIGINT, syscall.SIGTERM)
	done := make(chan struct{})
	go func() {
		for {
			select {
			case s := <-sigs:
				if cmd.Process != nil {
					_ = cmd.Process.Signal(s)
				}
			case <-done:
				return
			}
		}
	}()

	waitErr := cmd.Wait()
	close(done)
	signal.Stop(sigs)
	for _, w := range closers {
		_ = w.Close()
	}
	return exitStatus(waitErr), nil
}

// exitStatus maps cmd.Wait's error to a shell-style status: the child's
// code, or 128+signal when it was killed by a signal.
func exitStatus(err error) int {
	if err == nil {
		return 0
	}
	var ee *exec.ExitError
	if !errors.As(err, &ee) {
		return ExitConfig
	}
	if ws, ok := ee.Sys().(syscall.WaitStatus); ok && ws.Signaled() {
		return 128 + int(ws.Signal())
	}
	return ee.ExitCode()
}

func setEnv(env []string, key, value string) []string {
	prefix := key + "="
	for i, kv := range env {
		if strings.HasPrefix(kv, prefix) {
			env[i] = prefix + value
			return env
		}
	}
	return append(env, prefix+value)
}

func uniqueSorted(in []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, s := range in {
		if s != "" && !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	sort.Strings(out)
	return out
}
