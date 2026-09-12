// Package approve asks the human at the keyboard whether secrets marked
// approve = true may be injected. On macOS this is an osascript dialog;
// anywhere else approval is unavailable and the caller must deny.
//
// Failure is never treated as consent: any error (no GUI session,
// osascript missing, unexpected output) is reported as an error so the run
// command maps it to exit 66.
package approve

import (
	"context"
	"errors"
	"fmt"
	"os/exec"
	"runtime"
	"strings"
	"time"
)

// Timeout is how long the dialog waits before giving up (denied).
const Timeout = 60 * time.Second

// ErrUnsupported is returned on operating systems without a dialog.
var ErrUnsupported = errors.New("approval unsupported on this OS")

// Dialog asks for approval. Run executes an AppleScript and returns its
// stdout; it is a field so tests can substitute osascript.
type Dialog struct {
	Run func(ctx context.Context, script string) (string, error)
}

// Default runs osascript.
var Default = &Dialog{Run: runOsascript}

// Ask shows one dialog listing names and reports whether the user chose
// allow. Timeout, cancel and any failure to show the dialog yield false.
func (d *Dialog) Ask(ctx context.Context, names []string, command string, agent bool) (bool, error) {
	if runtime.GOOS != "darwin" {
		return false, ErrUnsupported
	}
	ctx, cancel := context.WithTimeout(ctx, Timeout+5*time.Second)
	defer cancel()
	out, err := d.Run(ctx, Script(names, command, agent))
	if err != nil {
		// osascript exits 1 with "User canceled." when Cancel/Esc is used;
		// treat it as a plain denial rather than a failure.
		if strings.Contains(err.Error(), "User canceled") || strings.Contains(out, "User canceled") {
			return false, nil
		}
		return false, fmt.Errorf("approval dialog: %w (no GUI session?)", err)
	}
	return Parse(out)
}

// Script builds the AppleScript for the dialog.
func Script(names []string, command string, agent bool) string {
	who := "sealrun"
	if agent {
		who = "AI agent (--agent)"
	}
	msg := fmt.Sprintf("%s wants to inject:\n  %s\ninto command:\n  %s",
		who, strings.Join(names, "\n  "), command)
	return fmt.Sprintf(`display dialog %s with title "sealrun approval" buttons {"Deny", "Allow"} default button "Deny" cancel button "Deny" giving up after %d`,
		quote(msg), int(Timeout.Seconds()))
}

// Parse interprets osascript's "button returned:Allow, gave up:false"
// style output. Only an explicit Allow without giving up is consent.
func Parse(out string) (bool, error) {
	out = strings.TrimSpace(out)
	if out == "" {
		return false, errors.New("approval dialog: empty response")
	}
	fields := map[string]string{}
	for _, part := range strings.Split(out, ",") {
		k, v, ok := strings.Cut(strings.TrimSpace(part), ":")
		if ok {
			fields[strings.TrimSpace(k)] = strings.TrimSpace(v)
		}
	}
	if fields["gave up"] == "true" {
		return false, nil
	}
	switch fields["button returned"] {
	case "Allow":
		return true, nil
	case "Deny", "":
		return false, nil
	}
	return false, fmt.Errorf("approval dialog: unexpected response %q", out)
}

// quote renders s as an AppleScript string literal.
func quote(s string) string {
	r := strings.NewReplacer(`\`, `\\`, `"`, `\"`, "\n", `\n`)
	return `"` + r.Replace(s) + `"`
}

func runOsascript(ctx context.Context, script string) (string, error) {
	cmd := exec.CommandContext(ctx, "osascript", "-e", script)
	out, err := cmd.CombinedOutput()
	return string(out), err
}
