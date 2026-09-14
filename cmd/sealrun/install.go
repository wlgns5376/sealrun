package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/spf13/cobra"

	"github.com/wlgns5376/sealrun"
	"github.com/wlgns5376/sealrun/internal/run"
)

// installTarget is one file install-skill writes.
type installTarget struct {
	src  string // path inside sealrun.Assets
	dst  string // absolute destination
	mode os.FileMode
}

func newInstallSkillCmd(a *app) *cobra.Command {
	return &cobra.Command{
		Use:   "install-skill",
		Short: "Install the agent skill and guard hook into ~/.claude and ~/.codex",
		Long: `Writes the sealrun skill to ~/.claude/skills/sealrun and
~/.codex/skills/sealrun, and the guard hook to ~/.claude/hooks. Existing
files are overwritten only when their content differs. settings.json is
never modified; the hook registration snippet is printed instead.`,
		Args: cobra.NoArgs,
		RunE: func(_ *cobra.Command, _ []string) error {
			if a.homeDir == "" {
				return &run.Error{Code: run.ExitConfig, Err: fmt.Errorf("home directory unknown")}
			}
			targets := []installTarget{
				{"skills/sealrun/SKILL.md", filepath.Join(a.homeDir, ".claude", "skills", "sealrun", "SKILL.md"), 0o644},
				{"skills/sealrun/SKILL.md", filepath.Join(a.homeDir, ".codex", "skills", "sealrun", "SKILL.md"), 0o644},
				{"hooks/sealrun-guard.sh", filepath.Join(a.homeDir, ".claude", "hooks", "sealrun-guard.sh"), 0o755},
			}
			for _, t := range targets {
				state, err := installFile(t)
				if err != nil {
					return &run.Error{Code: run.ExitConfig, Err: err}
				}
				fmt.Fprintf(a.stdout, "%-9s %s\n", state, t.dst)
			}
			hook := targets[2].dst
			fmt.Fprintf(a.stdout, `
Register the hook in %s (not done automatically):

  "hooks": {
    "PreToolUse": [
      {"matcher": "Bash", "hooks": [{"type": "command", "command": %q}]}
    ]
  }

If guard-env-read.sh is registered there, replace it: sealrun-guard.sh
covers all of its cases.
`, filepath.Join(a.homeDir, ".claude", "settings.json"), hook)
			if pluginInstalled(filepath.Join(a.homeDir, ".claude", "plugins", "installed_plugins.json")) {
				fmt.Fprintf(a.stdout, `
The sealrun Claude Code plugin is already installed. It provides the same
skill and hook: do not register the hook above, and remove
%s and %s, or both run twice.
`, filepath.Dir(targets[0].dst), hook)
			}
			return nil
		},
	}
}

// pluginInstalled reports whether Claude Code's plugin registry lists a
// plugin named sealrun from any marketplace. An unreadable registry counts
// as not installed.
func pluginInstalled(registry string) bool {
	data, err := os.ReadFile(registry)
	if err != nil {
		return false
	}
	var r struct {
		Plugins map[string]json.RawMessage `json:"plugins"`
	}
	if json.Unmarshal(data, &r) != nil {
		return false
	}
	for id := range r.Plugins {
		if strings.HasPrefix(id, "sealrun@") {
			return true
		}
	}
	return false
}

// installFile writes t.src from the embedded assets to t.dst and reports
// "created", "updated" or "unchanged".
func installFile(t installTarget) (string, error) {
	data, err := sealrun.Assets.ReadFile(t.src)
	if err != nil {
		return "", fmt.Errorf("embedded %s: %w", t.src, err)
	}
	if cur, err := os.ReadFile(t.dst); err == nil {
		if bytes.Equal(cur, data) {
			return "unchanged", nil
		}
		if err := os.WriteFile(t.dst, data, t.mode); err != nil {
			return "", err
		}
		return "updated", nil
	}
	if err := os.MkdirAll(filepath.Dir(t.dst), 0o755); err != nil {
		return "", err
	}
	if err := os.WriteFile(t.dst, data, t.mode); err != nil {
		return "", err
	}
	return "created", nil
}
