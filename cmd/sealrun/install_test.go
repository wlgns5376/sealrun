package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestInstallSkill(t *testing.T) {
	a, out, _ := fixture(t)
	a.homeDir = t.TempDir()
	if code := execute(a, []string{"install-skill"}); code != 0 {
		t.Fatalf("code = %d\n%s", code, out.String())
	}
	skill := filepath.Join(a.homeDir, ".claude", "skills", "sealrun", "SKILL.md")
	codex := filepath.Join(a.homeDir, ".codex", "skills", "sealrun", "SKILL.md")
	hook := filepath.Join(a.homeDir, ".claude", "hooks", "sealrun-guard.sh")
	for _, p := range []string{skill, codex, hook} {
		if _, err := os.Stat(p); err != nil {
			t.Errorf("missing %s: %v", p, err)
		}
	}
	if fi, _ := os.Stat(hook); fi.Mode()&0o111 == 0 {
		t.Errorf("hook is not executable: %v", fi.Mode())
	}
	data, _ := os.ReadFile(skill)
	if !strings.HasPrefix(string(data), "---\nname: sealrun\n") {
		t.Errorf("skill frontmatter: %.40q", data)
	}
	got := out.String()
	if strings.Count(got, "created ") != 3 || !strings.Contains(got, `"command": "`+hook+`"`) {
		t.Fatalf("output:\n%s", got)
	}

	// Second run: unchanged. Modified file: updated.
	out.Reset()
	if err := os.WriteFile(codex, []byte("stale"), 0o644); err != nil {
		t.Fatal(err)
	}
	if code := execute(a, []string{"install-skill"}); code != 0 {
		t.Fatalf("code = %d", code)
	}
	got = out.String()
	if strings.Count(got, "unchanged ") != 2 || strings.Count(got, "updated ") != 1 {
		t.Fatalf("output:\n%s", got)
	}
}

func TestInstallSkillPluginNotice(t *testing.T) {
	tests := []struct {
		name     string
		registry string // "" = no file
		want     bool
	}{
		{"no registry", "", false},
		{"other plugins", `{"version":2,"plugins":{"foo@bar":[]}}`, false},
		{"name prefix only", `{"version":2,"plugins":{"sealrun-extra@bar":[]}}`, false},
		{"sealrun plugin", `{"version":2,"plugins":{"foo@bar":[],"sealrun@sealrun":[]}}`, true},
		{"broken json", `{`, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			a, out, _ := fixture(t)
			a.homeDir = t.TempDir()
			if tt.registry != "" {
				dir := filepath.Join(a.homeDir, ".claude", "plugins")
				if err := os.MkdirAll(dir, 0o755); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(filepath.Join(dir, "installed_plugins.json"), []byte(tt.registry), 0o644); err != nil {
					t.Fatal(err)
				}
			}
			if code := execute(a, []string{"install-skill"}); code != 0 {
				t.Fatalf("code = %d\n%s", code, out.String())
			}
			if got := strings.Contains(out.String(), "plugin is already installed"); got != tt.want {
				t.Fatalf("notice = %v, want %v\n%s", got, tt.want, out.String())
			}
		})
	}
}

func TestInstallSkillNoHome(t *testing.T) {
	a, _, _ := fixture(t)
	a.homeDir = ""
	if code := execute(a, []string{"install-skill"}); code != 64 {
		t.Fatalf("code = %d", code)
	}
}

// TestMainAppHasHome guards the wiring in main(): every path field must be
// populated from the real environment.
func TestMainAppHasHome(t *testing.T) {
	a := newApp()
	if a.homeDir == "" || a.settingsPath == "" || a.globalPath == "" || a.auditPath == "" {
		t.Fatalf("unpopulated app: %+v", a)
	}
}
