package main

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// noAWS makes the default credential chain fail fast without touching
// the developer's real profiles.
func noAWS(t *testing.T) {
	t.Helper()
	t.Setenv("AWS_ACCESS_KEY_ID", "")
	t.Setenv("AWS_SECRET_ACCESS_KEY", "")
	t.Setenv("AWS_PROFILE", "")
	t.Setenv("AWS_SHARED_CREDENTIALS_FILE", "/nonexistent/credentials")
	t.Setenv("AWS_CONFIG_FILE", "/nonexistent/config")
	t.Setenv("AWS_EC2_METADATA_DISABLED", "true")
	t.Setenv("AWS_CONTAINER_CREDENTIALS_RELATIVE_URI", "")
}

// squash collapses runs of whitespace so assertions ignore tab alignment.
func squash(s string) string { return strings.Join(strings.Fields(s), " ") }

func appendConfig(t *testing.T, a *app, extra string) {
	t.Helper()
	f, err := os.OpenFile(a.projectPath, os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if _, err := f.WriteString(extra); err != nil {
		t.Fatal(err)
	}
}

func TestDoctorDotenv(t *testing.T) {
	a, out, _ := fixture(t)
	a.settingsPath = filepath.Join(t.TempDir(), "settings.json")
	if err := os.WriteFile(a.settingsPath, []byte(`{"hooks":{"PreToolUse":[{"command":"/x/hooks/sealrun-guard.sh"}]}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	appendConfig(t, a, "\n[backend.dotenv.extra]\npath = \"secrets.env\"\n\n[secrets.\"extra/x\"]\nbackend = \"dotenv.extra\"\nkey = \"X\"\n")
	code := execute(a, []string{"doctor"})
	// "short" is 5 chars without mask=false → 67 outranks 0.
	if code != 67 {
		t.Fatalf("code = %d\n%s", code, out.String())
	}
	got := squash(out.String())
	for _, want := range []string{
		"config ok .sealrun.toml project",
		"hook ok guard hook referenced",
		"backend dotenv path=",
		"backend dotenv.extra path=secrets.env ok secrets.env",
		"extra/x dotenv.extra ok (len 17, masked)",
		"x dotenv ok (len 17, masked)",
		"flag dotenv ok (len 3, unmasked)",
		"short dotenv FAIL value is 3 chars (< 8)",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("output missing %q:\n%s", want, got)
		}
	}
	if strings.Contains(got, "testdata-secret") {
		t.Fatalf("output leaks a value:\n%s", got)
	}
	data, _ := os.ReadFile(a.auditPath)
	if !strings.Contains(string(data), `"cmd":"doctor"`) || !strings.Contains(string(data), `"cwd":"`) {
		t.Fatalf("audit missing doctor event: %s", data)
	}
}

func TestKeychain(t *testing.T) {
	a, out, _ := fixture(t)
	appendConfig(t, a, "\n[backend.keychain]\nservice = \"myapp\"\n\n[secrets.\"kc/token\"]\nbackend = \"keychain\"\nkey = \"token\"\n")
	var args []string
	a.security = func(_ context.Context, a ...string) ([]byte, []byte, int, error) {
		args = a
		return []byte("testdata-secret-kc\n"), nil, 0, nil
	}
	if code := execute(a, []string{"run", "--only", "kc/token", "--", "sh", "-c", "echo $KC_TOKEN"}); code != 0 {
		t.Fatalf("code = %d", code)
	}
	if got := out.String(); got != "[sealrun:kc/token]\n" {
		t.Fatalf("stdout = %q", got)
	}
	if got := strings.Join(args, " "); got != "find-generic-password -s myapp -a token -w" {
		t.Fatalf("security args = %q", got)
	}

	out.Reset()
	execute(a, []string{"doctor"})
	got := squash(out.String())
	for _, want := range []string{"backend keychain service=myapp", "kc/token keychain ok (len 18, masked)"} {
		if !strings.Contains(got, want) {
			t.Errorf("output missing %q:\n%s", want, got)
		}
	}
	if strings.Contains(got, "testdata-secret") {
		t.Fatalf("output leaks a value:\n%s", got)
	}
}

func TestDoctorWarnsUnignoredFile(t *testing.T) {
	a, out, _ := fixture(t)
	for _, f := range []string{".seal", "sub/.seal"} {
		if err := os.MkdirAll(filepath.Dir(f), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(f, []byte("SEAL_TOKEN=testdata-secret-seal\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	a.gitIgnored = func(_ context.Context, path string) (bool, bool) {
		switch {
		case strings.HasSuffix(path, filepath.Join("sub", ".seal")):
			return false, true // in a repository, not ignored
		case strings.HasSuffix(path, ".seal"):
			return true, true
		}
		return false, false // not in a repository
	}
	execute(a, []string{"doctor"})
	got := squash(out.String())
	if n := strings.Count(got, "dotenv WARN"); n != 1 || !strings.Contains(got, filepath.Join("sub", ".seal")+" is not ignored by git") {
		t.Errorf("want one warning, for sub/.seal:\n%s", got)
	}
	if strings.Contains(got, "testdata-secret") {
		t.Fatalf("output leaks a value:\n%s", got)
	}
}

func TestDoctorAuthAndHook(t *testing.T) {
	noAWS(t)
	a, out, _ := fixture(t)
	a.settingsPath = filepath.Join(t.TempDir(), "settings.json")
	if err := os.WriteFile(a.settingsPath, []byte(`{"hooks":{}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	appendConfig(t, a, "\n[backend.awssm]\nregion = \"ap-northeast-2\"\nprofile = \"dev\"\n\n[secrets.\"aws/db\"]\nbackend = \"awssm\"\nkey = \"dev/db\"\nfield = \"password\"\n\n[secrets.\"aws/flag\"]\nbackend = \"ssm\"\nkey = \"/dev/flag\"\n\n[backend.awssm.prod]\nprofile = \"prod\"\n\n[secrets.\"aws/prod\"]\nbackend = \"awssm.prod\"\nkey = \"prod/db\"\n")
	code := execute(a, []string{"doctor"})
	if code != 65 {
		t.Fatalf("code = %d\n%s", code, out.String())
	}
	got := squash(out.String())
	for _, want := range []string{
		"hook missing guard hook not referenced",
		"backend awssm region=ap-northeast-2 profile=dev",
		"backend awssm.prod region=(default) profile=prod",
		"aws/prod awssm.prod AUTH run `aws login --profile prod`:",
		"aws/db awssm AUTH run `aws login --profile dev`:",
		"aws/flag ssm AUTH run `aws login`:",
		"x dotenv ok (len 17, masked)",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("output missing %q:\n%s", want, got)
		}
	}
}

func TestDoctorConfigError(t *testing.T) {
	a, out, _ := fixture(t)
	appendConfig(t, a, "\n[secrets.\"bad\"]\nbackend = \"nope\"\nkey = \"K\"\n")
	if code := execute(a, []string{"doctor"}); code != 64 {
		t.Fatalf("code = %d\n%s", code, out.String())
	}
	if !strings.Contains(squash(out.String()), "config FAIL") {
		t.Fatalf("output:\n%s", out.String())
	}
}

func TestRunAWSAuthExit65(t *testing.T) {
	noAWS(t)
	a, _, errb := fixture(t)
	appendConfig(t, a, "\n[secrets.\"aws/db\"]\nbackend = \"awssm\"\nkey = \"dev/db\"\n")
	if code := execute(a, []string{"run", "--only", "aws/db", "--", "true"}); code != 65 {
		t.Fatalf("code = %d\n%s", code, errb.String())
	}
	if !strings.Contains(errb.String(), "backend authentication failed") {
		t.Fatalf("stderr:\n%s", errb.String())
	}
}
