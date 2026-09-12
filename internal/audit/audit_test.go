package audit

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestAppendAndLastUsed(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "state", "audit.jsonl")

	if _, ok, err := LastUsed(path, "x"); err != nil || ok {
		t.Fatalf("missing file: ok=%v err=%v", ok, err)
	}

	t1 := time.Date(2026, 9, 12, 10, 0, 0, 0, time.UTC)
	t2 := t1.Add(time.Hour)
	must := func(e Event) {
		t.Helper()
		if err := Append(path, e); err != nil {
			t.Fatal(err)
		}
	}
	must(Event{TS: t1, Cmd: "run", Names: []string{"a", "b"}, Exec: "mysql", Agent: true})
	must(Event{TS: t2, Cmd: "get", Names: []string{"a"}, Exposed: true})
	must(Event{Cmd: "run"}) // zero TS, nil names

	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if perm := info.Mode().Perm(); perm != 0o600 {
		t.Errorf("perm = %o, want 600", perm)
	}
	dinfo, _ := os.Stat(filepath.Dir(path))
	if perm := dinfo.Mode().Perm(); perm != 0o700 {
		t.Errorf("dir perm = %o, want 700", perm)
	}

	data, _ := os.ReadFile(path)
	lines := strings.Split(strings.TrimSpace(string(data)), "\n")
	if len(lines) != 3 {
		t.Fatalf("lines = %d", len(lines))
	}
	if !strings.Contains(lines[0], `"approved":null`) || !strings.Contains(lines[0], `"names":["a","b"]`) {
		t.Errorf("line0 = %s", lines[0])
	}
	if !strings.Contains(lines[2], `"names":[]`) || strings.Contains(lines[2], `"ts":"0001`) {
		t.Errorf("line2 = %s", lines[2])
	}

	ts, ok, err := LastUsed(path, "a")
	if err != nil || !ok || !ts.Equal(t2) {
		t.Errorf("a: ts=%v ok=%v err=%v", ts, ok, err)
	}
	ts, ok, _ = LastUsed(path, "b")
	if !ok || !ts.Equal(t1) {
		t.Errorf("b: ts=%v ok=%v", ts, ok)
	}
	if _, ok, _ := LastUsed(path, "zzz"); ok {
		t.Error("zzz should be unused")
	}

	// corrupt line is skipped
	f, _ := os.OpenFile(path, os.O_APPEND|os.O_WRONLY, 0o600)
	_, _ = f.WriteString("not json\n")
	f.Close()
	if _, ok, err := LastUsed(path, "a"); err != nil || !ok {
		t.Errorf("after corrupt line: ok=%v err=%v", ok, err)
	}
}

func TestAppendEmptyPath(t *testing.T) {
	if err := Append("", Event{}); err == nil {
		t.Fatal("want error")
	}
}

func TestDefaultPath(t *testing.T) {
	t.Setenv("XDG_STATE_HOME", "/tmp/xdg")
	if got := DefaultPath(); got != "/tmp/xdg/sealrun/audit.jsonl" {
		t.Fatalf("got %q", got)
	}
	t.Setenv("XDG_STATE_HOME", "")
	if got := DefaultPath(); !strings.HasSuffix(got, "/.local/state/sealrun/audit.jsonl") {
		t.Fatalf("got %q", got)
	}
}
