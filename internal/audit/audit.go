// Package audit appends usage events to a JSON Lines file. Secret values
// are never recorded, only their logical names.
package audit

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"
)

// Event is one audit line.
type Event struct {
	TS       time.Time `json:"ts"`
	Cmd      string    `json:"cmd"`
	Names    []string  `json:"names"`
	Exec     string    `json:"exec,omitempty"`
	Command  string    `json:"command,omitempty"`
	Agent    bool      `json:"agent"`
	Approved *bool     `json:"approved"`
	Exposed  bool      `json:"exposed"`
	Exit     int       `json:"exit"`
	CWD      string    `json:"cwd,omitempty"`
}

// DefaultPath returns $XDG_STATE_HOME/sealrun/audit.jsonl, falling back to
// ~/.local/state/sealrun/audit.jsonl.
func DefaultPath() string {
	base := os.Getenv("XDG_STATE_HOME")
	if base == "" {
		home, err := os.UserHomeDir()
		if err != nil {
			return ""
		}
		base = filepath.Join(home, ".local", "state")
	}
	return filepath.Join(base, "sealrun", "audit.jsonl")
}

// Append writes e as one line to path, creating the directory (0700) and
// file (0600) as needed. A zero TS is filled with the current time.
func Append(path string, e Event) error {
	if path == "" {
		return errors.New("audit path is empty")
	}
	if e.TS.IsZero() {
		e.TS = time.Now()
	}
	if e.Names == nil {
		e.Names = []string{}
	}
	line, err := json.Marshal(e)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	defer f.Close()
	if _, err := f.Write(append(line, '\n')); err != nil {
		return fmt.Errorf("%s: %w", path, err)
	}
	return f.Close()
}

// LastUsed returns the timestamp of the most recent event naming name.
// A missing file yields ok=false and no error.
func LastUsed(path, name string) (ts time.Time, ok bool, err error) {
	f, err := os.Open(path)
	if errors.Is(err, os.ErrNotExist) {
		return time.Time{}, false, nil
	}
	if err != nil {
		return time.Time{}, false, err
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 0, 64*1024), 1<<20)
	for sc.Scan() {
		var e Event
		if json.Unmarshal(sc.Bytes(), &e) != nil {
			continue // tolerate a corrupt line
		}
		for _, n := range e.Names {
			if n == name && e.TS.After(ts) {
				ts, ok = e.TS, true
			}
		}
	}
	return ts, ok, sc.Err()
}
