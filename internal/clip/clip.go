// Package clip copies a value to the macOS clipboard and clears it again
// after a delay, but only if the clipboard still holds that value, so a
// later copy by the user is never destroyed.
//
// The delayed clear runs in a detached child process ("sealrun clip-clear")
// that receives only a SHA-256 of the value on stdin, never the value.
package clip

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"syscall"
	"time"
)

// ClearAfter is the default delay before the clipboard is cleared.
const ClearAfter = 30 * time.Second

// ErrUnsupported is returned on operating systems without pbcopy.
var ErrUnsupported = errors.New("clipboard unsupported on this OS")

// Copy places value on the clipboard.
func Copy(ctx context.Context, value string) error {
	if runtime.GOOS != "darwin" {
		return ErrUnsupported
	}
	cmd := exec.CommandContext(ctx, "pbcopy")
	cmd.Stdin = strings.NewReader(value)
	if out, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("pbcopy: %w: %s", err, bytes.TrimSpace(out))
	}
	return nil
}

// Paste returns the clipboard contents.
func Paste(ctx context.Context) (string, error) {
	if runtime.GOOS != "darwin" {
		return "", ErrUnsupported
	}
	out, err := exec.CommandContext(ctx, "pbpaste").Output()
	if err != nil {
		return "", fmt.Errorf("pbpaste: %w", err)
	}
	return string(out), nil
}

// Hash returns the hex SHA-256 of value, the token the clearer compares.
func Hash(value string) string {
	sum := sha256.Sum256([]byte(value))
	return hex.EncodeToString(sum[:])
}

// ScheduleClear starts a detached "<self> clip-clear --after <delay>"
// process and hands it Hash(value) on stdin. It returns as soon as the
// child has started; the parent may exit immediately.
func ScheduleClear(value string, delay time.Duration) error {
	self, err := os.Executable()
	if err != nil {
		return err
	}
	cmd := exec.Command(self, "clip-clear", "--after", delay.String())
	cmd.Stdin = strings.NewReader(Hash(value) + "\n")
	cmd.Stdout, cmd.Stderr = nil, nil
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	if err := cmd.Start(); err != nil {
		return fmt.Errorf("start clip-clear: %w", err)
	}
	// Reap in the background so the child never becomes a zombie if the
	// parent happens to outlive it.
	go func() { _ = cmd.Wait() }()
	return nil
}

// ClearIfMatches waits delay, then empties the clipboard if its current
// contents hash to want. It reports whether the clipboard was cleared.
func ClearIfMatches(ctx context.Context, want string, delay time.Duration) (bool, error) {
	select {
	case <-time.After(delay):
	case <-ctx.Done():
		return false, ctx.Err()
	}
	cur, err := Paste(ctx)
	if err != nil {
		return false, err
	}
	if Hash(cur) != want {
		return false, nil
	}
	return true, Copy(ctx, "")
}
