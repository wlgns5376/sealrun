// Package keychain resolves secrets from the macOS Keychain through the
// system `security` tool. A secret is a generic password item: the backend
// holds the service name and the secret's key is the account name.
package keychain

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os/exec"
	"strings"

	"github.com/wlgns5376/sealrun/internal/backend"
)

// DefaultService is the service name used when [backend.keychain] has none.
const DefaultService = "sealrun"

// exitItemNotFound is the status `security` exits with for
// errSecItemNotFound (-25300 & 0xff).
const exitItemNotFound = 44

// Runner runs `security` with args and returns its stdout, stderr and exit
// status. err is non-nil only when the tool could not be run at all.
type Runner func(ctx context.Context, args ...string) (stdout, stderr []byte, exit int, err error)

// Backend reads generic password items of one service.
type Backend struct {
	service string
	run     Runner
}

// NewWithRunner returns a Backend for service that reads through run:
// Security in production, a fake in tests. An empty service means
// DefaultService.
func NewWithRunner(service string, run Runner) *Backend {
	if service == "" {
		service = DefaultService
	}
	return &Backend{service: service, run: run}
}

// Resolve returns the password of the item whose account is key. field
// must be empty.
func (b *Backend) Resolve(ctx context.Context, key, field string) (string, error) {
	if field != "" {
		return "", errors.New("keychain backend does not support field")
	}
	out, stderr, exit, err := b.run(ctx, "find-generic-password", "-s", b.service, "-a", key, "-w")
	switch {
	case err != nil:
		return "", fmt.Errorf("keychain %q: %w", key, err)
	case exit == exitItemNotFound:
		return "", fmt.Errorf("keychain %q (service %q): %w", key, b.service, backend.ErrNotFound)
	case exit != 0:
		return "", fmt.Errorf("keychain %q: security exit %d: %s", key, exit, firstLine(stderr))
	}
	return strings.TrimSuffix(string(out), "\n"), nil
}

func firstLine(b []byte) string {
	line, _, _ := bytes.Cut(bytes.TrimSpace(b), []byte("\n"))
	return string(line)
}

// Security is the Runner that calls /usr/bin/security.
func Security(ctx context.Context, args ...string) ([]byte, []byte, int, error) {
	var stdout, stderr bytes.Buffer
	cmd := exec.CommandContext(ctx, "/usr/bin/security", args...)
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	err := cmd.Run()
	var ee *exec.ExitError
	if errors.As(err, &ee) {
		return stdout.Bytes(), stderr.Bytes(), ee.ExitCode(), nil
	}
	if err != nil {
		return nil, nil, 0, fmt.Errorf("macOS `security` tool is not available: %w", err)
	}
	return stdout.Bytes(), stderr.Bytes(), 0, nil
}
