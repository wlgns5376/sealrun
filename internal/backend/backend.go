// Package backend defines the interface every secret source implements.
package backend

import (
	"context"
	"errors"
)

// ErrNotFound is returned when the key does not exist in the backend.
var ErrNotFound = errors.New("secret not found")

// Backend resolves a secret value. field selects a key inside a JSON
// secret; backends that do not support fields must reject a non-empty one.
type Backend interface {
	Resolve(ctx context.Context, key, field string) (string, error)
}

// ErrAuth is returned (wrapped) when the backend cannot authenticate,
// for example an expired AWS session. The run command maps it to exit 65.
var ErrAuth = errors.New("backend authentication failed")
