// Package awssm resolves secrets from AWS Secrets Manager. The AWSCURRENT
// version stage is always used; field selects a key inside a JSON secret.
package awssm

import (
	"context"
	"errors"
	"fmt"
	"sync"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/secretsmanager"
	"github.com/aws/aws-sdk-go-v2/service/secretsmanager/types"

	"github.com/wlgns5376/sealrun/internal/backend"
	"github.com/wlgns5376/sealrun/internal/backend/awsutil"
)

// API is the subset of the Secrets Manager client the backend uses.
type API interface {
	GetSecretValue(ctx context.Context, in *secretsmanager.GetSecretValueInput, opts ...func(*secretsmanager.Options)) (*secretsmanager.GetSecretValueOutput, error)
}

// Backend resolves secrets through a lazily created client so commands
// that never touch AWS (list, describe) do not load credentials.
type Backend struct {
	region  string
	profile string

	once sync.Once
	api  API
	err  error
}

// New returns a Backend that builds its client from the default chain on
// first use. Empty region/profile fall back to the environment.
func New(region, profile string) *Backend {
	return &Backend{region: region, profile: profile}
}

// NewWithAPI returns a Backend that uses the given client (tests).
func NewWithAPI(api API) *Backend {
	b := &Backend{api: api}
	b.once.Do(func() {})
	return b
}

func (b *Backend) client(ctx context.Context) (API, error) {
	b.once.Do(func() {
		cfg, err := awsutil.LoadConfig(ctx, b.region, b.profile)
		if err != nil {
			b.err = err
			return
		}
		b.api = secretsmanager.NewFromConfig(cfg)
	})
	return b.api, b.err
}

// Resolve fetches key (name or ARN) and returns the whole SecretString or
// the given JSON field. Binary secrets are not supported.
func (b *Backend) Resolve(ctx context.Context, key, field string) (string, error) {
	api, err := b.client(ctx)
	if err != nil {
		return "", err
	}
	out, err := api.GetSecretValue(ctx, &secretsmanager.GetSecretValueInput{
		SecretId:     aws.String(key),
		VersionStage: aws.String("AWSCURRENT"),
	})
	if err != nil {
		var nf *types.ResourceNotFoundException
		if errors.As(err, &nf) {
			return "", fmt.Errorf("awssm %q: %w", key, backend.ErrNotFound)
		}
		return "", fmt.Errorf("awssm %q: %w", key, awsutil.Classify(err))
	}
	if out.SecretString == nil {
		return "", fmt.Errorf("awssm %q: binary secrets are not supported", key)
	}
	v, err := awsutil.Field(*out.SecretString, field)
	if err != nil {
		return "", fmt.Errorf("awssm %q: %w", key, err)
	}
	return v, nil
}
