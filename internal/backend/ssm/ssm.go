// Package ssm resolves secrets from AWS SSM Parameter Store. Parameters
// are always fetched with decryption; field selects a key inside a JSON
// parameter value.
package ssm

import (
	"context"
	"errors"
	"fmt"
	"sync"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/ssm"
	"github.com/aws/aws-sdk-go-v2/service/ssm/types"

	"github.com/wlgns5376/sealrun/internal/backend"
	"github.com/wlgns5376/sealrun/internal/backend/awsutil"
)

// API is the subset of the SSM client the backend uses.
type API interface {
	GetParameter(ctx context.Context, in *ssm.GetParameterInput, opts ...func(*ssm.Options)) (*ssm.GetParameterOutput, error)
}

// Backend resolves parameters through a lazily created client.
type Backend struct {
	region string

	once sync.Once
	api  API
	err  error
}

// New returns a Backend that builds its client from the default chain on
// first use. An empty region falls back to the environment.
func New(region string) *Backend { return &Backend{region: region} }

// NewWithAPI returns a Backend that uses the given client (tests).
func NewWithAPI(api API) *Backend {
	b := &Backend{api: api}
	b.once.Do(func() {})
	return b
}

func (b *Backend) client(ctx context.Context) (API, error) {
	b.once.Do(func() {
		cfg, err := awsutil.LoadConfig(ctx, b.region, "")
		if err != nil {
			b.err = err
			return
		}
		b.api = ssm.NewFromConfig(cfg)
	})
	return b.api, b.err
}

// Resolve fetches the parameter key and returns its decrypted value or
// the given JSON field.
func (b *Backend) Resolve(ctx context.Context, key, field string) (string, error) {
	api, err := b.client(ctx)
	if err != nil {
		return "", err
	}
	out, err := api.GetParameter(ctx, &ssm.GetParameterInput{
		Name:           aws.String(key),
		WithDecryption: aws.Bool(true),
	})
	if err != nil {
		var nf *types.ParameterNotFound
		if errors.As(err, &nf) {
			return "", fmt.Errorf("ssm %q: %w", key, backend.ErrNotFound)
		}
		return "", fmt.Errorf("ssm %q: %w", key, awsutil.Classify(err))
	}
	if out.Parameter == nil || out.Parameter.Value == nil {
		return "", fmt.Errorf("ssm %q: empty parameter", key)
	}
	v, err := awsutil.Field(*out.Parameter.Value, field)
	if err != nil {
		return "", fmt.Errorf("ssm %q: %w", key, err)
	}
	return v, nil
}
