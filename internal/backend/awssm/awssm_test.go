package awssm

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/secretsmanager"
	"github.com/aws/aws-sdk-go-v2/service/secretsmanager/types"
	"github.com/aws/smithy-go"

	"github.com/wlgns5376/sealrun/internal/backend"
)

type fakeAPI struct {
	in  *secretsmanager.GetSecretValueInput
	out *secretsmanager.GetSecretValueOutput
	err error
}

func (f *fakeAPI) GetSecretValue(_ context.Context, in *secretsmanager.GetSecretValueInput, _ ...func(*secretsmanager.Options)) (*secretsmanager.GetSecretValueOutput, error) {
	f.in = in
	return f.out, f.err
}

func TestResolve(t *testing.T) {
	expired := &smithy.GenericAPIError{Code: "ExpiredTokenException", Message: "The security token included in the request is expired"}
	tests := []struct {
		name    string
		out     *secretsmanager.GetSecretValueOutput
		err     error
		field   string
		want    string
		wantErr error
		wantMsg string
	}{
		{"whole string", &secretsmanager.GetSecretValueOutput{SecretString: aws.String("hunter22")}, nil, "", "hunter22", nil, ""},
		{"json field", &secretsmanager.GetSecretValueOutput{SecretString: aws.String(`{"password":"p@ss","user":"u"}`)}, nil, "password", "p@ss", nil, ""},
		{"missing field", &secretsmanager.GetSecretValueOutput{SecretString: aws.String(`{"user":"u"}`)}, nil, "password", "", backend.ErrNotFound, ""},
		{"binary", &secretsmanager.GetSecretValueOutput{SecretBinary: []byte{1}}, nil, "", "", nil, "binary"},
		{"not found", nil, &types.ResourceNotFoundException{Message: aws.String("nope")}, "", "", backend.ErrNotFound, ""},
		{"expired token", nil, expired, "", "", backend.ErrAuth, ""},
		{"access denied", nil, &smithy.GenericAPIError{Code: "AccessDeniedException"}, "", "", nil, "AccessDenied"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			f := &fakeAPI{out: tc.out, err: tc.err}
			got, err := NewWithAPI(f).Resolve(context.Background(), "prod/db", tc.field)
			if aws.ToString(f.in.SecretId) != "prod/db" || aws.ToString(f.in.VersionStage) != "AWSCURRENT" {
				t.Fatalf("bad input: %+v", f.in)
			}
			if tc.wantErr != nil {
				if !errors.Is(err, tc.wantErr) {
					t.Fatalf("err = %v, want %v", err, tc.wantErr)
				}
				return
			}
			if tc.wantMsg != "" {
				if err == nil || !strings.Contains(err.Error(), tc.wantMsg) {
					t.Fatalf("err = %v, want containing %q", err, tc.wantMsg)
				}
				if errors.Is(err, backend.ErrAuth) {
					t.Fatalf("must not be classified as auth: %v", err)
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected err: %v", err)
			}
			if got != tc.want {
				t.Fatalf("got %q, want %q", got, tc.want)
			}
		})
	}
}

// TestLazyClientAuthFailure exercises the real client path with no
// credentials available: the failure must be classified as ErrAuth.
func TestLazyClientAuthFailure(t *testing.T) {
	t.Setenv("AWS_ACCESS_KEY_ID", "")
	t.Setenv("AWS_SECRET_ACCESS_KEY", "")
	t.Setenv("AWS_PROFILE", "")
	t.Setenv("AWS_SHARED_CREDENTIALS_FILE", "/nonexistent/credentials")
	t.Setenv("AWS_CONFIG_FILE", "/nonexistent/config")
	t.Setenv("AWS_EC2_METADATA_DISABLED", "true")
	t.Setenv("AWS_CONTAINER_CREDENTIALS_RELATIVE_URI", "")
	b := New("ap-northeast-2", "")
	_, err := b.Resolve(context.Background(), "x", "")
	if !errors.Is(err, backend.ErrAuth) {
		t.Fatalf("err = %v, want ErrAuth", err)
	}
	// Missing profile is also an auth problem, surfaced at config load.
	_, err = New("ap-northeast-2", "no-such-profile").Resolve(context.Background(), "x", "")
	if !errors.Is(err, backend.ErrAuth) {
		t.Fatalf("missing profile: err = %v, want ErrAuth", err)
	}
}
