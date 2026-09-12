package ssm

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/ssm"
	"github.com/aws/aws-sdk-go-v2/service/ssm/types"
	"github.com/aws/smithy-go"

	"github.com/wlgns5376/sealrun/internal/backend"
)

type fakeAPI struct {
	in  *ssm.GetParameterInput
	out *ssm.GetParameterOutput
	err error
}

func (f *fakeAPI) GetParameter(_ context.Context, in *ssm.GetParameterInput, _ ...func(*ssm.Options)) (*ssm.GetParameterOutput, error) {
	f.in = in
	return f.out, f.err
}

func param(v string) *ssm.GetParameterOutput {
	return &ssm.GetParameterOutput{Parameter: &types.Parameter{Value: aws.String(v)}}
}

func TestResolve(t *testing.T) {
	tests := []struct {
		name    string
		out     *ssm.GetParameterOutput
		err     error
		field   string
		want    string
		wantErr error
		wantMsg string
	}{
		{"whole value", param("flag-value-1"), nil, "", "flag-value-1", nil, ""},
		{"json field", param(`{"token":"abcdefgh"}`), nil, "token", "abcdefgh", nil, ""},
		{"missing field", param(`{"a":"b"}`), nil, "token", "", backend.ErrNotFound, ""},
		{"empty parameter", &ssm.GetParameterOutput{}, nil, "", "", nil, "empty parameter"},
		{"not found", nil, &types.ParameterNotFound{Message: aws.String("nope")}, "", "", backend.ErrNotFound, ""},
		{"expired token", nil, &smithy.GenericAPIError{Code: "ExpiredTokenException"}, "", "", backend.ErrAuth, ""},
		{"access denied", nil, &smithy.GenericAPIError{Code: "AccessDeniedException"}, "", "", nil, "AccessDenied"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			f := &fakeAPI{out: tc.out, err: tc.err}
			got, err := NewWithAPI(f).Resolve(context.Background(), "/dev/flags/x", tc.field)
			if aws.ToString(f.in.Name) != "/dev/flags/x" || !aws.ToBool(f.in.WithDecryption) {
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

func TestLazyClientAuthFailure(t *testing.T) {
	t.Setenv("AWS_ACCESS_KEY_ID", "")
	t.Setenv("AWS_SECRET_ACCESS_KEY", "")
	t.Setenv("AWS_PROFILE", "")
	t.Setenv("AWS_SHARED_CREDENTIALS_FILE", "/nonexistent/credentials")
	t.Setenv("AWS_CONFIG_FILE", "/nonexistent/config")
	t.Setenv("AWS_EC2_METADATA_DISABLED", "true")
	t.Setenv("AWS_CONTAINER_CREDENTIALS_RELATIVE_URI", "")
	_, err := New("ap-northeast-2").Resolve(context.Background(), "x", "")
	if !errors.Is(err, backend.ErrAuth) {
		t.Fatalf("err = %v, want ErrAuth", err)
	}
}
