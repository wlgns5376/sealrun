package awsutil

import (
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/aws/aws-sdk-go-v2/credentials/processcreds"
	"github.com/aws/aws-sdk-go-v2/credentials/ssocreds"
	"github.com/aws/smithy-go"

	"github.com/wlgns5376/sealrun/internal/backend"
)

func TestField(t *testing.T) {
	raw := `{"username":"app","password":"p@ss/w0rd+","port":3306,"nested":{"a":1}}`
	tests := []struct {
		name, raw, field, want string
		wantErr                error
		wantMsg                string
	}{
		{"no field", raw, "", raw, nil, ""},
		{"string field", raw, "password", "p@ss/w0rd+", nil, ""},
		{"missing field", raw, "host", "", backend.ErrNotFound, ""},
		{"number field", raw, "port", "", nil, "not a string"},
		{"object field", raw, "nested", "", nil, "not a string"},
		{"not json", "plain-text", "x", "", nil, "not a JSON object"},
		{"array json", "[1,2]", "x", "", nil, "not a JSON object"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, err := Field(tc.raw, tc.field)
			if tc.wantErr != nil && !errors.Is(err, tc.wantErr) {
				t.Fatalf("err = %v, want %v", err, tc.wantErr)
			}
			if tc.wantMsg != "" {
				if err == nil || !strings.Contains(err.Error(), tc.wantMsg) {
					t.Fatalf("err = %v, want containing %q", err, tc.wantMsg)
				}
				return
			}
			if tc.wantErr == nil && err != nil {
				t.Fatalf("unexpected err: %v", err)
			}
			if got != tc.want {
				t.Fatalf("got %q, want %q", got, tc.want)
			}
		})
	}
}

type apiErr struct{ code string }

func (e apiErr) Error() string        { return "api error " + e.code }
func (e apiErr) ErrorCode() string    { return e.code }
func (e apiErr) ErrorMessage() string { return e.code }
func (e apiErr) ErrorFault() smithy.ErrorFault {
	return smithy.FaultClient
}

var _ smithy.APIError = apiErr{}

func TestClassify(t *testing.T) {
	tests := []struct {
		name string
		err  error
		auth bool
	}{
		{"nil", nil, false},
		{"ExpiredToken code", apiErr{"ExpiredToken"}, true},
		{"ExpiredTokenException code", apiErr{"ExpiredTokenException"}, true},
		{"UnrecognizedClientException code", apiErr{"UnrecognizedClientException"}, true},
		{"InvalidClientTokenId code", apiErr{"InvalidClientTokenId"}, true},
		{"wrapped api code", fmt.Errorf("operation error: %w", apiErr{"ExpiredTokenException"}), true},
		{"AccessDenied is not auth", apiErr{"AccessDeniedException"}, false},
		{"Throttling is not auth", apiErr{"ThrottlingException"}, false},
		{"process creds", &processcreds.ProviderError{Err: errors.New("exit status 255")}, true},
		{"sso token", &ssocreds.InvalidTokenError{Err: errors.New("expired")}, true},
		{"login session expired", errors.New("operation error SecretsManager: GetSecretValue, get identity: get credentials: failed to refresh cached credentials, validate login token: login session has expired, please reauthenticate"), true},
		{"no providers", errors.New("failed to refresh cached credentials, no EC2 IMDS role found, operation error ec2imds: GetMetadata"), true},
		{"missing profile", errors.New("failed to get shared config profile, nope"), true},
		{"plain network error", errors.New("dial tcp: i/o timeout"), false},
		{"not found is not auth", backend.ErrNotFound, false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := Classify(tc.err)
			if tc.err == nil {
				if got != nil {
					t.Fatalf("got %v, want nil", got)
				}
				return
			}
			if errors.Is(got, backend.ErrAuth) != tc.auth {
				t.Fatalf("IsAuth = %v, want %v (err %v)", !tc.auth, tc.auth, got)
			}
			if !errors.Is(got, tc.err) {
				t.Fatalf("classified error must wrap original: %v", got)
			}
		})
	}
	// Classifying twice must not double-wrap.
	once := Classify(apiErr{"ExpiredToken"})
	if twice := Classify(once); twice != once {
		t.Fatalf("double wrap: %v", twice)
	}
}
