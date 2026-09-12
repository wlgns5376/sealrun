// Package awsutil holds the pieces the AWS backends share: client
// configuration, JSON field extraction and authentication error
// classification.
package awsutil

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"github.com/aws/aws-sdk-go-v2/aws"
	awsconfig "github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/credentials/processcreds"
	"github.com/aws/aws-sdk-go-v2/credentials/ssocreds"
	"github.com/aws/smithy-go"

	"github.com/wlgns5376/sealrun/internal/backend"
)

// LoadConfig builds an aws.Config from the default chain. region and
// profile override the environment/shared config when non-empty.
func LoadConfig(ctx context.Context, region, profile string) (aws.Config, error) {
	var opts []func(*awsconfig.LoadOptions) error
	if region != "" {
		opts = append(opts, awsconfig.WithRegion(region))
	}
	if profile != "" {
		opts = append(opts, awsconfig.WithSharedConfigProfile(profile))
	}
	cfg, err := awsconfig.LoadDefaultConfig(ctx, opts...)
	if err != nil {
		return aws.Config{}, Classify(err)
	}
	return cfg, nil
}

// Field returns raw when field is empty, otherwise the string value of
// that key in the JSON object raw. Non-string values are rejected so a
// number or nested object never ends up in an environment variable by
// accident.
func Field(raw, field string) (string, error) {
	if field == "" {
		return raw, nil
	}
	var obj map[string]json.RawMessage
	if err := json.Unmarshal([]byte(raw), &obj); err != nil {
		return "", fmt.Errorf("field %q: secret is not a JSON object", field)
	}
	v, ok := obj[field]
	if !ok {
		return "", fmt.Errorf("field %q: %w", field, backend.ErrNotFound)
	}
	var s string
	if err := json.Unmarshal(v, &s); err != nil {
		return "", fmt.Errorf("field %q: value is not a string", field)
	}
	return s, nil
}

// authCodes are API error codes that mean the caller is not (or no
// longer) authenticated, as opposed to not authorised.
var authCodes = map[string]bool{
	"ExpiredToken":                true,
	"ExpiredTokenException":       true,
	"InvalidClientTokenId":        true,
	"UnrecognizedClientException": true,
	"InvalidIdentityToken":        true,
	"InvalidSignatureException":   true,
	"SignatureDoesNotMatch":       true,
}

// authHints are substrings that identify credential resolution failures
// raised before any request is sent (missing profile, expired login or
// SSO session, credential_process failure, no provider in the chain).
var authHints = []string{
	"get credentials:",
	"failed to refresh cached credentials",
	"no EC2 IMDS role found",
	"NoCredentialProviders",
	"failed to get shared config profile",
	"please reauthenticate",
	"token has expired",
	"session has expired",
}

// Classify wraps err with backend.ErrAuth when it is an authentication
// failure, so callers can map it to exit 65. Other errors are returned
// unchanged.
func Classify(err error) error {
	if err == nil || errors.Is(err, backend.ErrAuth) {
		return err
	}
	if IsAuth(err) {
		return fmt.Errorf("%w: %w", backend.ErrAuth, err)
	}
	return err
}

// IsAuth reports whether err is an authentication failure.
func IsAuth(err error) bool {
	var pe *processcreds.ProviderError
	var se *ssocreds.InvalidTokenError
	if errors.As(err, &pe) || errors.As(err, &se) {
		return true
	}
	var ae smithy.APIError
	if errors.As(err, &ae) && authCodes[ae.ErrorCode()] {
		return true
	}
	msg := err.Error()
	for _, h := range authHints {
		if strings.Contains(msg, h) {
			return true
		}
	}
	return false
}
