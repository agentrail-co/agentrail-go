// Copyright 2026 Agentrail. Licensed under the Apache License, Version 2.0.

package gateway

import "fmt"

// ConfigError reports invalid [Verifier] configuration.
type ConfigError struct {
	Problem string
}

func (e *ConfigError) Error() string {
	return "Agentrail gateway configuration: " + e.Problem
}

// ErrorCode identifies why gateway assertion verification failed.
type ErrorCode string

const (
	ErrCodeMalformedToken   ErrorCode = "malformed_token"
	ErrCodeTokenTooLarge    ErrorCode = "token_too_large"
	ErrCodeInvalidAlgorithm ErrorCode = "alg"
	ErrCodeInvalidType      ErrorCode = "typ"
	ErrCodeUnknownKey       ErrorCode = "kid"
	ErrCodeInvalidSignature ErrorCode = "signature"
	ErrCodeInvalidIssuer    ErrorCode = "iss"
	ErrCodeInvalidAudience  ErrorCode = "aud"
	ErrCodeTokenExpired     ErrorCode = "exp"
	ErrCodeTokenNotYetValid ErrorCode = "nbf"
	ErrCodeInvalidClaims    ErrorCode = "claims"
	ErrCodeJWKSFetch        ErrorCode = "jwks_fetch"
	ErrCodeJWKSInvalid      ErrorCode = "jwks_invalid"
)

// VerificationError describes why a gateway assertion could not be verified.
// Error messages never contain raw tokens, keys, or caller identity values.
type VerificationError struct {
	Code    ErrorCode
	Message string
	Err     error
}

func (e *VerificationError) Error() string {
	if e.Message != "" {
		return fmt.Sprintf("Agentrail gateway assertion (%s): %s", e.Code, e.Message)
	}
	return fmt.Sprintf("Agentrail gateway assertion (%s)", e.Code)
}

func (e *VerificationError) Unwrap() error {
	return e.Err
}
