// Copyright 2026 Agentrail. Licensed under the Apache License, Version 2.0.

package gateway

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"math/big"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Wire protocol constants defined by the Agent Gateway contract.
const (
	JWKSPath        = "/.well-known/gateway-jwks.json"
	AssertionHeader = "X-Agentrail-Gateway-Assertion"
	JWSType         = "gw+jwt"
	Algorithm       = "ES256"

	BaggageKeySession  = "ar.session"
	BaggageKeyGrant    = "ar.grant"
	BaggageKeyAgent    = "ar.agent"
	BaggageKeyCustomer = "ar.customer"
)

const (
	defaultClockSkew       = 30 * time.Second
	defaultCacheTTL        = 60 * time.Second
	defaultRefreshCooldown = 10 * time.Second
	defaultFailureBackoff  = time.Second
	defaultHTTPTimeout     = 5 * time.Second

	minCacheControlTTL = 10 * time.Second
	maxCacheControlTTL = 300 * time.Second

	maxTokenBytes     = 16 * 1024
	maxHeaderPeekSize = 4 * 1024
	maxJWKSBytes      = 64 * 1024
	maxKIDBytes       = 256
	es256SigBytes     = 64
	p256CoordBytes    = 32
)

// Config configures a [Verifier].
type Config struct {
	// Issuer is the exact HTTPS origin of the Agent Gateway (scheme, host, and
	// optional non-default port, with no path or trailing slash).
	Issuer string
	// Audience is the exact upstream origin of this server (no path or trailing
	// slash).
	Audience string
	// JWKSURL optionally overrides the JWKS endpoint. When empty it defaults to
	// Issuer + JWKSPath. It is never read from the token.
	JWKSURL string
	// ClockSkew is the leeway allowed when checking exp, iat, and nbf.
	// Defaults to 30 seconds.
	ClockSkew time.Duration
	// CacheTTL is the fallback JWKS cache lifetime when the server omits
	// Cache-Control: max-age. Defaults to 60 seconds.
	CacheTTL time.Duration
	// RefreshCooldown is the minimum interval between forced JWKS refreshes
	// triggered by unknown key IDs. Defaults to 10 seconds.
	RefreshCooldown time.Duration
	// HTTPClient is used to fetch the JWKS document. A shallow copy is made so
	// redirects are always rejected and a default 5 second timeout applies when
	// Timeout is zero.
	HTTPClient *http.Client
	// Now overrides the clock used for token validation and cache expiry.
	// Defaults to time.Now.
	Now func() time.Time
}

// VerifiedClaims holds the cryptographically verified claims of a gateway
// assertion.
//
// AgentIdentityID may be empty when an assertion comes from a gateway version
// that predates the claim; [Read] treats such assertions as unproven.
type VerifiedClaims struct {
	Issuer             string
	Audience           string
	Subject            string
	UserID             string
	AgentID            string
	AgentIdentityID    string
	AgentGrade         string
	VerificationMethod string
	GrantID            string
	SessionHash        string
	Scopes             []string
	JTI                string
	IssuedAt           time.Time
	ExpiresAt          time.Time
}

type jwksFlight struct {
	done chan struct{}
	keys map[string]*ecdsa.PublicKey
	err  error
}

// Verifier verifies Agent Gateway ES256 JWS assertions using cached JWKS keys.
// A Verifier is safe for concurrent use by multiple goroutines.
type Verifier struct {
	issuer          string
	audience        string
	jwksURL         string
	clockSkew       time.Duration
	cacheTTL        time.Duration
	refreshCooldown time.Duration
	client          http.Client
	now             func() time.Time

	mu                 sync.Mutex
	keys               map[string]*ecdsa.PublicKey
	expiresAt          time.Time
	lastUnknownRefresh time.Time
	lastFetchFailure   time.Time
	lastFetchErr       error
	inFlight           *jwksFlight
}

// NewVerifier validates cfg and constructs a [Verifier].
func NewVerifier(cfg Config) (*Verifier, error) {
	if err := validateOrigin(cfg.Issuer, true); err != nil {
		return nil, &ConfigError{Problem: "Issuer " + err.Error()}
	}
	if err := validateOrigin(cfg.Audience, false); err != nil {
		return nil, &ConfigError{Problem: "Audience " + err.Error()}
	}
	jwksURL := cfg.JWKSURL
	if jwksURL == "" {
		jwksURL = cfg.Issuer + JWKSPath
	} else if err := validateJWKSURL(jwksURL); err != nil {
		return nil, &ConfigError{Problem: "JWKSURL " + err.Error()}
	}

	clockSkew := cfg.ClockSkew
	if clockSkew == 0 {
		clockSkew = defaultClockSkew
	}
	if clockSkew < 0 {
		return nil, &ConfigError{Problem: "ClockSkew must not be negative"}
	}

	cacheTTL := cfg.CacheTTL
	if cacheTTL == 0 {
		cacheTTL = defaultCacheTTL
	}
	if cacheTTL < 0 {
		return nil, &ConfigError{Problem: "CacheTTL must not be negative"}
	}

	refreshCooldown := cfg.RefreshCooldown
	if refreshCooldown == 0 {
		refreshCooldown = defaultRefreshCooldown
	}
	if refreshCooldown < 0 {
		return nil, &ConfigError{Problem: "RefreshCooldown must not be negative"}
	}

	var client http.Client
	if cfg.HTTPClient != nil {
		client = *cfg.HTTPClient
	}
	if client.Timeout == 0 {
		client.Timeout = defaultHTTPTimeout
	}
	// Never follow redirects from a JWKS endpoint.
	client.CheckRedirect = func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	}

	nowFn := cfg.Now
	if nowFn == nil {
		nowFn = time.Now
	}

	return &Verifier{
		issuer:          cfg.Issuer,
		audience:        cfg.Audience,
		jwksURL:         jwksURL,
		clockSkew:       clockSkew,
		cacheTTL:        cacheTTL,
		refreshCooldown: refreshCooldown,
		client:          client,
		now:             nowFn,
	}, nil
}

// Verify extracts and verifies the gateway assertion from headers.
//
// It checks X-Agentrail-Gateway-Assertion first and falls back to
// Authorization: Bearer <token> only when X-Agentrail-Gateway-Assertion is
// absent. Any token in X-Agentrail-Gateway-Assertion (including one with a
// wrong typ) fails closed with a [*VerificationError]. When falling back to
// Authorization: Bearer, a token whose protected header does not declare
// typ "gw+jwt" (for example an opaque application token or the application's
// own OAuth/OIDC JWT with typ "JWT" or "at+jwt") is treated as the
// application's own credential and returns (nil, nil). When no gateway
// assertion is present, Verify returns (nil, nil). When a gateway assertion is
// present and invalid, Verify fails closed and returns a [*VerificationError].
func (v *Verifier) Verify(ctx context.Context, headers http.Header) (*VerifiedClaims, error) {
	if assertionVals := headerValues(headers, AssertionHeader); len(assertionVals) > 0 {
		if len(assertionVals) > 1 {
			return nil, &VerificationError{
				Code:    ErrCodeMalformedToken,
				Message: "multiple gateway assertion headers",
			}
		}
		raw := strings.TrimSpace(assertionVals[0])
		if raw == "" {
			return nil, &VerificationError{
				Code:    ErrCodeMalformedToken,
				Message: "empty gateway assertion header",
			}
		}
		return v.VerifyToken(ctx, raw)
	}

	authVals := headerValues(headers, "Authorization")
	if len(authVals) == 0 {
		return nil, nil
	}
	if len(authVals) > 1 {
		for _, val := range authVals {
			if tok, ok := parseBearerToken(val); ok && looksLikeGatewayAssertion(tok) {
				return nil, &VerificationError{
					Code:    ErrCodeMalformedToken,
					Message: "multiple authorization headers carrying a gateway assertion",
				}
			}
		}
		return nil, nil
	}

	token, ok := parseBearerToken(authVals[0])
	if !ok || !looksLikeGatewayAssertion(token) {
		return nil, nil
	}
	return v.VerifyToken(ctx, token)
}

// VerifyToken verifies a compact JWS gateway assertion string directly.
func (v *Verifier) VerifyToken(ctx context.Context, token string) (*VerifiedClaims, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if token == "" {
		return nil, &VerificationError{Code: ErrCodeMalformedToken, Message: "empty token"}
	}
	if len(token) > maxTokenBytes {
		return nil, &VerificationError{Code: ErrCodeTokenTooLarge, Message: "token exceeds 16 KiB limit"}
	}

	headerB64, payloadB64, sigB64, ok := splitCompactJWS(token)
	if !ok || headerB64 == "" || payloadB64 == "" ||
		!isBase64URL(headerB64) || !isBase64URL(payloadB64) || !isBase64URL(sigB64) {
		return nil, &VerificationError{Code: ErrCodeMalformedToken, Message: "expected compact 3-segment JWS"}
	}

	headerBytes, err := base64.RawURLEncoding.Strict().DecodeString(headerB64)
	if err != nil {
		return nil, &VerificationError{Code: ErrCodeMalformedToken, Message: "invalid JWS header encoding"}
	}
	headerMap, err := decodeStrictJSONObject(headerBytes)
	if err != nil {
		return nil, &VerificationError{Code: ErrCodeMalformedToken, Message: "invalid JWS header JSON"}
	}

	alg, ok := rawJSONString(headerMap["alg"])
	if !ok || alg != Algorithm {
		return nil, &VerificationError{Code: ErrCodeInvalidAlgorithm, Message: "unsupported JWS algorithm"}
	}
	typ, ok := rawJSONString(headerMap["typ"])
	if !ok || typ != JWSType {
		return nil, &VerificationError{Code: ErrCodeInvalidType, Message: "unexpected JWS type"}
	}
	kid, ok := rawJSONString(headerMap["kid"])
	if !ok || kid == "" || len(kid) > maxKIDBytes || containsControlOrSpace(kid) {
		return nil, &VerificationError{Code: ErrCodeUnknownKey, Message: "missing or invalid key id"}
	}
	if _, hasCrit := headerMap["crit"]; hasCrit {
		return nil, &VerificationError{Code: ErrCodeMalformedToken, Message: "unsupported critical header extension"}
	}

	sigBytes, err := base64.RawURLEncoding.Strict().DecodeString(sigB64)
	if err != nil || len(sigBytes) != es256SigBytes {
		return nil, &VerificationError{Code: ErrCodeInvalidSignature, Message: "invalid ES256 signature encoding"}
	}

	pubKey, err := v.lookupKey(ctx, kid)
	if err != nil {
		return nil, err
	}

	signingInput := make([]byte, len(headerB64)+1+len(payloadB64))
	copy(signingInput, headerB64)
	signingInput[len(headerB64)] = '.'
	copy(signingInput[len(headerB64)+1:], payloadB64)
	digest := sha256.Sum256(signingInput)

	r := new(big.Int).SetBytes(sigBytes[:p256CoordBytes])
	s := new(big.Int).SetBytes(sigBytes[p256CoordBytes:])
	if r.Sign() <= 0 || s.Sign() <= 0 || !ecdsa.Verify(pubKey, digest[:], r, s) {
		return nil, &VerificationError{Code: ErrCodeInvalidSignature, Message: "signature verification failed"}
	}

	payloadBytes, err := base64.RawURLEncoding.Strict().DecodeString(payloadB64)
	if err != nil {
		return nil, &VerificationError{Code: ErrCodeMalformedToken, Message: "invalid JWS payload encoding"}
	}
	payloadMap, err := decodeStrictJSONObject(payloadBytes)
	if err != nil {
		return nil, &VerificationError{Code: ErrCodeMalformedToken, Message: "invalid JWS payload JSON"}
	}

	return v.validateClaims(payloadMap)
}

func (v *Verifier) validateClaims(payload map[string]json.RawMessage) (*VerifiedClaims, error) {
	iss, ok := rawJSONString(payload["iss"])
	if !ok || iss != v.issuer {
		return nil, &VerificationError{Code: ErrCodeInvalidIssuer, Message: "issuer mismatch"}
	}
	aud, ok := rawJSONString(payload["aud"])
	if !ok || aud != v.audience {
		return nil, &VerificationError{Code: ErrCodeInvalidAudience, Message: "audience mismatch"}
	}

	now := v.now().UTC()

	expSec, ok := parseNumericDate(payload["exp"])
	if !ok {
		return nil, &VerificationError{Code: ErrCodeInvalidClaims, Message: "missing or invalid exp claim"}
	}
	expTime := time.Unix(expSec, 0).UTC()
	if !now.Before(expTime.Add(v.clockSkew)) {
		return nil, &VerificationError{Code: ErrCodeTokenExpired, Message: "assertion has expired"}
	}

	iatSec, ok := parseNumericDate(payload["iat"])
	if !ok {
		return nil, &VerificationError{Code: ErrCodeInvalidClaims, Message: "missing or invalid iat claim"}
	}
	iatTime := time.Unix(iatSec, 0).UTC()
	if iatTime.After(now.Add(v.clockSkew)) {
		return nil, &VerificationError{Code: ErrCodeTokenNotYetValid, Message: "assertion issued in the future"}
	}
	if !expTime.After(iatTime) {
		return nil, &VerificationError{Code: ErrCodeInvalidClaims, Message: "exp must be after iat"}
	}

	if rawNBF, hasNBF := payload["nbf"]; hasNBF {
		nbfSec, ok := parseNumericDate(rawNBF)
		if !ok {
			return nil, &VerificationError{Code: ErrCodeInvalidClaims, Message: "invalid nbf claim"}
		}
		if time.Unix(nbfSec, 0).UTC().After(now.Add(v.clockSkew)) {
			return nil, &VerificationError{Code: ErrCodeTokenNotYetValid, Message: "assertion is not yet valid"}
		}
	}

	sub, ok := requiredNonEmptyString(payload, "sub")
	if !ok {
		return nil, &VerificationError{Code: ErrCodeInvalidClaims, Message: "missing or invalid sub claim"}
	}
	userID, ok := requiredNonEmptyString(payload, "user_id")
	if !ok {
		return nil, &VerificationError{Code: ErrCodeInvalidClaims, Message: "missing or invalid user_id claim"}
	}
	agentID, ok := requiredNonEmptyString(payload, "agent_id")
	if !ok {
		return nil, &VerificationError{Code: ErrCodeInvalidClaims, Message: "missing or invalid agent_id claim"}
	}
	agentGrade, ok := requiredNonEmptyString(payload, "agent_grade")
	if !ok {
		return nil, &VerificationError{Code: ErrCodeInvalidClaims, Message: "missing or invalid agent_grade claim"}
	}
	verificationMethod, ok := requiredNonEmptyString(payload, "verification_method")
	if !ok {
		return nil, &VerificationError{Code: ErrCodeInvalidClaims, Message: "missing or invalid verification_method claim"}
	}
	grantID, ok := requiredNonEmptyString(payload, "grant_id")
	if !ok {
		return nil, &VerificationError{Code: ErrCodeInvalidClaims, Message: "missing or invalid grant_id claim"}
	}
	sessionHash, ok := requiredNonEmptyString(payload, "session_hash")
	if !ok {
		return nil, &VerificationError{Code: ErrCodeInvalidClaims, Message: "missing or invalid session_hash claim"}
	}
	jti, ok := requiredNonEmptyString(payload, "jti")
	if !ok {
		return nil, &VerificationError{Code: ErrCodeInvalidClaims, Message: "missing or invalid jti claim"}
	}

	rawScope, hasScope := payload["scope"]
	if !hasScope {
		return nil, &VerificationError{Code: ErrCodeInvalidClaims, Message: "missing scope claim"}
	}
	scopeStr, ok := rawJSONString(rawScope)
	if !ok || strings.ContainsRune(scopeStr, 0) {
		return nil, &VerificationError{Code: ErrCodeInvalidClaims, Message: "invalid scope claim"}
	}

	var agentIdentityID string
	if rawAgentIdentity, hasAgentIdentity := payload["agent_identity_id"]; hasAgentIdentity {
		id, ok := rawJSONString(rawAgentIdentity)
		if !ok || id == "" || strings.ContainsRune(id, 0) {
			return nil, &VerificationError{Code: ErrCodeInvalidClaims, Message: "invalid agent_identity_id claim"}
		}
		agentIdentityID = id
	}

	return &VerifiedClaims{
		Issuer:             iss,
		Audience:           aud,
		Subject:            sub,
		UserID:             userID,
		AgentID:            agentID,
		AgentIdentityID:    agentIdentityID,
		AgentGrade:         agentGrade,
		VerificationMethod: verificationMethod,
		GrantID:            grantID,
		SessionHash:        sessionHash,
		Scopes:             splitScopes(scopeStr),
		JTI:                jti,
		IssuedAt:           iatTime,
		ExpiresAt:          expTime,
	}, nil
}

func (v *Verifier) lookupKey(ctx context.Context, kid string) (*ecdsa.PublicKey, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	v.mu.Lock()
	now := v.now()
	cacheFresh := v.keys != nil && now.Before(v.expiresAt)
	if cacheFresh {
		if key, ok := v.keys[kid]; ok {
			v.mu.Unlock()
			return key, nil
		}
		if v.inFlight == nil && !v.lastUnknownRefresh.IsZero() && now.Sub(v.lastUnknownRefresh) < v.refreshCooldown {
			v.mu.Unlock()
			return nil, &VerificationError{Code: ErrCodeUnknownKey, Message: "unknown key id"}
		}
	} else if v.inFlight == nil && !v.lastFetchFailure.IsZero() && now.Sub(v.lastFetchFailure) < defaultFailureBackoff {
		lastErr := v.lastFetchErr
		v.mu.Unlock()
		return nil, &VerificationError{
			Code:    ErrCodeJWKSFetch,
			Message: "JWKS refresh backed off after recent failure",
			Err:     lastErr,
		}
	}

	flight := v.inFlight
	if flight == nil {
		unknownTriggered := cacheFresh
		if unknownTriggered {
			v.lastUnknownRefresh = now
		}
		flight = &jwksFlight{done: make(chan struct{})}
		v.inFlight = flight

		fetchTimeout := v.client.Timeout
		if fetchTimeout <= 0 {
			fetchTimeout = defaultHTTPTimeout
		}
		fetchCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), fetchTimeout)
		go func() {
			defer cancel()
			v.runFlight(fetchCtx, flight, kid, unknownTriggered)
		}()
	}
	v.mu.Unlock()

	select {
	case <-flight.done:
		if flight.err != nil {
			return nil, flight.err
		}
		if key, ok := flight.keys[kid]; ok {
			return key, nil
		}
		return nil, &VerificationError{Code: ErrCodeUnknownKey, Message: "unknown key id"}
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

func (v *Verifier) runFlight(
	fetchCtx context.Context,
	flight *jwksFlight,
	kid string,
	unknownTriggered bool,
) {
	var (
		keys map[string]*ecdsa.PublicKey
		ttl  time.Duration
		err  error
	)
	defer func() {
		v.mu.Lock()
		if err == nil && keys != nil {
			fetchedAt := v.now()
			v.keys = keys
			v.expiresAt = fetchedAt.Add(ttl)
			v.lastFetchFailure = time.Time{}
			v.lastFetchErr = nil
			if _, ok := keys[kid]; !ok {
				v.lastUnknownRefresh = fetchedAt
			}
		} else {
			if err == nil {
				err = &VerificationError{Code: ErrCodeJWKSFetch, Message: "JWKS fetch aborted"}
			}
			if !unknownTriggered {
				failedAt := v.now()
				if v.keys != nil && !failedAt.Before(v.expiresAt) {
					v.keys = nil
				}
				v.lastFetchFailure = failedAt
				v.lastFetchErr = err
			}
		}
		flight.keys = keys
		flight.err = err
		if v.inFlight == flight {
			v.inFlight = nil
		}
		close(flight.done)
		v.mu.Unlock()
	}()

	keys, ttl, err = v.fetchJWKS(fetchCtx)
}

func (v *Verifier) fetchJWKS(ctx context.Context) (map[string]*ecdsa.PublicKey, time.Duration, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, v.jwksURL, nil)
	if err != nil {
		return nil, 0, &VerificationError{Code: ErrCodeJWKSFetch, Message: "failed to construct JWKS request", Err: err}
	}
	req.Header.Set("Accept", "application/json")

	resp, err := v.client.Do(req)
	if err != nil {
		return nil, 0, &VerificationError{Code: ErrCodeJWKSFetch, Message: "failed to fetch JWKS", Err: err}
	}
	defer resp.Body.Close()

	if resp.StatusCode >= 300 && resp.StatusCode < 400 {
		return nil, 0, &VerificationError{Code: ErrCodeJWKSFetch, Message: "JWKS redirects are rejected"}
	}
	if resp.StatusCode != http.StatusOK {
		return nil, 0, &VerificationError{
			Code:    ErrCodeJWKSFetch,
			Message: fmt.Sprintf("JWKS endpoint returned HTTP %d", resp.StatusCode),
		}
	}

	body, err := io.ReadAll(io.LimitReader(resp.Body, maxJWKSBytes+1))
	if err != nil {
		return nil, 0, &VerificationError{Code: ErrCodeJWKSFetch, Message: "failed to read JWKS body", Err: err}
	}
	if len(body) > maxJWKSBytes {
		return nil, 0, &VerificationError{Code: ErrCodeJWKSInvalid, Message: "JWKS response exceeds 64 KiB limit"}
	}

	keys, err := parseJWKS(body)
	if err != nil {
		return nil, 0, err
	}

	ttl := v.cacheTTL
	if maxAge, ok := parseCacheControlMaxAge(resp.Header.Values("Cache-Control")); ok {
		ttl = clampDuration(maxAge, minCacheControlTTL, maxCacheControlTTL)
	}
	return keys, ttl, nil
}

type jwksDocument struct {
	Keys []jwkEntry `json:"keys"`
}

type jwkEntry struct {
	KID string `json:"kid"`
	KTY string `json:"kty"`
	CRV string `json:"crv"`
	X   string `json:"x"`
	Y   string `json:"y"`
	Use string `json:"use"`
	Alg string `json:"alg"`
}

func parseJWKS(body []byte) (map[string]*ecdsa.PublicKey, error) {
	dec := json.NewDecoder(bytes.NewReader(body))
	var doc jwksDocument
	if err := dec.Decode(&doc); err != nil {
		return nil, &VerificationError{Code: ErrCodeJWKSInvalid, Message: "invalid JWKS JSON"}
	}
	var trailing any
	if err := dec.Decode(&trailing); err != io.EOF {
		return nil, &VerificationError{Code: ErrCodeJWKSInvalid, Message: "trailing data in JWKS JSON"}
	}
	if doc.Keys == nil {
		return nil, &VerificationError{Code: ErrCodeJWKSInvalid, Message: "JWKS missing keys array"}
	}

	keys := make(map[string]*ecdsa.PublicKey, len(doc.Keys))
	for _, entry := range doc.Keys {
		if entry.KID == "" || len(entry.KID) > maxKIDBytes || containsControlOrSpace(entry.KID) {
			continue
		}
		if entry.KTY != "EC" || entry.CRV != "P-256" {
			continue
		}
		if entry.Use != "" && entry.Use != "sig" {
			continue
		}
		if entry.Alg != "" && entry.Alg != Algorithm {
			continue
		}
		if !isBase64URL(entry.X) || !isBase64URL(entry.Y) {
			continue
		}
		xBytes, err := base64.RawURLEncoding.Strict().DecodeString(entry.X)
		if err != nil || len(xBytes) != p256CoordBytes {
			continue
		}
		yBytes, err := base64.RawURLEncoding.Strict().DecodeString(entry.Y)
		if err != nil || len(yBytes) != p256CoordBytes {
			continue
		}
		var uncompressed [1 + 2*p256CoordBytes]byte
		uncompressed[0] = 0x04
		copy(uncompressed[1:1+p256CoordBytes], xBytes)
		copy(uncompressed[1+p256CoordBytes:], yBytes)
		pub, err := ecdsa.ParseUncompressedPublicKey(elliptic.P256(), uncompressed[:])
		if err != nil {
			continue
		}
		if _, exists := keys[entry.KID]; !exists {
			keys[entry.KID] = pub
		}
	}
	return keys, nil
}

func parseCacheControlMaxAge(values []string) (time.Duration, bool) {
	for _, header := range values {
		for _, part := range strings.Split(header, ",") {
			directive := strings.TrimSpace(part)
			name, rawVal, ok := strings.Cut(directive, "=")
			if !ok {
				continue
			}
			if !strings.EqualFold(strings.TrimSpace(name), "max-age") {
				continue
			}
			rawVal = strings.TrimSpace(rawVal)
			if len(rawVal) >= 2 && rawVal[0] == '"' && rawVal[len(rawVal)-1] == '"' {
				rawVal = rawVal[1 : len(rawVal)-1]
			}
			if rawVal == "" || !allDigits(rawVal) {
				continue
			}
			secs, err := strconv.ParseInt(rawVal, 10, 64)
			if err != nil {
				// Overflow of a very large positive integer clamps to maxCacheControlTTL.
				if errors.Is(err, strconv.ErrRange) {
					return maxCacheControlTTL, true
				}
				continue
			}
			if secs > int64(maxCacheControlTTL/time.Second) {
				return maxCacheControlTTL, true
			}
			return time.Duration(secs) * time.Second, true
		}
	}
	return 0, false
}

func clampDuration(d, minD, maxD time.Duration) time.Duration {
	if d < minD {
		return minD
	}
	if d > maxD {
		return maxD
	}
	return d
}

func validateOrigin(raw string, requireHTTPS bool) error {
	if raw == "" {
		return errors.New("is required")
	}
	if containsControlOrSpace(raw) {
		return errors.New("must be a canonical origin without whitespace")
	}
	u, err := url.Parse(raw)
	if err != nil {
		return errors.New("must be a valid origin URL")
	}
	if requireHTTPS {
		if u.Scheme != "https" {
			return errors.New("must use https")
		}
	} else if u.Scheme != "https" && u.Scheme != "http" {
		return errors.New("must use http or https")
	}
	if u.User != nil || u.Path != "" || u.RawPath != "" || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || strings.Contains(raw, "#") || u.Hostname() == "" {
		return errors.New("must be an exact origin without path, query, fragment, or userinfo")
	}
	if canonicalOrigin(u) != raw {
		return errors.New("must be a canonical origin without trailing slash or default port")
	}
	return nil
}

func validateJWKSURL(raw string) error {
	if containsControlOrSpace(raw) {
		return errors.New("must not contain whitespace or control characters")
	}
	u, err := url.Parse(raw)
	if err != nil {
		return errors.New("must be a valid HTTP(S) URL")
	}
	host := u.Hostname()
	if (u.Scheme != "https" && u.Scheme != "http") || host == "" || u.User != nil || u.Fragment != "" || strings.Contains(raw, "#") {
		return errors.New("must be an absolute HTTP(S) URL without userinfo or fragment")
	}
	if u.Scheme == "http" && !isLoopbackHost(host) {
		return errors.New("must use https unless targeting a loopback host (localhost, 127.0.0.1, ::1)")
	}
	return nil
}

func isLoopbackHost(host string) bool {
	if strings.EqualFold(host, "localhost") {
		return true
	}
	addr, err := netip.ParseAddr(host)
	if err != nil {
		return false
	}
	return addr == netip.MustParseAddr("127.0.0.1") || addr == netip.MustParseAddr("::1")
}

func canonicalOrigin(u *url.URL) string {
	host := strings.ToLower(u.Hostname())
	if strings.Contains(host, ":") {
		host = "[" + host + "]"
	}
	port := u.Port()
	if port != "" && !(u.Scheme == "http" && port == "80") && !(u.Scheme == "https" && port == "443") {
		host += ":" + port
	}
	return strings.ToLower(u.Scheme) + "://" + host
}

func headerValues(headers http.Header, name string) []string {
	if len(headers) == 0 {
		return nil
	}
	var keys []string
	for k := range headers {
		if strings.EqualFold(k, name) {
			keys = append(keys, k)
		}
	}
	if len(keys) == 0 {
		return nil
	}
	if len(keys) == 1 {
		return headers[keys[0]]
	}
	slices.Sort(keys)
	var out []string
	for _, k := range keys {
		out = append(out, headers[k]...)
	}
	return out
}

func parseBearerToken(headerValue string) (string, bool) {
	s := strings.TrimSpace(headerValue)
	if len(s) < len("Bearer ")+1 {
		return "", false
	}
	if !strings.EqualFold(s[:6], "Bearer") || (s[6] != ' ' && s[6] != '\t') {
		return "", false
	}
	token := strings.TrimSpace(s[7:])
	if token == "" || strings.ContainsAny(token, " \t\r\n") {
		return "", false
	}
	return token, true
}

func looksLikeGatewayAssertion(token string) bool {
	headerB64, payloadB64, _, ok := splitCompactJWS(token)
	if !ok || headerB64 == "" || payloadB64 == "" || len(headerB64) > maxHeaderPeekSize || !isBase64URL(headerB64) {
		return false
	}
	headerBytes, err := base64.RawURLEncoding.Strict().DecodeString(headerB64)
	if err != nil {
		return false
	}
	headerMap, err := decodeStrictJSONObject(headerBytes)
	if err != nil {
		return false
	}
	typ, ok := rawJSONString(headerMap["typ"])
	return ok && strings.EqualFold(typ, JWSType)
}

func splitCompactJWS(token string) (headerB64, payloadB64, sigB64 string, ok bool) {
	first := strings.IndexByte(token, '.')
	if first < 0 {
		return "", "", "", false
	}
	rest := token[first+1:]
	second := strings.IndexByte(rest, '.')
	if second < 0 {
		return "", "", "", false
	}
	sig := rest[second+1:]
	if strings.IndexByte(sig, '.') >= 0 {
		return "", "", "", false
	}
	return token[:first], rest[:second], sig, true
}

func isBase64URL(s string) bool {
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' || c == '_' {
			continue
		}
		return false
	}
	return true
}

func decodeStrictJSONObject(data []byte) (map[string]json.RawMessage, error) {
	dec := json.NewDecoder(bytes.NewReader(data))
	tok, err := dec.Token()
	if err != nil {
		return nil, err
	}
	delim, ok := tok.(json.Delim)
	if !ok || delim != '{' {
		return nil, errors.New("expected JSON object")
	}
	out := make(map[string]json.RawMessage)
	for dec.More() {
		keyTok, err := dec.Token()
		if err != nil {
			return nil, err
		}
		key, ok := keyTok.(string)
		if !ok {
			return nil, errors.New("expected JSON object key")
		}
		if _, dup := out[key]; dup {
			return nil, errors.New("duplicate JSON object key")
		}
		var raw json.RawMessage
		if err := dec.Decode(&raw); err != nil {
			return nil, err
		}
		out[key] = raw
	}
	endTok, err := dec.Token()
	if err != nil {
		return nil, err
	}
	if endDelim, ok := endTok.(json.Delim); !ok || endDelim != '}' {
		return nil, errors.New("expected closing brace")
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil, errors.New("trailing JSON data")
	}
	return out, nil
}

func rawJSONString(raw json.RawMessage) (string, bool) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) < 2 || trimmed[0] != '"' {
		return "", false
	}
	var s string
	if err := json.Unmarshal(trimmed, &s); err != nil {
		return "", false
	}
	return s, true
}

func requiredNonEmptyString(payload map[string]json.RawMessage, key string) (string, bool) {
	raw, ok := payload[key]
	if !ok {
		return "", false
	}
	s, ok := rawJSONString(raw)
	if !ok || s == "" || strings.ContainsRune(s, 0) {
		return "", false
	}
	return s, true
}

func parseNumericDate(raw json.RawMessage) (int64, bool) {
	s := strings.TrimSpace(string(raw))
	if s == "" || s[0] == '"' || s == "null" || s == "true" || s == "false" || s[0] == '{' || s[0] == '[' {
		return 0, false
	}
	if n, err := strconv.ParseInt(s, 10, 64); err == nil {
		return n, true
	}
	f, err := strconv.ParseFloat(s, 64)
	if err != nil || math.IsNaN(f) || math.IsInf(f, 0) || f < math.MinInt64 || f >= float64(math.MaxInt64) {
		return 0, false
	}
	return int64(f), true
}

func splitScopes(scope string) []string {
	if scope == "" {
		return []string{}
	}
	parts := strings.Split(scope, " ")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		if p != "" {
			out = append(out, p)
		}
	}
	return out
}

func allDigits(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

func containsControlOrSpace(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] <= 0x20 || s[i] == 0x7f {
			return true
		}
	}
	return false
}

func cloneClaims(c *VerifiedClaims) *VerifiedClaims {
	if c == nil {
		return nil
	}
	cp := *c
	cp.Scopes = slices.Clone(c.Scopes)
	return &cp
}
