// Copyright 2026 Agentrail. Licensed under the Apache License, Version 2.0.

package gateway_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"reflect"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/agentrail-co/agentrail-go/gateway"
	"go.opentelemetry.io/otel/baggage"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	"go.opentelemetry.io/otel/sdk/trace/tracetest"
	"go.opentelemetry.io/otel/trace"
	"go.opentelemetry.io/otel/trace/noop"
)

type sdkContract struct {
	GatewayCall gatewayCallContract `json:"gatewayCall"`
}

type gatewayCallContract struct {
	Wire             gatewayWireContract `json:"wire"`
	JWKS             json.RawMessage     `json:"jwks"`
	NowUnixSeconds   int64               `json:"nowUnixSeconds"`
	ExpectedIssuer   string              `json:"expectedIssuer"`
	ExpectedAudience string              `json:"expectedAudience"`
	ValidToken       struct {
		Token          string `json:"token"`
		ExpectedClaims struct {
			Subject            string   `json:"subject"`
			UserID             string   `json:"userId"`
			AgentID            string   `json:"agentId"`
			AgentIdentityID    string   `json:"agentIdentityId"`
			AgentGrade         string   `json:"agentGrade"`
			VerificationMethod string   `json:"verificationMethod"`
			GrantID            string   `json:"grantId"`
			SessionHash        string   `json:"sessionHash"`
			Scopes             []string `json:"scopes"`
			JTI                string   `json:"jti"`
			IssuedAt           int64    `json:"issuedAt"`
			ExpiresAt          int64    `json:"expiresAt"`
		} `json:"expectedClaims"`
	} `json:"validToken"`
	InvalidTokens []struct {
		Name  string `json:"name"`
		Fault string `json:"fault"`
		Token string `json:"token"`
	} `json:"invalidTokens"`
	PropagationCases []struct {
		Name    string            `json:"name"`
		Headers map[string]string `json:"headers"`
		Meta    map[string]any    `json:"meta"`
		Read    struct {
			Proven      bool            `json:"proven"`
			Mismatch    bool            `json:"mismatch"`
			Caller      *gateway.Caller `json:"caller"`
			Traceparent string          `json:"traceparent"`
			Tracestate  *string         `json:"tracestate"`
		} `json:"read"`
		OutboundHeaders map[string]string `json:"outboundHeaders"`
		OutboundMeta    map[string]string `json:"outboundMeta"`
	} `json:"propagationCases"`
}

type gatewayWireContract struct {
	JWKSPath        string   `json:"jwksPath"`
	AssertionHeader string   `json:"assertionHeader"`
	JWSType         string   `json:"jwsType"`
	Algorithm       string   `json:"algorithm"`
	BaggageKeys     []string `json:"baggageKeys"`
	MetaKeys        []string `json:"metaKeys"`
	Claims          []string `json:"claims"`
}

func loadGatewayContract(t *testing.T) gatewayCallContract {
	t.Helper()
	raw, err := os.ReadFile("../testdata/sdk-contract.json")
	if err != nil {
		t.Fatalf("reading contract fixture: %v", err)
	}
	var c sdkContract
	if err := json.Unmarshal(raw, &c); err != nil {
		t.Fatalf("parsing contract fixture: %v", err)
	}
	if c.GatewayCall.ExpectedIssuer == "" {
		t.Fatal("contract fixture missing gatewayCall section")
	}
	return c.GatewayCall
}

func newContractVerifier(t *testing.T, c gatewayCallContract, cacheControl string, hits *atomic.Int32) (*gateway.Verifier, *httptest.Server) {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if hits != nil {
			hits.Add(1)
		}
		if r.URL.Path != gateway.JWKSPath {
			http.NotFound(w, r)
			return
		}
		if cacheControl != "" {
			w.Header().Set("Cache-Control", cacheControl)
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(c.JWKS)
	}))
	t.Cleanup(srv.Close)

	v, err := gateway.NewVerifier(gateway.Config{
		Issuer:   c.ExpectedIssuer,
		Audience: c.ExpectedAudience,
		JWKSURL:  srv.URL + gateway.JWKSPath,
		Now:      func() time.Time { return time.Unix(c.NowUnixSeconds, 0).UTC() },
	})
	if err != nil {
		t.Fatalf("NewVerifier failed: %v", err)
	}
	return v, srv
}

type syntheticKey struct {
	kid  string
	priv *ecdsa.PrivateKey
}

func newSyntheticKey(t *testing.T, kid string) syntheticKey {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generating P-256 key: %v", err)
	}
	return syntheticKey{kid: kid, priv: priv}
}

func (k syntheticKey) jwk() map[string]any {
	xBytes := make([]byte, 32)
	yBytes := make([]byte, 32)
	k.priv.X.FillBytes(xBytes)
	k.priv.Y.FillBytes(yBytes)
	return map[string]any{
		"kid": k.kid,
		"kty": "EC",
		"crv": "P-256",
		"x":   base64.RawURLEncoding.EncodeToString(xBytes),
		"y":   base64.RawURLEncoding.EncodeToString(yBytes),
		"use": "sig",
		"alg": "ES256",
	}
}

func (k syntheticKey) sign(t *testing.T, header, payload map[string]any) string {
	t.Helper()
	hRaw, err := json.Marshal(header)
	if err != nil {
		t.Fatal(err)
	}
	pRaw, err := json.Marshal(payload)
	if err != nil {
		t.Fatal(err)
	}
	hB64 := base64.RawURLEncoding.EncodeToString(hRaw)
	pB64 := base64.RawURLEncoding.EncodeToString(pRaw)
	input := hB64 + "." + pB64
	digest := sha256.Sum256([]byte(input))
	r, s, err := ecdsa.Sign(rand.Reader, k.priv, digest[:])
	if err != nil {
		t.Fatal(err)
	}
	sig := make([]byte, 64)
	r.FillBytes(sig[:32])
	s.FillBytes(sig[32:])
	return input + "." + base64.RawURLEncoding.EncodeToString(sig)
}

func baseClaims(now int64) map[string]any {
	return map[string]any{
		"iss":                 "https://acme.agents.example.test",
		"aud":                 "https://api.example.com",
		"sub":                 "example-subject",
		"user_id":             "example-customer",
		"agent_id":            "example-client",
		"agent_identity_id":   "ea84c615-c450-4fff-8463-bcc0631548e8",
		"agent_grade":         "verified",
		"verification_method": "pap",
		"grant_id":            "99e382ce-8481-4396-a6f9-88c1552304bd",
		"session_hash":        strings.Repeat("a", 64),
		"scope":               "orders:read orders:write",
		"iat":                 now - 30,
		"exp":                 now + 90,
		"jti":                 "0f4b0a53-6a0c-4a5e-9d43-0c1f6f1f7a11",
	}
}

// This fails if any wire constant in package gateway drifts from sdk-contract.json.
func TestWireConstantsMatchContract(t *testing.T) {
	c := loadGatewayContract(t)
	if gateway.JWKSPath != c.Wire.JWKSPath {
		t.Fatalf("JWKSPath = %q, want %q", gateway.JWKSPath, c.Wire.JWKSPath)
	}
	if !strings.EqualFold(gateway.AssertionHeader, c.Wire.AssertionHeader) {
		t.Fatalf("AssertionHeader = %q, want %q", gateway.AssertionHeader, c.Wire.AssertionHeader)
	}
	if gateway.JWSType != c.Wire.JWSType {
		t.Fatalf("JWSType = %q, want %q", gateway.JWSType, c.Wire.JWSType)
	}
	if gateway.Algorithm != c.Wire.Algorithm {
		t.Fatalf("Algorithm = %q, want %q", gateway.Algorithm, c.Wire.Algorithm)
	}
	gotBaggageKeys := []string{
		gateway.BaggageKeySession,
		gateway.BaggageKeyGrant,
		gateway.BaggageKeyAgent,
		gateway.BaggageKeyCustomer,
	}
	if !reflect.DeepEqual(gotBaggageKeys, c.Wire.BaggageKeys) {
		t.Fatalf("baggage keys = %v, want %v", gotBaggageKeys, c.Wire.BaggageKeys)
	}
}

// This fails if a valid contract assertion fails verification or any claim is misread.
func TestContractValidToken(t *testing.T) {
	c := loadGatewayContract(t)
	v, _ := newContractVerifier(t, c, "", nil)

	headers := http.Header{}
	headers.Set(gateway.AssertionHeader, c.ValidToken.Token)

	claims, err := v.Verify(context.Background(), headers)
	if err != nil {
		t.Fatalf("Verify returned unexpected error: %v", err)
	}
	if claims == nil {
		t.Fatal("Verify returned nil claims for valid token")
	}

	want := c.ValidToken.ExpectedClaims
	if claims.Issuer != c.ExpectedIssuer ||
		claims.Audience != c.ExpectedAudience ||
		claims.Subject != want.Subject ||
		claims.UserID != want.UserID ||
		claims.AgentID != want.AgentID ||
		claims.AgentIdentityID != want.AgentIdentityID ||
		claims.AgentGrade != want.AgentGrade ||
		claims.VerificationMethod != want.VerificationMethod ||
		claims.GrantID != want.GrantID ||
		claims.SessionHash != want.SessionHash ||
		!reflect.DeepEqual(claims.Scopes, want.Scopes) ||
		claims.JTI != want.JTI ||
		claims.IssuedAt.Unix() != want.IssuedAt ||
		claims.ExpiresAt.Unix() != want.ExpiresAt {
		t.Fatalf("claims mismatch:\ngot:  %+v\nwant: %+v", claims, want)
	}
}

// This fails if any of the 10 invalidTokens contract vectors is accepted or produces the wrong fault.
func TestContractInvalidTokens(t *testing.T) {
	c := loadGatewayContract(t)
	if len(c.InvalidTokens) != 10 {
		t.Fatalf("expected 10 invalidTokens vectors, got %d", len(c.InvalidTokens))
	}

	for _, tc := range c.InvalidTokens {
		t.Run(tc.Name, func(t *testing.T) {
			v, _ := newContractVerifier(t, c, "", nil)
			headers := http.Header{}
			headers.Set(gateway.AssertionHeader, tc.Token)

			claims, err := v.Verify(context.Background(), headers)

			if tc.Name == "missing_agent_identity_id" {
				// Contract: an assertion from an older gateway verifies, has empty
				// AgentIdentityID, and proves nothing when passed to Read.
				if err != nil {
					t.Fatalf("expected older gateway token to verify, got err: %v", err)
				}
				if claims == nil {
					t.Fatal("expected non-nil claims for older gateway token")
				}
				if claims.AgentIdentityID != "" {
					t.Fatalf("expected empty AgentIdentityID, got %q", claims.AgentIdentityID)
				}
				call := gateway.Read(headers, nil, claims)
				if call.Proven {
					t.Fatal("expected Call.Proven == false when AgentIdentityID is empty")
				}
				return
			}

			if err == nil {
				t.Fatalf("expected error with fault %q, got claims %+v", tc.Fault, claims)
			}
			if claims != nil {
				t.Fatalf("expected nil claims on error, got %+v", claims)
			}
			var verr *gateway.VerificationError
			if !errors.As(err, &verr) {
				t.Fatalf("expected *VerificationError, got %T: %v", err, err)
			}
			if string(verr.Code) != tc.Fault {
				t.Fatalf("fault code = %q, want %q (err: %v)", verr.Code, tc.Fault, err)
			}
		})
	}
}

// This fails if any of the 12 propagationCases contract vectors diverges on Read,
// Attach, FromContext, OutboundHeaders, or OutboundMeta.
func TestContractPropagationCases(t *testing.T) {
	c := loadGatewayContract(t)
	if len(c.PropagationCases) != 12 {
		t.Fatalf("expected 12 propagationCases vectors, got %d", len(c.PropagationCases))
	}

	for _, tc := range c.PropagationCases {
		t.Run(tc.Name, func(t *testing.T) {
			v, _ := newContractVerifier(t, c, "", nil)

			// Preserve lowercase keys as in the JSON fixture to also verify
			// case-insensitive header reading works for non-canonical maps.
			headers := make(http.Header, len(tc.Headers))
			for k, val := range tc.Headers {
				headers[k] = []string{val}
			}

			claims, verifyErr := v.Verify(context.Background(), headers)
			switch tc.Name {
			case "assertion_of_another_workspace", "rejected_assertion_does_not_fall_back_to_authorization":
				var verr *gateway.VerificationError
				if !errors.As(verifyErr, &verr) || verr.Code != gateway.ErrCodeInvalidIssuer {
					t.Fatalf("expected ErrCodeInvalidIssuer, got %v", verifyErr)
				}
			default:
				if verifyErr != nil {
					t.Fatalf("unexpected Verify error: %v", verifyErr)
				}
			}

			call := gateway.Read(headers, tc.Meta, claims)

			if call.Proven != tc.Read.Proven {
				t.Fatalf("Proven = %v, want %v", call.Proven, tc.Read.Proven)
			}
			if call.Mismatch != tc.Read.Mismatch {
				t.Fatalf("Mismatch = %v, want %v", call.Mismatch, tc.Read.Mismatch)
			}
			if !reflect.DeepEqual(call.Caller, tc.Read.Caller) {
				t.Fatalf("Caller mismatch:\ngot:  %+v\nwant: %+v", call.Caller, tc.Read.Caller)
			}
			if call.Traceparent != tc.Read.Traceparent {
				t.Fatalf("Traceparent = %q, want %q", call.Traceparent, tc.Read.Traceparent)
			}
			wantTS := ""
			if tc.Read.Tracestate != nil {
				wantTS = *tc.Read.Tracestate
			}
			if call.Tracestate != wantTS {
				t.Fatalf("Tracestate = %q, want %q", call.Tracestate, wantTS)
			}

			ctx := gateway.Attach(context.Background(), call)

			// Verify FromContext round-trip.
			gotCall, ok := gateway.FromContext(ctx)
			if !ok {
				t.Fatal("FromContext returned ok=false after Attach")
			}
			if gotCall.Proven != call.Proven || gotCall.Mismatch != call.Mismatch ||
				gotCall.Traceparent != call.Traceparent || gotCall.Tracestate != call.Tracestate ||
				!reflect.DeepEqual(gotCall.Caller, call.Caller) {
				t.Fatalf("FromContext call mismatch:\ngot:  %+v\nwant: %+v", gotCall, call)
			}

			// Verify W3C RemoteSpanContext attached on ctx.
			sc := trace.SpanContextFromContext(ctx)
			if !sc.IsValid() || !sc.IsRemote() {
				t.Fatalf("expected valid remote SpanContext on ctx, got %+v", sc)
			}
			wantTraceID := strings.Split(tc.Read.Traceparent, "-")[1]
			wantSpanID := strings.Split(tc.Read.Traceparent, "-")[2]
			if sc.TraceID().String() != wantTraceID || sc.SpanID().String() != wantSpanID {
				t.Fatalf("SpanContext = %s/%s, want %s/%s", sc.TraceID(), sc.SpanID(), wantTraceID, wantSpanID)
			}
			if sc.TraceState().String() != wantTS {
				t.Fatalf("SpanContext TraceState = %q, want %q", sc.TraceState().String(), wantTS)
			}

			// Verify OTel Baggage attached on ctx never includes unproven ar.* entries.
			otelBag := baggage.FromContext(ctx)
			for _, key := range c.Wire.BaggageKeys {
				member := otelBag.Member(key)
				if tc.Read.Proven {
					if member.Value() == "" {
						t.Fatalf("expected OTel baggage member %q on proven call", key)
					}
				} else if member.Key() != "" {
					t.Fatalf("unexpected unproven OTel baggage member %q=%q", key, member.Value())
				}
			}

			// Verify OutboundHeaders matches contract byte-for-byte and leaks no auth headers.
			outHeaders := gateway.OutboundHeaders(ctx)
			if got := outHeaders.Get("Authorization"); got != "" {
				t.Fatalf("OutboundHeaders leaked Authorization: %q", got)
			}
			if got := outHeaders.Get(gateway.AssertionHeader); got != "" {
				t.Fatalf("OutboundHeaders leaked %s: %q", gateway.AssertionHeader, got)
			}
			gotHeadersFlat := make(map[string]string, len(outHeaders))
			for k, vals := range outHeaders {
				if len(vals) != 1 {
					t.Fatalf("expected 1 value for outbound header %q, got %v", k, vals)
				}
				gotHeadersFlat[strings.ToLower(k)] = vals[0]
			}
			if !reflect.DeepEqual(gotHeadersFlat, tc.OutboundHeaders) {
				t.Fatalf("OutboundHeaders mismatch:\ngot:  %#v\nwant: %#v", gotHeadersFlat, tc.OutboundHeaders)
			}

			// Verify OutboundMeta matches contract byte-for-byte.
			outMeta := gateway.OutboundMeta(ctx)
			if !reflect.DeepEqual(outMeta, tc.OutboundMeta) {
				t.Fatalf("OutboundMeta mismatch:\ngot:  %#v\nwant: %#v", outMeta, tc.OutboundMeta)
			}
		})
	}
}

// This fails if X-Agentrail-Gateway-Assertion falls back to Authorization on failure,
// or if a non-assertion Bearer token causes Verify to fail instead of returning (nil, nil).
func TestVerifyHeaderPrecedenceAndFallback(t *testing.T) {
	c := loadGatewayContract(t)
	v, _ := newContractVerifier(t, c, "", nil)

	t.Run("absent headers return nil nil", func(t *testing.T) {
		claims, err := v.Verify(context.Background(), http.Header{})
		if err != nil || claims != nil {
			t.Fatalf("got (%+v, %v), want (nil, nil)", claims, err)
		}
	})

	t.Run("invalid assertion header does not fall back to valid Authorization bearer", func(t *testing.T) {
		h := http.Header{}
		h.Set(gateway.AssertionHeader, "not-a-valid-jws")
		h.Set("Authorization", "Bearer "+c.ValidToken.Token)
		claims, err := v.Verify(context.Background(), h)
		if err == nil || claims != nil {
			t.Fatalf("expected fail-closed error, got (%+v, %v)", claims, err)
		}
	})

	t.Run("non-bearer Authorization returns nil nil", func(t *testing.T) {
		h := http.Header{}
		h.Set("Authorization", "Basic dXNlcjpwYXNz")
		claims, err := v.Verify(context.Background(), h)
		if err != nil || claims != nil {
			t.Fatalf("got (%+v, %v), want (nil, nil)", claims, err)
		}
	})

	t.Run("customer own JWT with typ at+jwt or JWT in Authorization returns nil nil", func(t *testing.T) {
		var wrongTypToken string
		for _, tok := range c.InvalidTokens {
			if tok.Name == "wrong_typ" {
				wrongTypToken = tok.Token
			}
		}
		for _, tok := range []string{
			wrongTypToken,
			newSyntheticKey(t, "cust").sign(t, map[string]any{"alg": "ES256", "typ": "JWT", "kid": "cust"}, baseClaims(c.NowUnixSeconds)),
			newSyntheticKey(t, "cust2").sign(t, map[string]any{"alg": "ES256", "kid": "cust2"}, baseClaims(c.NowUnixSeconds)),
		} {
			h := http.Header{}
			h.Set("Authorization", "Bearer "+tok)
			claims, err := v.Verify(context.Background(), h)
			if err != nil || claims != nil {
				t.Fatalf("expected customer bearer JWT to return (nil, nil), got (%+v, %v)", claims, err)
			}
		}
	})

	t.Run("uppercase GW+JWT in Authorization fails closed with typ error", func(t *testing.T) {
		tok := newSyntheticKey(t, "upper").sign(t, map[string]any{"alg": "ES256", "typ": "GW+JWT", "kid": "upper"}, baseClaims(c.NowUnixSeconds))
		h := http.Header{}
		h.Set("Authorization", "Bearer "+tok)
		claims, err := v.Verify(context.Background(), h)
		var verr *gateway.VerificationError
		if !errors.As(err, &verr) || verr.Code != gateway.ErrCodeInvalidType || claims != nil {
			t.Fatalf("expected ErrCodeInvalidType for uppercase GW+JWT, got (%+v, %v)", claims, err)
		}
	})

	t.Run("invalid gw+jwt in Authorization fails closed", func(t *testing.T) {
		var badSigToken string
		for _, tok := range c.InvalidTokens {
			if tok.Name == "bad_signature" {
				badSigToken = tok.Token
			}
		}
		h := http.Header{}
		h.Set("Authorization", "Bearer "+badSigToken)
		claims, err := v.Verify(context.Background(), h)
		var verr *gateway.VerificationError
		if !errors.As(err, &verr) || verr.Code != gateway.ErrCodeInvalidSignature || claims != nil {
			t.Fatalf("expected signature VerificationError, got (%+v, %v)", claims, err)
		}
	})

	t.Run("multiple assertion headers fail closed", func(t *testing.T) {
		h := http.Header{
			gateway.AssertionHeader: {c.ValidToken.Token, c.ValidToken.Token},
		}
		claims, err := v.Verify(context.Background(), h)
		if err == nil || claims != nil {
			t.Fatalf("expected error for multiple assertion headers, got (%+v, %v)", claims, err)
		}
	})

	t.Run("token over 16 KiB fails closed", func(t *testing.T) {
		h := http.Header{}
		h.Set(gateway.AssertionHeader, strings.Repeat("a", 16*1024+1))
		_, err := v.Verify(context.Background(), h)
		var verr *gateway.VerificationError
		if !errors.As(err, &verr) || verr.Code != gateway.ErrCodeTokenTooLarge {
			t.Fatalf("expected ErrCodeTokenTooLarge, got %v", err)
		}
	})
}

// This fails if Config allows insecure issuers, paths/trailing slashes, or negative durations.
func TestNewVerifierConfigValidation(t *testing.T) {
	cases := []struct {
		name    string
		cfg     gateway.Config
		wantErr bool
	}{
		{
			name: "valid defaults",
			cfg: gateway.Config{
				Issuer:   "https://acme.agents.example.test",
				Audience: "https://api.example.com",
			},
		},
		{
			name: "valid custom port",
			cfg: gateway.Config{
				Issuer:   "https://acme.agents.example.test:8443",
				Audience: "https://api.example.com:9443",
			},
		},
		{
			name: "http issuer rejected",
			cfg: gateway.Config{
				Issuer:   "http://acme.agents.example.test",
				Audience: "https://api.example.com",
			},
			wantErr: true,
		},
		{
			name: "issuer trailing slash rejected",
			cfg: gateway.Config{
				Issuer:   "https://acme.agents.example.test/",
				Audience: "https://api.example.com",
			},
			wantErr: true,
		},
		{
			name: "issuer path rejected",
			cfg: gateway.Config{
				Issuer:   "https://acme.agents.example.test/gateway",
				Audience: "https://api.example.com",
			},
			wantErr: true,
		},
		{
			name: "audience trailing slash rejected",
			cfg: gateway.Config{
				Issuer:   "https://acme.agents.example.test",
				Audience: "https://api.example.com/",
			},
			wantErr: true,
		},
		{
			name: "audience path rejected",
			cfg: gateway.Config{
				Issuer:   "https://acme.agents.example.test",
				Audience: "https://api.example.com/mcp",
			},
			wantErr: true,
		},
		{
			name: "negative clock skew rejected",
			cfg: gateway.Config{
				Issuer:    "https://acme.agents.example.test",
				Audience:  "https://api.example.com",
				ClockSkew: -time.Second,
			},
			wantErr: true,
		},
		{
			name: "negative refresh cooldown rejected",
			cfg: gateway.Config{
				Issuer:          "https://acme.agents.example.test",
				Audience:        "https://api.example.com",
				RefreshCooldown: -time.Second,
			},
			wantErr: true,
		},
		{
			name: "invalid JWKSURL scheme rejected",
			cfg: gateway.Config{
				Issuer:   "https://acme.agents.example.test",
				Audience: "https://api.example.com",
				JWKSURL:  "file:///etc/passwd",
			},
			wantErr: true,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			v, err := gateway.NewVerifier(tc.cfg)
			if tc.wantErr {
				if err == nil {
					t.Fatalf("expected ConfigError, got verifier %+v", v)
				}
				var cerr *gateway.ConfigError
				if !errors.As(err, &cerr) {
					t.Fatalf("expected *ConfigError, got %T: %v", err, err)
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
		})
	}
}

// This fails if concurrent cold fetches or unknown-kid refreshes issue redundant
// HTTP requests, race under -race, or ignore RefreshCooldown.
func TestConcurrentJWKSRefreshAndUnknownKIDCooldown(t *testing.T) {
	nowUnix := int64(1800000030)
	var clockMu sync.Mutex
	currentTime := time.Unix(nowUnix, 0).UTC()
	nowFn := func() time.Time {
		clockMu.Lock()
		defer clockMu.Unlock()
		return currentTime
	}
	advance := func(d time.Duration) {
		clockMu.Lock()
		currentTime = currentTime.Add(d)
		clockMu.Unlock()
	}

	key1 := newSyntheticKey(t, "kid-1")
	key2 := newSyntheticKey(t, "kid-2")
	keyUnknown := newSyntheticKey(t, "kid-unknown")

	var jwksMu sync.RWMutex
	activeKeys := []map[string]any{key1.jwk()}
	var fetchCount atomic.Int32
	gate := make(chan struct{})
	var gateOnce sync.Once

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fetchCount.Add(1)
		// Block briefly on the first fetch so concurrent callers coalesce.
		<-gate
		jwksMu.RLock()
		body, _ := json.Marshal(map[string]any{"keys": activeKeys})
		jwksMu.RUnlock()
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "public, max-age=120")
		_, _ = w.Write(body)
	}))
	defer srv.Close()

	v, err := gateway.NewVerifier(gateway.Config{
		Issuer:          "https://acme.agents.example.test",
		Audience:        "https://api.example.com",
		JWKSURL:         srv.URL + gateway.JWKSPath,
		CacheTTL:        60 * time.Second,
		RefreshCooldown: 10 * time.Second,
		Now:             nowFn,
	})
	if err != nil {
		t.Fatal(err)
	}

	tok1 := key1.sign(t, map[string]any{"alg": "ES256", "typ": "gw+jwt", "kid": key1.kid}, baseClaims(nowUnix))
	tok2 := key2.sign(t, map[string]any{"alg": "ES256", "typ": "gw+jwt", "kid": key2.kid}, baseClaims(nowUnix))
	tokUnknown := keyUnknown.sign(t, map[string]any{"alg": "ES256", "typ": "gw+jwt", "kid": keyUnknown.kid}, baseClaims(nowUnix))

	// 1. Cold start: 24 concurrent goroutines should share exactly 1 HTTP fetch.
	const workers = 24
	var wg sync.WaitGroup
	errs := make(chan error, workers)
	for range workers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			h := http.Header{}
			h.Set(gateway.AssertionHeader, tok1)
			claims, err := v.Verify(context.Background(), h)
			if err != nil {
				errs <- err
				return
			}
			if claims == nil || claims.Subject != "example-subject" {
				errs <- fmt.Errorf("unexpected claims: %+v", claims)
			}
		}()
	}
	time.Sleep(25 * time.Millisecond)
	gateOnce.Do(func() { close(gate) })
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatalf("concurrent cold Verify failed: %v", err)
	}
	if got := fetchCount.Load(); got != 1 {
		t.Fatalf("cold concurrent fetches = %d, want 1", got)
	}

	// 2. Key rotation: unknown kid triggers exactly 1 refresh across concurrent callers.
	jwksMu.Lock()
	activeKeys = []map[string]any{key1.jwk(), key2.jwk()}
	jwksMu.Unlock()

	wg = sync.WaitGroup{}
	errs2 := make(chan error, workers)
	for range workers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			h := http.Header{}
			h.Set(gateway.AssertionHeader, tok2)
			if _, err := v.Verify(context.Background(), h); err != nil {
				errs2 <- err
			}
		}()
	}
	wg.Wait()
	close(errs2)
	for err := range errs2 {
		t.Fatalf("rotated key Verify failed: %v", err)
	}
	if got := fetchCount.Load(); got != 2 {
		t.Fatalf("fetches after key rotation = %d, want 2", got)
	}

	// 3. Unknown kid flood within RefreshCooldown triggers 0 additional fetches.
	advance(2 * time.Second)
	for range 10 {
		h := http.Header{}
		h.Set(gateway.AssertionHeader, tokUnknown)
		_, err := v.Verify(context.Background(), h)
		var verr *gateway.VerificationError
		if !errors.As(err, &verr) || verr.Code != gateway.ErrCodeUnknownKey {
			t.Fatalf("expected ErrCodeUnknownKey during cooldown, got %v", err)
		}
	}
	if got := fetchCount.Load(); got != 2 {
		t.Fatalf("fetches during RefreshCooldown = %d, want 2 (no extra fetch)", got)
	}

	// 4. After RefreshCooldown elapses, one refresh is allowed, then cooldown re-engages.
	advance(9 * time.Second) // total 11s > 10s RefreshCooldown
	h := http.Header{}
	h.Set(gateway.AssertionHeader, tokUnknown)
	_, err = v.Verify(context.Background(), h)
	var verr *gateway.VerificationError
	if !errors.As(err, &verr) || verr.Code != gateway.ErrCodeUnknownKey {
		t.Fatalf("expected ErrCodeUnknownKey after cooldown refresh, got %v", err)
	}
	if got := fetchCount.Load(); got != 3 {
		t.Fatalf("fetches after RefreshCooldown elapsed = %d, want 3", got)
	}

	// Immediately calling again within the new cooldown window does not fetch.
	_, err = v.Verify(context.Background(), h)
	if !errors.As(err, &verr) || verr.Code != gateway.ErrCodeUnknownKey {
		t.Fatalf("expected ErrCodeUnknownKey in second cooldown, got %v", err)
	}
	if got := fetchCount.Load(); got != 3 {
		t.Fatalf("fetches in second cooldown = %d, want 3", got)
	}
}

// This fails if JWKS Cache-Control clamping [10s, 300s], 64 KiB body cap, or
// redirect rejection stops working.
func TestJWKSSecurityCapsAndCacheControlClamping(t *testing.T) {
	c := loadGatewayContract(t)

	t.Run("redirect rejected", func(t *testing.T) {
		target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_, _ = w.Write(c.JWKS)
		}))
		defer target.Close()

		redirector := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, target.URL, http.StatusFound)
		}))
		defer redirector.Close()

		v, err := gateway.NewVerifier(gateway.Config{
			Issuer:   c.ExpectedIssuer,
			Audience: c.ExpectedAudience,
			JWKSURL:  redirector.URL,
			Now:      func() time.Time { return time.Unix(c.NowUnixSeconds, 0).UTC() },
		})
		if err != nil {
			t.Fatal(err)
		}
		_, err = v.VerifyToken(context.Background(), c.ValidToken.Token)
		var verr *gateway.VerificationError
		if !errors.As(err, &verr) || verr.Code != gateway.ErrCodeJWKSFetch {
			t.Fatalf("expected ErrCodeJWKSFetch on redirect, got %v", err)
		}
	})

	t.Run("64 KiB JWKS cap enforced", func(t *testing.T) {
		oversized := `{"keys":[],"pad":"` + strings.Repeat("x", 64*1024) + `"}`
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(oversized))
		}))
		defer srv.Close()

		v, err := gateway.NewVerifier(gateway.Config{
			Issuer:   c.ExpectedIssuer,
			Audience: c.ExpectedAudience,
			JWKSURL:  srv.URL,
			Now:      func() time.Time { return time.Unix(c.NowUnixSeconds, 0).UTC() },
		})
		if err != nil {
			t.Fatal(err)
		}
		_, err = v.VerifyToken(context.Background(), c.ValidToken.Token)
		var verr *gateway.VerificationError
		if !errors.As(err, &verr) || verr.Code != gateway.ErrCodeJWKSInvalid {
			t.Fatalf("expected ErrCodeJWKSInvalid on >64 KiB JWKS, got %v", err)
		}
	})

	t.Run("Cache-Control max-age clamped to [10s, 300s]", func(t *testing.T) {
		cases := []struct {
			name        string
			header      string
			stillCached time.Duration
			expiredAt   time.Duration
		}{
			{
				name:        "clamped up to 10s",
				header:      "public, max-age=2",
				stillCached: 9 * time.Second,
				expiredAt:   10 * time.Second,
			},
			{
				name:        "within range honored",
				header:      "max-age=45",
				stillCached: 44 * time.Second,
				expiredAt:   45 * time.Second,
			},
			{
				name:        "clamped down to 300s",
				header:      "public, max-age=3600",
				stillCached: 299 * time.Second,
				expiredAt:   300 * time.Second,
			},
		}

		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				var hits atomic.Int32
				now := time.Unix(c.NowUnixSeconds, 0).UTC()
				key := newSyntheticKey(t, "kid-cc")
				body, _ := json.Marshal(map[string]any{"keys": []map[string]any{key.jwk()}})

				srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					hits.Add(1)
					w.Header().Set("Cache-Control", tc.header)
					w.Header().Set("Content-Type", "application/json")
					_, _ = w.Write(body)
				}))
				defer srv.Close()

				v, err := gateway.NewVerifier(gateway.Config{
					Issuer:   c.ExpectedIssuer,
					Audience: c.ExpectedAudience,
					JWKSURL:  srv.URL,
					Now:      func() time.Time { return now },
				})
				if err != nil {
					t.Fatal(err)
				}

				makeTok := func() string {
					claims := baseClaims(now.Unix())
					claims["exp"] = now.Unix() + 600
					return key.sign(t, map[string]any{"alg": "ES256", "typ": "gw+jwt", "kid": key.kid}, claims)
				}

				if _, err := v.VerifyToken(context.Background(), makeTok()); err != nil {
					t.Fatal(err)
				}
				if hits.Load() != 1 {
					t.Fatalf("hits = %d, want 1", hits.Load())
				}

				now = now.Add(tc.stillCached)
				if _, err := v.VerifyToken(context.Background(), makeTok()); err != nil {
					t.Fatal(err)
				}
				if hits.Load() != 1 {
					t.Fatalf("expected cache hit at %v, got %d fetches", tc.stillCached, hits.Load())
				}

				now = time.Unix(c.NowUnixSeconds, 0).UTC().Add(tc.expiredAt)
				if _, err := v.VerifyToken(context.Background(), makeTok()); err != nil {
					t.Fatal(err)
				}
				if hits.Load() != 2 {
					t.Fatalf("expected cache expiry at %v, got %d fetches", tc.expiredAt, hits.Load())
				}
			})
		}
	})
}

// This fails if Verify stops rejecting crit extensions, duplicate JSON keys,
// off-curve/non-EC JWKs, nbf/iat clock skew violations, or accepts empty scope wrong.
func TestVerifyAdditionalSecurityVectors(t *testing.T) {
	nowUnix := int64(1800000030)
	key := newSyntheticKey(t, "kid-sec")
	jwksBody, _ := json.Marshal(map[string]any{
		"keys": []map[string]any{
			// Non-EC symmetric key with same kid as a decoy should be ignored.
			{"kid": "kid-oct", "kty": "oct", "k": "c2VjcmV0"},
			// Wrong curve should be ignored.
			{"kid": "kid-p384", "kty": "EC", "crv": "P-384", "x": "AA", "y": "AA"},
			// Off-curve point (0, 0) should be ignored.
			{
				"kid": "kid-offcurve",
				"kty": "EC",
				"crv": "P-256",
				"x":   base64.RawURLEncoding.EncodeToString(make([]byte, 32)),
				"y":   base64.RawURLEncoding.EncodeToString(make([]byte, 32)),
			},
			key.jwk(),
		},
	})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(jwksBody)
	}))
	defer srv.Close()

	v, err := gateway.NewVerifier(gateway.Config{
		Issuer:    "https://acme.agents.example.test",
		Audience:  "https://api.example.com",
		JWKSURL:   srv.URL,
		ClockSkew: 30 * time.Second,
		Now:       func() time.Time { return time.Unix(nowUnix, 0).UTC() },
	})
	if err != nil {
		t.Fatal(err)
	}

	t.Run("empty scope produces empty slice", func(t *testing.T) {
		cl := baseClaims(nowUnix)
		cl["scope"] = ""
		tok := key.sign(t, map[string]any{"alg": "ES256", "typ": "gw+jwt", "kid": key.kid}, cl)
		got, err := v.VerifyToken(context.Background(), tok)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if len(got.Scopes) != 0 {
			t.Fatalf("Scopes = %v, want empty", got.Scopes)
		}
	})

	t.Run("nbf in future beyond clock skew rejected", func(t *testing.T) {
		cl := baseClaims(nowUnix)
		cl["nbf"] = nowUnix + 31
		tok := key.sign(t, map[string]any{"alg": "ES256", "typ": "gw+jwt", "kid": key.kid}, cl)
		_, err := v.VerifyToken(context.Background(), tok)
		var verr *gateway.VerificationError
		if !errors.As(err, &verr) || verr.Code != gateway.ErrCodeTokenNotYetValid {
			t.Fatalf("expected ErrCodeTokenNotYetValid, got %v", err)
		}
	})

	t.Run("nbf within clock skew accepted", func(t *testing.T) {
		cl := baseClaims(nowUnix)
		cl["nbf"] = nowUnix + 30
		tok := key.sign(t, map[string]any{"alg": "ES256", "typ": "gw+jwt", "kid": key.kid}, cl)
		if _, err := v.VerifyToken(context.Background(), tok); err != nil {
			t.Fatalf("expected nbf within skew to pass, got %v", err)
		}
	})

	t.Run("exp within clock skew accepted, at exact boundary rejected", func(t *testing.T) {
		cl := baseClaims(nowUnix)
		cl["iat"] = nowUnix - 120
		cl["exp"] = nowUnix - 29
		tok := key.sign(t, map[string]any{"alg": "ES256", "typ": "gw+jwt", "kid": key.kid}, cl)
		if _, err := v.VerifyToken(context.Background(), tok); err != nil {
			t.Fatalf("expected exp within skew to pass, got %v", err)
		}

		cl["exp"] = nowUnix - 30
		tokExpired := key.sign(t, map[string]any{"alg": "ES256", "typ": "gw+jwt", "kid": key.kid}, cl)
		_, err := v.VerifyToken(context.Background(), tokExpired)
		var verr *gateway.VerificationError
		if !errors.As(err, &verr) || verr.Code != gateway.ErrCodeTokenExpired {
			t.Fatalf("expected ErrCodeTokenExpired at boundary, got %v", err)
		}
	})

	t.Run("crit header extension rejected", func(t *testing.T) {
		tok := key.sign(t, map[string]any{"alg": "ES256", "typ": "gw+jwt", "kid": key.kid, "crit": []string{"exp"}}, baseClaims(nowUnix))
		_, err := v.VerifyToken(context.Background(), tok)
		var verr *gateway.VerificationError
		if !errors.As(err, &verr) || verr.Code != gateway.ErrCodeMalformedToken {
			t.Fatalf("expected ErrCodeMalformedToken for crit, got %v", err)
		}
	})

	t.Run("off-curve and non-EC JWKs ignored", func(t *testing.T) {
		for _, badKID := range []string{"kid-oct", "kid-p384", "kid-offcurve"} {
			tok := key.sign(t, map[string]any{"alg": "ES256", "typ": "gw+jwt", "kid": badKID}, baseClaims(nowUnix))
			_, err := v.VerifyToken(context.Background(), tok)
			var verr *gateway.VerificationError
			if !errors.As(err, &verr) || verr.Code != gateway.ErrCodeUnknownKey {
				t.Fatalf("kid %q: expected ErrCodeUnknownKey, got %v", badKID, err)
			}
		}
	})
}

// This fails if OutboundHeaders/OutboundMeta fail to upgrade traceparent to an
// active local child span when an OTel SDK is installed, or fail to preserve the
// gateway's traceparent when running API-only without an OTel SDK.
func TestActiveChildSpanUpgradeVsAPIOnlyContext(t *testing.T) {
	c := loadGatewayContract(t)
	v, _ := newContractVerifier(t, c, "", nil)

	const incomingTP = "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01"
	headers := http.Header{}
	headers.Set(gateway.AssertionHeader, c.ValidToken.Token)
	headers.Set("Authorization", "Bearer "+c.ValidToken.Token)
	headers.Set("Traceparent", incomingTP)
	headers.Set("Tracestate", "vendor=http")
	headers.Set("Baggage", "tenant=blue")

	claims, err := v.Verify(context.Background(), headers)
	if err != nil {
		t.Fatal(err)
	}
	call := gateway.Read(headers, nil, claims)
	baseCtx := gateway.Attach(context.Background(), call)

	// 1. API-only (no OTel SDK; even with noop tracer Start): keeps incoming traceparent.
	noopCtx, noopSpan := noop.NewTracerProvider().Tracer("api-only").Start(baseCtx, "op")
	defer noopSpan.End()

	apiHeaders := gateway.OutboundHeaders(noopCtx)
	apiMeta := gateway.OutboundMeta(noopCtx)
	if apiHeaders.Get("Traceparent") != incomingTP {
		t.Fatalf("API-only Traceparent = %q, want %q", apiHeaders.Get("Traceparent"), incomingTP)
	}
	if apiHeaders.Get("Tracestate") != "vendor=http" {
		t.Fatalf("API-only Tracestate = %q, want vendor=http", apiHeaders.Get("Tracestate"))
	}
	if apiMeta["traceparent"] != incomingTP {
		t.Fatalf("API-only meta traceparent = %q, want %q", apiMeta["traceparent"], incomingTP)
	}
	if apiHeaders.Get("Authorization") != "" || apiHeaders.Get(gateway.AssertionHeader) != "" {
		t.Fatalf("API-only OutboundHeaders leaked auth headers: %v", apiHeaders)
	}

	// 2. Active local child span from OTel SDK: upgrades traceparent to child span ID
	// under the same trace ID while preserving tracestate and proven baggage/_meta.
	tp := sdktrace.NewTracerProvider()
	defer func() { _ = tp.Shutdown(context.Background()) }()

	childCtx, span := tp.Tracer("downstream").Start(baseCtx, "db.query")
	defer span.End()

	childSC := span.SpanContext()
	wantChildTP := fmt.Sprintf("00-%s-%s-%s", childSC.TraceID(), childSC.SpanID(), childSC.TraceFlags())
	if childSC.TraceID().String() != "4bf92f3577b34da6a3ce929d0e0e4736" {
		t.Fatalf("child span trace ID = %s, want incoming trace ID", childSC.TraceID())
	}
	if childSC.SpanID().String() == "00f067aa0ba902b7" {
		t.Fatal("child span did not allocate a new span ID")
	}

	childHeaders := gateway.OutboundHeaders(childCtx)
	childMeta := gateway.OutboundMeta(childCtx)

	if childHeaders.Get("Traceparent") != wantChildTP {
		t.Fatalf("child Traceparent = %q, want %q", childHeaders.Get("Traceparent"), wantChildTP)
	}
	if childHeaders.Get("Tracestate") != "vendor=http" {
		t.Fatalf("child Tracestate = %q, want vendor=http", childHeaders.Get("Tracestate"))
	}
	if childMeta["traceparent"] != wantChildTP {
		t.Fatalf("child meta traceparent = %q, want %q", childMeta["traceparent"], wantChildTP)
	}
	if childMeta["tracestate"] != "vendor=http" {
		t.Fatalf("child meta tracestate = %q, want vendor=http", childMeta["tracestate"])
	}
	if childMeta[gateway.BaggageKeyCustomer] != "example-subject" ||
		childMeta[gateway.BaggageKeyAgent] != "ea84c615-c450-4fff-8463-bcc0631548e8" {
		t.Fatalf("child meta lost proven ar.* keys: %#v", childMeta)
	}
	if childHeaders.Get("Authorization") != "" || childHeaders.Get(gateway.AssertionHeader) != "" {
		t.Fatalf("child OutboundHeaders leaked auth headers: %v", childHeaders)
	}
}

// This fails if obfuscated ar.* keys (percent-encoded, BOM, uppercase, '+' space)
// survive into outbound caller baggage or if invalid meta traceparent mixes carriers.
func TestReservedBaggageStrippingAndCarrierIsolation(t *testing.T) {
	c := loadGatewayContract(t)
	v, _ := newContractVerifier(t, c, "", nil)

	claims, err := v.VerifyToken(context.Background(), c.ValidToken.Token)
	if err != nil {
		t.Fatal(err)
	}

	const httpTP = "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01"

	headers := http.Header{}
	headers.Set("Traceparent", httpTP)
	headers.Set("Tracestate", "vendor=http")
	headers.Set("Baggage", strings.Join([]string{
		"tenant=blue",
		"%61r.agent=forged1",
		"AR.CUSTOMER=forged2",
		"%EF%BB%BFar.grant=forged3",
		"\ufeffar.session=forged4",
		"+ar.extra=forged5",
		"%61r.malformed%ZZ=forged6",
		"region=us-east",
	}, ","))

	// Invalid meta["traceparent"] must fall back cleanly to HTTP carrier.
	meta := map[string]any{
		"traceparent": "00-00000000000000000000000000000000-00f067aa0ba902b7-01",
		"tracestate":  "vendor=invalid-meta",
		"baggage":     "tenant=should-not-mix",
	}

	call := gateway.Read(headers, meta, claims)
	if !call.Proven || !call.Mismatch {
		t.Fatalf("expected Proven=true Mismatch=true, got Proven=%v Mismatch=%v", call.Proven, call.Mismatch)
	}
	if call.Traceparent != httpTP || call.Tracestate != "vendor=http" {
		t.Fatalf("expected fallback to HTTP carrier, got tp=%q ts=%q", call.Traceparent, call.Tracestate)
	}

	ctx := gateway.Attach(context.Background(), call)
	outBag := gateway.OutboundHeaders(ctx).Get("Baggage")
	if !strings.HasPrefix(outBag, "tenant=blue,region=us-east,ar.session=") {
		t.Fatalf("unexpected outbound baggage: %q", outBag)
	}
	if strings.Contains(outBag, "forged") || strings.Contains(outBag, "should-not-mix") {
		t.Fatalf("forged or mixed baggage leaked into outbound baggage: %q", outBag)
	}

	// Unproven call with obfuscated ar.* must strip all ar.* from outbound headers/meta.
	unprovenCall := gateway.Read(headers, nil, nil)
	if unprovenCall.Proven || unprovenCall.Mismatch {
		t.Fatalf("expected Proven=false Mismatch=false, got %+v", unprovenCall)
	}
	unprovenCtx := gateway.Attach(context.Background(), unprovenCall)
	if got := gateway.OutboundHeaders(unprovenCtx).Get("Baggage"); got != "tenant=blue,region=us-east" {
		t.Fatalf("unproven outbound baggage = %q, want %q", got, "tenant=blue,region=us-east")
	}
	if outMeta := gateway.OutboundMeta(unprovenCtx); len(outMeta) != 3 {
		t.Fatalf("unproven OutboundMeta should have only traceparent/tracestate/baggage, got %#v", outMeta)
	}
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

// This fails if Verify reads jku/jwk from the token instead of Config, accepts
// duplicate JSON keys or DER signatures, breaks default JWKSURL construction,
// or leaks mutations across FromContext calls.
func TestHardeningAndImmutability(t *testing.T) {
	c := loadGatewayContract(t)
	nowUnix := c.NowUnixSeconds

	t.Run("default JWKSURL uses Issuer + JWKSPath and never mutates caller HTTPClient", func(t *testing.T) {
		var seenURL string
		callerClient := &http.Client{
			Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
				seenURL = r.URL.String()
				rec := httptest.NewRecorder()
				rec.Header().Set("Content-Type", "application/json")
				_, _ = rec.Write(c.JWKS)
				return rec.Result(), nil
			}),
		}
		v, err := gateway.NewVerifier(gateway.Config{
			Issuer:     c.ExpectedIssuer,
			Audience:   c.ExpectedAudience,
			HTTPClient: callerClient,
			Now:        func() time.Time { return time.Unix(nowUnix, 0).UTC() },
		})
		if err != nil {
			t.Fatal(err)
		}
		if callerClient.CheckRedirect != nil || callerClient.Timeout != 0 {
			t.Fatal("NewVerifier mutated caller HTTPClient")
		}
		if _, err := v.VerifyToken(context.Background(), c.ValidToken.Token); err != nil {
			t.Fatalf("VerifyToken failed: %v", err)
		}
		wantURL := c.ExpectedIssuer + gateway.JWKSPath
		if seenURL != wantURL {
			t.Fatalf("JWKS URL = %q, want %q", seenURL, wantURL)
		}
	})

	t.Run("token jku and jwk headers are ignored", func(t *testing.T) {
		var attackerHits atomic.Int32
		attacker := newSyntheticKey(t, "attacker-kid")
		attackerSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			attackerHits.Add(1)
			body, _ := json.Marshal(map[string]any{"keys": []map[string]any{attacker.jwk()}})
			_, _ = w.Write(body)
		}))
		defer attackerSrv.Close()

		v, _ := newContractVerifier(t, c, "", nil)
		tok := attacker.sign(t, map[string]any{
			"alg": "ES256",
			"typ": "gw+jwt",
			"kid": attacker.kid,
			"jku": attackerSrv.URL + "/jwks.json",
			"jwk": attacker.jwk(),
		}, baseClaims(nowUnix))

		_, err := v.VerifyToken(context.Background(), tok)
		var verr *gateway.VerificationError
		if !errors.As(err, &verr) || verr.Code != gateway.ErrCodeUnknownKey {
			t.Fatalf("expected ErrCodeUnknownKey, got %v", err)
		}
		if attackerHits.Load() != 0 {
			t.Fatalf("verifier contacted attacker jku %d times", attackerHits.Load())
		}
	})

	t.Run("duplicate JSON keys and ASN.1 DER signatures rejected", func(t *testing.T) {
		key := newSyntheticKey(t, "kid-dup")
		jwksBody, _ := json.Marshal(map[string]any{"keys": []map[string]any{key.jwk()}})
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_, _ = w.Write(jwksBody)
		}))
		defer srv.Close()

		v, err := gateway.NewVerifier(gateway.Config{
			Issuer:   "https://acme.agents.example.test",
			Audience: "https://api.example.com",
			JWKSURL:  srv.URL,
			Now:      func() time.Time { return time.Unix(nowUnix, 0).UTC() },
		})
		if err != nil {
			t.Fatal(err)
		}

		// Duplicate "iss" in payload signed by trusted key.
		hdr := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"ES256","typ":"gw+jwt","kid":"kid-dup"}`))
		rawPayload := fmt.Sprintf(`{"iss":"https://evil.example","iss":"https://acme.agents.example.test","aud":"https://api.example.com","sub":"s","user_id":"u","agent_id":"a","agent_identity_id":"ai","agent_grade":"verified","verification_method":"pap","grant_id":"g","session_hash":"sh","scope":"","iat":%d,"exp":%d,"jti":"j"}`, nowUnix-10, nowUnix+60)
		pay := base64.RawURLEncoding.EncodeToString([]byte(rawPayload))
		input := hdr + "." + pay
		digest := sha256.Sum256([]byte(input))
		r, s, err := ecdsa.Sign(rand.Reader, key.priv, digest[:])
		if err != nil {
			t.Fatal(err)
		}
		sig := make([]byte, 64)
		r.FillBytes(sig[:32])
		s.FillBytes(sig[32:])
		dupToken := input + "." + base64.RawURLEncoding.EncodeToString(sig)

		_, err = v.VerifyToken(context.Background(), dupToken)
		var verr *gateway.VerificationError
		if !errors.As(err, &verr) || verr.Code != gateway.ErrCodeMalformedToken {
			t.Fatalf("expected ErrCodeMalformedToken for duplicate JSON key, got %v", err)
		}

		// Valid ASN.1 DER signature instead of 64-byte IEEE P1363 raw r||s must fail.
		pRaw, _ := json.Marshal(baseClaims(nowUnix))
		derInput := hdr + "." + base64.RawURLEncoding.EncodeToString(pRaw)
		derDigest := sha256.Sum256([]byte(derInput))
		derSig, err := ecdsa.SignASN1(rand.Reader, key.priv, derDigest[:])
		if err != nil {
			t.Fatal(err)
		}
		derToken := derInput + "." + base64.RawURLEncoding.EncodeToString(derSig)
		_, err = v.VerifyToken(context.Background(), derToken)
		if !errors.As(err, &verr) || verr.Code != gateway.ErrCodeInvalidSignature {
			t.Fatalf("expected ErrCodeInvalidSignature for DER signature, got %v", err)
		}
	})

	t.Run("leader cancellation lets detached singleflight finish for surviving waiter", func(t *testing.T) {
		var attempts atomic.Int32
		firstStarted := make(chan struct{})
		release := make(chan struct{})
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if attempts.Add(1) == 1 {
				close(firstStarted)
				<-release
			}
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write(c.JWKS)
		}))
		defer srv.Close()

		v, err := gateway.NewVerifier(gateway.Config{
			Issuer:   c.ExpectedIssuer,
			Audience: c.ExpectedAudience,
			JWKSURL:  srv.URL,
			Now:      func() time.Time { return time.Unix(nowUnix, 0).UTC() },
		})
		if err != nil {
			t.Fatal(err)
		}

		leaderCtx, cancelLeader := context.WithCancel(context.Background())
		var wg sync.WaitGroup
		wg.Add(2)

		var leaderErr, waiterErr error
		var waiterClaims *gateway.VerifiedClaims

		go func() {
			defer wg.Done()
			_, leaderErr = v.VerifyToken(leaderCtx, c.ValidToken.Token)
		}()

		<-firstStarted
		go func() {
			defer wg.Done()
			waiterClaims, waiterErr = v.VerifyToken(context.Background(), c.ValidToken.Token)
		}()
		time.Sleep(15 * time.Millisecond)
		cancelLeader()
		time.Sleep(15 * time.Millisecond)
		close(release)
		wg.Wait()

		if !errors.Is(leaderErr, context.Canceled) {
			t.Fatalf("leader err = %v, want context.Canceled", leaderErr)
		}
		if waiterErr != nil || waiterClaims == nil {
			t.Fatalf("surviving waiter failed: claims=%+v err=%v", waiterClaims, waiterErr)
		}
		if got := attempts.Load(); got != 1 {
			t.Fatalf("attempts = %d, want 1 shared detached fetch", got)
		}
	})

	t.Run("FromContext clones Call defensively", func(t *testing.T) {
		v, _ := newContractVerifier(t, c, "", nil)
		claims, err := v.VerifyToken(context.Background(), c.ValidToken.Token)
		if err != nil {
			t.Fatal(err)
		}
		call := gateway.Read(http.Header{"Baggage": {"tenant=blue"}}, nil, claims)
		ctx := gateway.Attach(context.Background(), call)

		c1, ok := gateway.FromContext(ctx)
		if !ok {
			t.Fatal("FromContext returned false")
		}
		c1.Caller.Subject = "mutated"
		c1.Caller.Scopes[0] = "mutated:scope"
		c1.Claims.Subject = "mutated"

		c2, _ := gateway.FromContext(ctx)
		if c2.Caller.Subject != "example-subject" || c2.Caller.Scopes[0] != "orders:read" || c2.Claims.Subject != "example-subject" {
			t.Fatalf("mutation leaked across FromContext calls: %+v", c2.Caller)
		}
	})

	t.Run("special UTF-8 characters percent-encode as NON_ALPHANUMERIC in baggage and stay raw in OutboundMeta", func(t *testing.T) {
		key := newSyntheticKey(t, "kid-utf8")
		jwksBody, _ := json.Marshal(map[string]any{"keys": []map[string]any{key.jwk()}})
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_, _ = w.Write(jwksBody)
		}))
		defer srv.Close()

		v, err := gateway.NewVerifier(gateway.Config{
			Issuer:   "https://acme.agents.example.test",
			Audience: "https://api.example.com",
			JWKSURL:  srv.URL,
			Now:      func() time.Time { return time.Unix(nowUnix, 0).UTC() },
		})
		if err != nil {
			t.Fatal(err)
		}
		cl := baseClaims(nowUnix)
		cl["sub"] = "user+a/b=c é"
		tok := key.sign(t, map[string]any{"alg": "ES256", "typ": "gw+jwt", "kid": key.kid}, cl)
		verified, err := v.VerifyToken(context.Background(), tok)
		if err != nil {
			t.Fatal(err)
		}
		call := gateway.Read(nil, nil, verified)
		ctx := gateway.Attach(context.Background(), call)
		bag := gateway.OutboundHeaders(ctx).Get("Baggage")
		if !strings.HasSuffix(bag, ",ar.customer=user%2Ba%2Fb%3Dc%20%C3%A9") {
			t.Fatalf("unexpected NON_ALPHANUMERIC encoding in baggage: %q", bag)
		}
		meta := gateway.OutboundMeta(ctx)
		if meta[gateway.BaggageKeyCustomer] != "user+a/b=c é" {
			t.Fatalf("OutboundMeta ar.customer = %q, want raw string", meta[gateway.BaggageKeyCustomer])
		}
	})
}

// This fails if canceled unknown-kid calls bypass RefreshCooldown by rolling back
// lastUnknownRefresh or binding JWKS fetches to the caller's request context.
func TestCanceledUnknownKIDCallsRespectCooldown(t *testing.T) {
	nowUnix := int64(1800000030)
	now := time.Unix(nowUnix, 0).UTC()
	key1 := newSyntheticKey(t, "kid-1")
	keyUnknown := newSyntheticKey(t, "kid-unknown")

	var fetchCount atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := fetchCount.Add(1)
		if n > 1 {
			select {
			case <-time.After(30 * time.Millisecond):
			case <-r.Context().Done():
				return
			}
		}
		body, _ := json.Marshal(map[string]any{"keys": []map[string]any{key1.jwk()}})
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(body)
	}))
	defer srv.Close()

	v, err := gateway.NewVerifier(gateway.Config{
		Issuer:          "https://acme.agents.example.test",
		Audience:        "https://api.example.com",
		JWKSURL:         srv.URL + gateway.JWKSPath,
		RefreshCooldown: 10 * time.Second,
		HTTPClient:      &http.Client{Timeout: 200 * time.Millisecond},
		Now:             func() time.Time { return now },
	})
	if err != nil {
		t.Fatal(err)
	}

	// Warm the cache with key1 (fetch #1).
	tok1 := key1.sign(t, map[string]any{"alg": "ES256", "typ": "gw+jwt", "kid": key1.kid}, baseClaims(nowUnix))
	if _, err := v.VerifyToken(context.Background(), tok1); err != nil {
		t.Fatalf("warm cache VerifyToken failed: %v", err)
	}
	if fetchCount.Load() != 1 {
		t.Fatalf("warm fetch count = %d, want 1", fetchCount.Load())
	}

	// Send 20 unknown-kid calls whose request contexts cancel quickly.
	// At most 1 refresh (total fetches <= 2) may occur inside the 10s cooldown.
	tokUnknown := keyUnknown.sign(t, map[string]any{"alg": "ES256", "typ": "gw+jwt", "kid": keyUnknown.kid}, baseClaims(nowUnix))
	for range 20 {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Millisecond)
		_, _ = v.VerifyToken(ctx, tokUnknown)
		cancel()
	}
	// Let the single detached refresh finish cleanly before closing the server.
	time.Sleep(60 * time.Millisecond)

	if got := fetchCount.Load(); got != 2 {
		t.Fatalf("total JWKS fetches after 20 canceled unknown-kid calls = %d, want 2 (1 warm + 1 cooldown-limited refresh)", got)
	}
}

// This fails if concurrent callers waiting on a timing-out JWKS fetch retry
// sequentially instead of sharing a single detached fetch.
func TestSlowJWKSWaitersShareSingleTimeout(t *testing.T) {
	nowUnix := int64(1800000030)
	key1 := newSyntheticKey(t, "kid-1")

	var fetchCount atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fetchCount.Add(1)
		select {
		case <-time.After(500 * time.Millisecond):
		case <-r.Context().Done():
		}
	}))
	defer srv.Close()

	v, err := gateway.NewVerifier(gateway.Config{
		Issuer:     "https://acme.agents.example.test",
		Audience:   "https://api.example.com",
		JWKSURL:    srv.URL + gateway.JWKSPath,
		HTTPClient: &http.Client{Timeout: 80 * time.Millisecond},
		Now:        func() time.Time { return time.Unix(nowUnix, 0).UTC() },
	})
	if err != nil {
		t.Fatal(err)
	}

	tok := key1.sign(t, map[string]any{"alg": "ES256", "typ": "gw+jwt", "kid": key1.kid}, baseClaims(nowUnix))

	const callers = 10
	var wg sync.WaitGroup
	errs := make([]error, callers)
	start := time.Now()
	for i := range callers {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			_, errs[idx] = v.VerifyToken(context.Background(), tok)
		}(i)
	}
	wg.Wait()
	elapsed := time.Since(start)

	if got := fetchCount.Load(); got != 1 {
		t.Fatalf("concurrent slow JWKS fetches = %d, want 1", got)
	}
	if elapsed > 400*time.Millisecond {
		t.Fatalf("concurrent slow JWKS took %v, expected ~1 timeout duration (<400ms)", elapsed)
	}
	for i, err := range errs {
		var verr *gateway.VerificationError
		if !errors.As(err, &verr) || verr.Code != gateway.ErrCodeJWKSFetch {
			t.Fatalf("caller %d: got err %v, want *VerificationError(jwks_fetch)", i, err)
		}
	}
}

// This fails if Attach clobbers an active local HTTP server span on the same
// trace, or fails to switch to _meta's remote parent when _meta supplies traceparent.
func TestAttachPreservesHTTPServerSpanAndOverridesForMetaParent(t *testing.T) {
	c := loadGatewayContract(t)
	v, _ := newContractVerifier(t, c, "", nil)
	claims, err := v.VerifyToken(context.Background(), c.ValidToken.Token)
	if err != nil {
		t.Fatal(err)
	}

	const httpTP = "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01"
	const metaSameTraceTP = "00-4bf92f3577b34da6a3ce929d0e0e4736-b7ad6b7169203331-01"

	t.Run("preserves active local server span when parent came from HTTP", func(t *testing.T) {
		exporter := tracetest.NewInMemoryExporter()
		tp := sdktrace.NewTracerProvider(sdktrace.WithSyncer(exporter))
		defer func() { _ = tp.Shutdown(context.Background()) }()

		// Simulate otelhttp creating a local server span under the incoming HTTP traceparent.
		tid, _ := trace.TraceIDFromHex("4bf92f3577b34da6a3ce929d0e0e4736")
		sid, _ := trace.SpanIDFromHex("00f067aa0ba902b7")
		remoteParent := trace.NewSpanContext(trace.SpanContextConfig{
			TraceID:    tid,
			SpanID:     sid,
			TraceFlags: trace.FlagsSampled,
			Remote:     true,
		})
		serverCtx, serverSpan := tp.Tracer("http").Start(
			trace.ContextWithRemoteSpanContext(context.Background(), remoteParent),
			"http.server",
		)

		headers := http.Header{}
		headers.Set("Traceparent", httpTP)
		headers.Set("Tracestate", "vendor=http")
		headers.Set("Baggage", "tenant=blue")

		call := gateway.Read(headers, nil, claims)
		attachedCtx := gateway.Attach(serverCtx, call)

		gotSC := trace.SpanContextFromContext(attachedCtx)
		if gotSC.SpanID() != serverSpan.SpanContext().SpanID() || gotSC.IsRemote() {
			t.Fatalf("Attach clobbered local server span: got %s (remote=%v), want local %s",
				gotSC.SpanID(), gotSC.IsRemote(), serverSpan.SpanContext().SpanID())
		}

		_, childSpan := tp.Tracer("app").Start(attachedCtx, "db.query")
		childSpan.End()
		serverSpan.End()

		wantOutboundTP := fmt.Sprintf("00-%s-%s-%s", serverSpan.SpanContext().TraceID(), serverSpan.SpanContext().SpanID(), serverSpan.SpanContext().TraceFlags())
		if got := gateway.OutboundHeaders(attachedCtx).Get("Traceparent"); got != wantOutboundTP {
			t.Fatalf("OutboundHeaders Traceparent = %q, want server span %q", got, wantOutboundTP)
		}
		if got := baggage.FromContext(attachedCtx).Member(gateway.BaggageKeyCustomer).Value(); got != "example-subject" {
			t.Fatalf("OTel baggage ar.customer = %q, want example-subject", got)
		}

		spans := exporter.GetSpans()
		var childParent trace.SpanID
		for _, s := range spans {
			if s.Name == "db.query" {
				childParent = s.Parent.SpanID()
			}
		}
		if childParent != serverSpan.SpanContext().SpanID() {
			t.Fatalf("db.query parent = %s, want local server span %s", childParent, serverSpan.SpanContext().SpanID())
		}
	})

	t.Run("overrides active local server span when parent came from _meta", func(t *testing.T) {
		exporter := tracetest.NewInMemoryExporter()
		tp := sdktrace.NewTracerProvider(sdktrace.WithSyncer(exporter))
		defer func() { _ = tp.Shutdown(context.Background()) }()

		tid, _ := trace.TraceIDFromHex("4bf92f3577b34da6a3ce929d0e0e4736")
		sid, _ := trace.SpanIDFromHex("00f067aa0ba902b7")
		remoteParent := trace.NewSpanContext(trace.SpanContextConfig{
			TraceID:    tid,
			SpanID:     sid,
			TraceFlags: trace.FlagsSampled,
			Remote:     true,
		})
		serverCtx, serverSpan := tp.Tracer("http").Start(
			trace.ContextWithRemoteSpanContext(context.Background(), remoteParent),
			"http.server",
		)

		headers := http.Header{}
		headers.Set("Traceparent", httpTP)
		meta := map[string]any{
			"traceparent": metaSameTraceTP,
			"tracestate":  "vendor=meta",
			"baggage":     "tenant=green",
		}

		call := gateway.Read(headers, meta, claims)
		attachedCtx := gateway.Attach(serverCtx, call)

		gotSC := trace.SpanContextFromContext(attachedCtx)
		if !gotSC.IsRemote() || gotSC.SpanID().String() != "b7ad6b7169203331" {
			t.Fatalf("expected _meta remote parent b7ad6b7169203331, got %s (remote=%v)", gotSC.SpanID(), gotSC.IsRemote())
		}

		_, toolSpan := tp.Tracer("mcp").Start(attachedCtx, "mcp.tool")
		toolSpan.End()
		serverSpan.End()

		spans := exporter.GetSpans()
		var toolParent trace.SpanID
		for _, s := range spans {
			if s.Name == "mcp.tool" {
				toolParent = s.Parent.SpanID()
			}
		}
		if toolParent.String() != "b7ad6b7169203331" {
			t.Fatalf("mcp.tool parent = %s, want _meta parent b7ad6b7169203331", toolParent)
		}
	})

	// Fails if Read treats a single MCP message whose _meta repeats the HTTP
	// traceparent as a distinct _meta parent and Attach clobbers the HTTP server span.
	t.Run("preserves active local server span when _meta repeats HTTP traceparent", func(t *testing.T) {
		exporter := tracetest.NewInMemoryExporter()
		tp := sdktrace.NewTracerProvider(sdktrace.WithSyncer(exporter))
		defer func() { _ = tp.Shutdown(context.Background()) }()

		tid, _ := trace.TraceIDFromHex("4bf92f3577b34da6a3ce929d0e0e4736")
		sid, _ := trace.SpanIDFromHex("00f067aa0ba902b7")
		remoteParent := trace.NewSpanContext(trace.SpanContextConfig{
			TraceID:    tid,
			SpanID:     sid,
			TraceFlags: trace.FlagsSampled,
			Remote:     true,
		})
		serverCtx, serverSpan := tp.Tracer("http").Start(
			trace.ContextWithRemoteSpanContext(context.Background(), remoteParent),
			"http.server",
		)

		headers := http.Header{}
		headers.Set("Traceparent", httpTP)
		headers.Set("Tracestate", "vendor=http")
		headers.Set("Baggage", "tenant=blue")
		meta := map[string]any{
			"traceparent": httpTP,
			"tracestate":  "vendor=meta",
			"baggage":     "tenant=green",
		}

		call := gateway.Read(headers, meta, claims)
		attachedCtx := gateway.Attach(serverCtx, call)

		gotSC := trace.SpanContextFromContext(attachedCtx)
		if gotSC.SpanID() != serverSpan.SpanContext().SpanID() || gotSC.IsRemote() {
			t.Fatalf("Attach clobbered local server span: got %s (remote=%v), want local %s",
				gotSC.SpanID(), gotSC.IsRemote(), serverSpan.SpanContext().SpanID())
		}

		_, toolSpan := tp.Tracer("mcp").Start(attachedCtx, "mcp.tool")
		toolSpan.End()
		serverSpan.End()

		wantOutboundTP := fmt.Sprintf("00-%s-%s-%s", serverSpan.SpanContext().TraceID(), serverSpan.SpanContext().SpanID(), serverSpan.SpanContext().TraceFlags())
		if got := gateway.OutboundHeaders(attachedCtx).Get("Traceparent"); got != wantOutboundTP {
			t.Fatalf("OutboundHeaders Traceparent = %q, want server span %q", got, wantOutboundTP)
		}
		if got := gateway.OutboundMeta(attachedCtx)["traceparent"]; got != wantOutboundTP {
			t.Fatalf("OutboundMeta traceparent = %q, want server span %q", got, wantOutboundTP)
		}
		// Carrier selection still keeps _meta's own baggage without mixing HTTP baggage.
		if got := baggage.FromContext(attachedCtx).Member("tenant").Value(); got != "green" {
			t.Fatalf("OTel baggage tenant = %q, want green", got)
		}

		spans := exporter.GetSpans()
		var toolParent trace.SpanID
		for _, s := range spans {
			if s.Name == "mcp.tool" {
				toolParent = s.Parent.SpanID()
			}
		}
		if toolParent != serverSpan.SpanContext().SpanID() {
			t.Fatalf("mcp.tool parent = %s, want local server span %s", toolParent, serverSpan.SpanContext().SpanID())
		}
	})
}

// This fails if invisible Unicode format characters (such as U+200B zero-width
// space) bypass ar.* key stripping or mismatch detection.
func TestInvisibleUnicodeFormatCharsStrippedFromBaggage(t *testing.T) {
	c := loadGatewayContract(t)
	v, _ := newContractVerifier(t, c, "", nil)
	claims, err := v.VerifyToken(context.Background(), c.ValidToken.Token)
	if err != nil {
		t.Fatal(err)
	}

	headers := http.Header{}
	headers.Set("Baggage", "tenant=blue,%E2%80%8Bar.session=evil,%E2%80%8Dar.customer=evil2")

	// Unproven call: invisible-prefix ar.* entries must be stripped from outbound baggage.
	unproven := gateway.Read(headers, nil, nil)
	unprovenBag := gateway.OutboundHeaders(gateway.Attach(context.Background(), unproven)).Get("Baggage")
	if unprovenBag != "tenant=blue" {
		t.Fatalf("unproven outbound baggage = %q, want %q", unprovenBag, "tenant=blue")
	}

	// Proven call: invisible-prefix forged ar.* entries must trigger Mismatch and be stripped.
	proven := gateway.Read(headers, nil, claims)
	if !proven.Proven || !proven.Mismatch {
		t.Fatalf("expected Proven=true Mismatch=true, got Proven=%v Mismatch=%v", proven.Proven, proven.Mismatch)
	}
	provenBag := gateway.OutboundHeaders(gateway.Attach(context.Background(), proven)).Get("Baggage")
	if strings.Contains(provenBag, "evil") || strings.Contains(provenBag, "%E2%80%8B") {
		t.Fatalf("invisible-prefix ar.* leaked into proven outbound baggage: %q", provenBag)
	}
}

// This fails if Read mixes _meta.baggage or raw _meta ar.* keys when neither
// _meta nor HTTP headers contain a valid traceparent.
func TestNoValidTraceparentFallsBackToHTTPCarrierOnly(t *testing.T) {
	t.Run("neither carrier has traceparent uses HTTP baggage only", func(t *testing.T) {
		headers := http.Header{}
		headers.Set("Baggage", "tenant=http,ar.customer=from%2Dhttp")
		meta := map[string]any{
			"baggage":     "tenant=meta,ar.customer=from%2Dmeta",
			"ar.agent":    "raw-meta-agent",
			"ar.customer": "raw-meta-customer",
		}

		call := gateway.Read(headers, meta, nil)
		if call.Proven {
			t.Fatal("expected Proven=false")
		}
		if call.Caller == nil || call.Caller.Subject != "from-http" || call.Caller.AgentIdentityID != "" {
			t.Fatalf("Caller = %+v, want only Subject=from-http from HTTP baggage", call.Caller)
		}
		outBag := gateway.OutboundHeaders(gateway.Attach(context.Background(), call)).Get("Baggage")
		if outBag != "tenant=http" {
			t.Fatalf("outbound baggage = %q, want %q", outBag, "tenant=http")
		}
	})

	t.Run("unproven meta parent ignores raw _meta ar.* keys when absent from _meta.baggage", func(t *testing.T) {
		meta := map[string]any{
			"traceparent": "00-0af7651916cd43dd8448eb211c80319c-b7ad6b7169203331-01",
			"baggage":     "tenant=meta",
			"ar.customer": "raw-meta-customer",
			"ar.agent":    "raw-meta-agent",
		}

		call := gateway.Read(nil, meta, nil)
		if call.Proven {
			t.Fatal("expected Proven=false")
		}
		if call.Caller != nil {
			t.Fatalf("Caller = %+v, want nil when _meta.baggage has no ar.* members", call.Caller)
		}
		outBag := gateway.OutboundHeaders(gateway.Attach(context.Background(), call)).Get("Baggage")
		if outBag != "tenant=meta" {
			t.Fatalf("outbound baggage = %q, want %q", outBag, "tenant=meta")
		}
	})
}

// This fails if failed JWKS fetches with an empty or expired cache hammer the
// JWKS endpoint without a short failure backoff.
func TestJWKSFailureBackoffWhenCacheEmptyOrExpired(t *testing.T) {
	c := loadGatewayContract(t)
	now := time.Unix(c.NowUnixSeconds, 0).UTC()

	var fetchCount atomic.Int32
	var healthy atomic.Bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fetchCount.Add(1)
		if !healthy.Load() {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(c.JWKS)
	}))
	defer srv.Close()

	v, err := gateway.NewVerifier(gateway.Config{
		Issuer:   c.ExpectedIssuer,
		Audience: c.ExpectedAudience,
		JWKSURL:  srv.URL + gateway.JWKSPath,
		Now:      func() time.Time { return now },
	})
	if err != nil {
		t.Fatal(err)
	}

	// 5 calls within 500ms of a 503 failure must trigger only 1 HTTP fetch.
	for i := range 5 {
		now = time.Unix(c.NowUnixSeconds, 0).UTC().Add(time.Duration(i) * 100 * time.Millisecond)
		_, err := v.VerifyToken(context.Background(), c.ValidToken.Token)
		var verr *gateway.VerificationError
		if !errors.As(err, &verr) || verr.Code != gateway.ErrCodeJWKSFetch {
			t.Fatalf("call %d: got %v, want ErrCodeJWKSFetch", i, err)
		}
	}
	if got := fetchCount.Load(); got != 1 {
		t.Fatalf("JWKS fetches during 1s failure backoff = %d, want 1", got)
	}

	// Once 1s failure backoff elapses, a retry hits the endpoint and succeeds.
	healthy.Store(true)
	now = time.Unix(c.NowUnixSeconds, 0).UTC().Add(time.Second)
	claims, err := v.VerifyToken(context.Background(), c.ValidToken.Token)
	if err != nil || claims == nil {
		t.Fatalf("expected recovery after failure backoff, got (%+v, %v)", claims, err)
	}
	if got := fetchCount.Load(); got != 2 {
		t.Fatalf("JWKS fetches after backoff recovery = %d, want 2", got)
	}
}

// This fails if NewVerifier accepts a non-loopback plain http:// JWKSURL or
// rejects loopback http:// URLs.
func TestJWKSURLPlainHTTPLoopbackOnly(t *testing.T) {
	cases := []struct {
		name    string
		jwksURL string
		wantErr bool
	}{
		{name: "https remote accepted", jwksURL: "https://jwks.example.com/.well-known/gateway-jwks.json", wantErr: false},
		{name: "http localhost accepted", jwksURL: "http://localhost:8080/.well-known/gateway-jwks.json", wantErr: false},
		{name: "http 127.0.0.1 accepted", jwksURL: "http://127.0.0.1:8080/.well-known/gateway-jwks.json", wantErr: false},
		{name: "http ::1 accepted", jwksURL: "http://[::1]:8080/.well-known/gateway-jwks.json", wantErr: false},
		{name: "http remote host rejected", jwksURL: "http://jwks.example.com/.well-known/gateway-jwks.json", wantErr: true},
		{name: "http private IP rejected", jwksURL: "http://10.0.0.1/.well-known/gateway-jwks.json", wantErr: true},
		{name: "http 127.0.0.2 rejected", jwksURL: "http://127.0.0.2:8080/.well-known/gateway-jwks.json", wantErr: true},
		{name: "http localhost prefix host rejected", jwksURL: "http://localhost.example.com/jwks.json", wantErr: true},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := gateway.NewVerifier(gateway.Config{
				Issuer:   "https://acme.agents.example.test",
				Audience: "https://api.example.com",
				JWKSURL:  tc.jwksURL,
			})
			if tc.wantErr {
				var cerr *gateway.ConfigError
				if !errors.As(err, &cerr) {
					t.Fatalf("expected *ConfigError for %q, got %v", tc.jwksURL, err)
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error for %q: %v", tc.jwksURL, err)
			}
		})
	}
}

// This fails if JWS segment decoding accepts non-canonical base64url with
// non-zero trailing padding bits.
func TestNonCanonicalBase64URLRejected(t *testing.T) {
	c := loadGatewayContract(t)
	v, _ := newContractVerifier(t, c, "", nil)

	parts := strings.Split(c.ValidToken.Token, ".")
	if len(parts) != 3 {
		t.Fatalf("unexpected token segments: %d", len(parts))
	}
	sig := parts[2]
	// A 64-byte signature encodes to 86 base64url chars where the last char has
	// 4 unused low bits. Flipping the lowest unused bit ('A' -> 'B') yields an
	// identical decoded byte slice under non-strict decoding, which Strict() rejects.
	if sig[len(sig)-1] != 'A' {
		t.Fatalf("expected contract validToken signature to end in 'A', got %q", sig[len(sig)-1])
	}
	mutated := parts[0] + "." + parts[1] + "." + sig[:len(sig)-1] + "B"

	claims, err := v.VerifyToken(context.Background(), mutated)
	var verr *gateway.VerificationError
	if !errors.As(err, &verr) || verr.Code != gateway.ErrCodeInvalidSignature || claims != nil {
		t.Fatalf("expected ErrCodeInvalidSignature for non-canonical base64url, got (%+v, %v)", claims, err)
	}
}

// This fails if invalid or oversized (>512 bytes) tracestate is retained or
// forwarded verbatim.
func TestTracestateValidatedAndSizeCapped(t *testing.T) {
	const tp = "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01"

	cases := []struct {
		name       string
		tracestate string
		want       string
	}{
		{name: "valid single member", tracestate: "vendor=http", want: "vendor=http"},
		{name: "valid multiple members", tracestate: "vendor=http,other=1", want: "vendor=http,other=1"},
		{name: "oversized >512 bytes dropped", tracestate: "vendor=" + strings.Repeat("a", 510), want: ""},
		{name: "uppercase key invalid dropped", tracestate: "VENDOR=http", want: ""},
		{name: "missing equals invalid dropped", tracestate: "not-a-member", want: ""},
		{name: "duplicate key invalid dropped", tracestate: "vendor=a,vendor=b", want: ""},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			headers := http.Header{}
			headers.Set("Traceparent", tp)
			headers.Set("Tracestate", tc.tracestate)

			call := gateway.Read(headers, nil, nil)
			if call.Tracestate != tc.want {
				t.Fatalf("call.Tracestate = %q, want %q", call.Tracestate, tc.want)
			}
			ctx := gateway.Attach(context.Background(), call)
			if got := gateway.OutboundHeaders(ctx).Get("Tracestate"); got != tc.want {
				t.Fatalf("OutboundHeaders Tracestate = %q, want %q", got, tc.want)
			}
			if got := gateway.OutboundMeta(ctx)["tracestate"]; got != tc.want {
				t.Fatalf("OutboundMeta tracestate = %q, want %q", got, tc.want)
			}
		})
	}
}
