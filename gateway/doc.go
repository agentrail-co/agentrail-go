// Copyright 2026 Agentrail. Licensed under the Apache License, Version 2.0.

// Package gateway verifies signed Agentrail Agent Gateway assertions and
// propagates trace and caller context across downstream HTTP and MCP calls.
//
// A server behind an Agent Gateway configures a [Verifier] with its gateway
// issuer origin and its own upstream audience origin, then verifies each
// incoming request offline against cached ES256 JWKS public keys:
//
//	verifier, err := gateway.NewVerifier(gateway.Config{
//		Issuer:   "https://acme.agents.agentrail.co",
//		Audience: "https://api.example.com",
//	})
//	if err != nil {
//		return err
//	}
//
//	claims, err := verifier.Verify(r.Context(), r.Header)
//	if err != nil {
//		http.Error(w, "invalid gateway assertion", http.StatusUnauthorized)
//		return
//	}
//	call := gateway.Read(r.Header, nil, claims)
//	ctx := gateway.Attach(r.Context(), call)
//
// When [Call.Proven] is true, [Call.Caller] and [Call.Claims] come solely from
// the verified gateway assertion. When [Call.Proven] is false, [Call.Caller]
// holds best-effort values read from unsigned baggage for logging only, and
// [OutboundHeaders] and [OutboundMeta] strip all unproven ar.* entries.
// Outbound helpers never forward Authorization or
// X-Agentrail-Gateway-Assertion headers.
//
// [Verifier.Verify] checks X-Agentrail-Gateway-Assertion first and fails closed
// on any invalid token (including any wrong typ). It falls back to
// Authorization: Bearer only when X-Agentrail-Gateway-Assertion is absent,
// treating non-gw+jwt Bearer tokens (such as opaque application tokens or an
// application's own OAuth/OIDC JWTs with typ "JWT" or "at+jwt") as the
// application's own credentials by returning (nil, nil).
//
// Send [OutboundHeaders] only to your own internal services, because baggage
// carries customer and session identifiers (ar.*). Do not merge
// [OutboundHeaders] onto an http.RoundTripper where OpenTelemetry HTTP
// auto-instrumentation (such as otelhttp.NewTransport) already injects
// traceparent, or outgoing requests will carry duplicate traceparent headers.
//
// This package uses only the Go standard library and OpenTelemetry API packages
// (trace, baggage, propagation); it does not depend on the OpenTelemetry SDK
// or register any global providers.
package gateway
