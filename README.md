# Agentrail for Go

[![Go Reference](https://pkg.go.dev/badge/github.com/agentrail-co/agentrail-go.svg)](https://pkg.go.dev/github.com/agentrail-co/agentrail-go)
[![CI](https://github.com/agentrail-co/agentrail-go/actions/workflows/ci.yml/badge.svg)](https://github.com/agentrail-co/agentrail-go/actions/workflows/ci.yml)
[![Go version](https://img.shields.io/github/go-mod/go-version/agentrail-co/agentrail-go)](https://github.com/agentrail-co/agentrail-go/blob/main/go.mod)
[![Licence](https://img.shields.io/github/license/agentrail-co/agentrail-go)](https://github.com/agentrail-co/agentrail-go/blob/main/LICENSE)

`agentrail-go` adds your Go servers to the journeys [Agentrail](https://www.agentrail.co)
follows: the requests your server answers, the calls it makes, the identity your
application verified, the milestones you name, your `slog` logs and your MCP traffic.
It is built on OpenTelemetry, registers no globals, runs beside Sentry, Datadog and
your own OpenTelemetry with nothing in them to change, and never sends raw identities,
or bodies, arguments and results, unless you turn on MCP payload capture
(`Options.MCP.CapturePayloads`, with a required `Redact` hook).

## Requirements

- Go 1.26 or later
- A server source in Agentrail: open **Journeys**, select **Set up** and choose
  **Your servers**. Agentrail shows its **Secret** and **Hash key** once. Keep both
  on the server, for example as `AGENTRAIL_SECRET` and `AGENTRAIL_HASH_KEY`.

## Install

```sh
go get github.com/agentrail-co/agentrail-go@latest
```

## Quick start

> **Using a coding agent?** Run `npx agentrail-skills@latest` (from [agentrail-skills](https://github.com/agentrail-co/agentrail-skills)) and tell Claude Code, Codex, Cursor, or Antigravity **"Set up Agentrail"** to wire up `agentrail-go` automatically.

```go
capture, err := agentrail.New(ctx, agentrail.Options{
	Collector: agentrail.CollectorOptions{
		Endpoint: "https://<collector>/ingest/otlp",
		Secret:   os.Getenv("AGENTRAIL_SECRET"),
	},
	HashKey:         os.Getenv("AGENTRAIL_HASH_KEY"),
	ServiceName:     "orders-api",
	OutboundOrigins: []string{"https://inventory.example.com"},
})
if err != nil {
	return err // an option is wrong
}

// Record incoming requests, and the outgoing calls made with this client.
server := &http.Server{Addr: ":8080", Handler: capture.Middleware(mux)}
inventory := &http.Client{Transport: capture.Transport(nil)}

// In a handler, once your application has authenticated the caller:
err = capture.Identify(r.Context(), agentrail.VerifiedIdentity{
	Kind: agentrail.PrincipalUser, ID: user.ID,
})

// Name the steps that matter. Your error and panic come back unchanged.
err = capture.WithMilestone(r.Context(), "checkout.confirm",
	agentrail.MilestoneContext{Surface: agentrail.SurfaceCustom, Kind: "checkout.confirm"},
	func(ctx context.Context) error { return confirmOrder(ctx, inventory) })

// On shutdown: stop taking requests first, then send what is queued.
_ = server.Shutdown(shutdownCtx)
_ = capture.Shutdown(shutdownCtx)
```

For an MCP server, wrap its handler (or, for stdio, its transport) and its tools:

```go
mcpHandler := sdk.NewStreamableHTTPHandler(getServer, nil)
mux.Handle("/mcp", capturemcp.Handler(capture, mcpHandler))
// stdio: server.Connect(ctx, capturemcp.Transport(capture, &sdk.StdioTransport{}), nil)
sdk.AddTool(server, tool, capturemcp.Tool(capture, "confirm_order", confirmOrder))
```

Under `capturemcp.Handler`, each MCP span also says how the HTTP request that
carried its message was made, which is how Agentrail tells one agent product from
another: the method, the URL (its query cut to Agentrail's marker), the status,
the user agent, the header names (never a value; lower-cased and sorted, as Go
keeps neither their case nor their order), Accept, Accept-Encoding and the
JSON-RPC id. A message over stdio carries none of these.

When a customer's CLI uses [`agentrail-cli-sdk`](https://www.npmjs.com/package/agentrail-cli-sdk),
its requests say which command an agent ran, in which run and session. The
middleware records that on the request's span, the session only as a keyed hash,
so the agent's CLI runs join its journey. There is nothing to configure.

`New` never reads environment variables, so check yours are set before calling it.
Only the exact origins in `OutboundOrigins` receive Agentrail's trace context.
Complete programs: [HTTP server](https://github.com/agentrail-co/agentrail-go/blob/main/examples/http/main.go),
[MCP server](https://github.com/agentrail-co/agentrail-go/blob/main/examples/mcp/main.go),
[beside OpenTelemetry](https://github.com/agentrail-co/agentrail-go/blob/main/coexistence/examples/beside-otel/main.go).

## Actor Trust

Create a server-side client with your workspace API secret. Pass the incoming
request context so a cancelled signup also cancels its checkpoint.

```go
trust, err := agentrail.NewTrustClient(agentrail.TrustClientOptions{
    SecretKey: os.Getenv("AGENTRAIL_SECRET_KEY"),
})
if err != nil { return err }
outcome, err := trust.Checkpoint(r.Context(), agentrail.TrustCheckpointInput{
    Surface: agentrail.TrustSurfaceAPI,
    Checkpoint: agentrail.TrustCheckpointSignup,
    IncomingRequest: r,
})
if err != nil { return err } // includes *TrustClientConfigError on HTTP 401/403
if guidance := agentrail.FormatAgentTrustResponse(outcome); guidance != nil {
    w.Header().Set("Content-Type", "application/json")
    w.WriteHeader(guidance.Status)
    return json.NewEncoder(w).Encode(guidance.Body)
}
```

The default client deadline is 1 second. `Checkpoint` returns the context error on
caller cancellation or deadline. `EvaluateCheckpoint` preserves its degraded
allow on cancellation or deadline. A transient failure or invalid verdict yields
`Degraded: true` and allows the request. Use `EffectiveTrustAction` for custom
enforcement. Shadow recommendations always allow. To include an owner claim
link in the JSON guidance, pass `TrustGuidanceOptions{ClaimURL: claimURL}`.

Set `MaxPendingReplays` to a positive capacity to keep serialized checkpoints,
including any supplied identity evidence, in memory after transient failures.
Replay is disabled by default. A full queue drops new failures. Each entry
expires 23 hours after the original attempt. `FlushPendingReplays(ctx)` returns
the delivered count and an error. On HTTP 401 or 403 it returns a
`*TrustClientConfigError` and keeps the rejected checkpoint at the front of the
queue with its original idempotency key and expiry.

To supply the client IP, set `TrustRequestOptions.IP` to a verified address,
configure `TrustedProxyHops` with the number of trusted proxies that append to
`X-Forwarded-For`, or enable `TrustPeerAddress` for direct connections. Enable
`TrustCloudflareHeader` when your edge verifies Cloudflare supplied it. The
deprecated `TrustedProxyHeaders` option supports proxies that overwrite all
client address headers when neither narrower option is set. The helper
forwards a valid self-test marker and actor cookie on the checkpoint. CLI
requests can carry the optional `mid` string (a salted 64-character lowercase
hex digest). Use `CLIMachineID(workspaceID)` to derive a workspace-specific
identifier. For an MCP checkpoint, use `capturemcp.TrustRequestFacts(req)` to
get the session protocol and capability names.

Use `GetGrant(ctx, accountID)` to read the account's standing grant. Pass
`WithTrustAccountKind(TrustAccountOrg)` for organizations. A degraded lookup can
include a cached grant after a transient failure if that grant was confirmed in
the past five minutes. A successful lookup with a nil grant means the account
has no grant.

Use `VerifyTrustWebhookHeaders(rawBody, r.Header, secrets)` and check `result.OK`
before calling `ParseTrustGrantRevokedWebhook(rawBody)`. Supply the exact
received bytes. For a boolean result, pass the signature header value into
`VerifyTrustWebhook(rawBody, signatureHeader, secrets)`. During the 24-hour
rotation window, pass both active secrets and remove the previous one when its
grace period ends. Delivery timestamps have a separate
five-minute tolerance. After verifying and parsing a revocation, call
`InvalidateGrantByHash(event.AccountHash)` to evict it immediately.

## Agent Gateway

The `gateway` subpackage (`github.com/agentrail-co/agentrail-go/gateway`) verifies
signed Agent Gateway ES256 assertions offline against your gateway's cached JWKS
and propagates W3C Trace Context and caller baggage to downstream HTTP and MCP
calls. It uses only the Go standard library and OpenTelemetry API packages (no
OpenTelemetry SDK dependency).

```go
verifier, err := gateway.NewVerifier(gateway.Config{
	Issuer:   "https://acme.agents.agentrail.co",
	Audience: "https://api.example.com",
})
if err != nil {
	return err
}

claims, err := verifier.Verify(r.Context(), r.Header)
if err != nil {
	http.Error(w, "invalid gateway assertion", http.StatusUnauthorized)
	return
}

call := gateway.Read(r.Header, mcpMeta, claims)
ctx := gateway.Attach(r.Context(), call)

// Propagate trace context and proven caller baggage to downstream HTTP or MCP calls:
for k, vals := range gateway.OutboundHeaders(ctx) {
	downstreamReq.Header[k] = vals
}
downstreamMeta := gateway.OutboundMeta(ctx)
```

`Verify` checks `X-Agentrail-Gateway-Assertion` first (failing closed on any
invalid token, including a wrong `typ`) and falls back to
`Authorization: Bearer` only when that header is absent. When falling back to
`Authorization: Bearer`, non-`gw+jwt` bearer tokens (such as opaque application
tokens or your own OAuth/OIDC JWTs with `typ` `"JWT"` or `"at+jwt"`) are treated
as your application's own credentials and return `(nil, nil)` with
`Call.Proven == false`. `Call.Proven` is true only when a verified assertion
includes `agent_identity_id`. Forged `ar.*` entries in inbound baggage or
`_meta` set `Call.Mismatch = true` and are dropped in favor of the verified
claims. Unproven `ar.*` entries are never forwarded, and `OutboundHeaders` never
emits `Authorization` or `X-Agentrail-Gateway-Assertion`. If a local
OpenTelemetry child span is active on `ctx`, `OutboundHeaders` and
`OutboundMeta` automatically upgrade `traceparent` and `tracestate` to that
span.

Send `OutboundHeaders` only to your own internal services, as its `baggage`
carries customer and session identifiers (`ar.*`). Do not merge
`OutboundHeaders` onto a client transport where OpenTelemetry HTTP
auto-instrumentation (such as `otelhttp.NewTransport`) already injects
`traceparent`, or outgoing requests will carry duplicate `traceparent` headers.

## Beside Sentry, Datadog and OpenTelemetry

A server that already runs Sentry, Datadog or its own OpenTelemetry uses the same
setup and changes nothing in theirs. Agentrail keeps its own tracer and logger,
registers no OpenTelemetry global, and keeps its current span in a place of its own
in the request's context. The other tracer's spans stay where they were, its trace
headers still reach the services you call, and Agentrail records the same spans
with or without it. Put the other tracer's middleware and client transport outside
Agentrail's:

```go
server := &http.Server{Addr: ":8080", Handler: otelhttp.NewHandler(capture.Middleware(mux), "orders-api")}
inventory := &http.Client{Transport: otelhttp.NewTransport(capture.Transport(nil))}
```

Sentry's `sentryhttp` handler and `sentryhttpclient` round tripper, and Datadog's
`httptrace.WrapHandler` and `httptrace.WrapRoundTripper`, go in the same places.
`Transport` takes a concrete `*http.Transport` (or nil), so Agentrail's headers are
set next to the network.

On calls to any origin outside `OutboundOrigins`, the other tracer's headers
(`traceparent`, `tracestate`, `baggage`, `sentry-trace`, `x-datadog-*`) go out as it
set them, and Agentrail's own never do. On a call to an allowed origin, Agentrail's
signed `traceparent` replaces the other tracer's and its `tracestate` is dropped;
its other headers go through unchanged. One limit follows for a tracer that
propagates by `traceparent` alone, as OpenTelemetry does by default: its trace for
that one hop continues under Agentrail's trace ID. Sentry (`sentry-trace`) and
Datadog (`x-datadog-*`) keep their own trace there, as their headers go through.

Agentrail records only its own spans. Spans your code or its libraries start inside
a request go to your tracer, not to Agentrail, and `trace.SpanFromContext` in a
handler returns your tracer's span, never Agentrail's.

### Upgrading from 0.4

0.5.0 has one setup, `New`, for every server. Removed: `NewProcessors`, the
`Processors` type (`SpanProcessor`, `LogProcessor`, `Propagator`, `Bind`,
`Sampler`), `Options.Propagator` and `ErrUnbound`. Replace them with `New` and keep
your provider as it was. Your own spans and OpenTelemetry log records are no longer
copied to Agentrail, and calls made while answering a request now keep your trace
headers.

## Documentation

| Topic | Guide |
| --- | --- |
| Set up, identity, milestones, logs, MCP, location | [Install the Go SDK](https://www.agentrail.co/docs/guides/journeys-go) |
| Every option, Sentry, Datadog and OpenTelemetry, delivery and error codes | [Go SDK reference](https://www.agentrail.co/docs/guides/journeys-go-reference) |
| Leaving out health checks and your own services | [Leave out your own servers](https://www.agentrail.co/docs/guides/journeys-own-servers) |
| Workflow attempts and plugin calls | [Plugin workflow tracking](https://www.agentrail.co/docs/guides/plugin-performance) |
| What is sent, and what never is | [What Agentrail records](https://www.agentrail.co/docs/guides/journeys-data) |
| Package API | [pkg.go.dev](https://pkg.go.dev/github.com/agentrail-co/agentrail-go) |

The same SDK for other languages: [Node](https://github.com/agentrail-co/agentrail-js/tree/main/packages/node)
and [Python](https://github.com/agentrail-co/agentrail-python). Before 1.0, a minor
version may change the API.

## Contributing

Bugs and questions: [GitHub issues](https://github.com/agentrail-co/agentrail-go/issues).
Building, testing and releasing: [CONTRIBUTING.md](https://github.com/agentrail-co/agentrail-go/blob/main/CONTRIBUTING.md).

## Licence

[Apache-2.0](https://github.com/agentrail-co/agentrail-go/blob/main/LICENSE).
