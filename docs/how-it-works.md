# How agentrail-go works

The detail behind the [README](../README.md): what each part of the SDK
guarantees, and what it deliberately does not do. Read the README first.

## HTTP capture and signed handoffs

`New` owns local tracer and logger providers; it registers no globals and performs
no process-wide HTTP patching. Install the middleware once and use the wrapped
HTTP client for participating outbound calls. Agentrail records only the spans it
starts itself: spans other code starts inside a request belong to the
application's tracer and are not copied. `Transport` accepts a concrete
`*http.Transport`, or nil for a shared standard network transport. This keeps
Agentrail's headers next to the network rather than allowing a nested tracing
transport to overwrite them after signing. Install other client middleware,
tracing transports included, outside it.

The middleware preserves response streaming and optional writer interfaces. It
records the admitted scope: installed after authentication, it does not claim to
capture earlier authentication or parsing. Another tracer's middleware can wrap
it; see [beside other tracers](#beside-sentry-datadog-and-opentelemetry). A Go
`ServeMux` route pattern is captured when available.

Valid signed handoffs continue their trace. Public or refused context starts a
fresh trace with a directional link to a valid caller trace. The signature binds
the workspace key ID, traceparent, method, exact encoded path/query and a
millisecond issue time valid for 60 seconds. Configure the same workspace key
across participating edge/backend services and keep clocks synchronized. Apply
path/query rewrites before signing. Forwarded headers and caller-declared IDs do
not establish trust. Calls a managed request makes keep the application's trace
headers and lose Agentrail's own (`x-agentrail-trace-handoff`, and a CLI's
`x-agentrail-cli`). Only exact allowed origins receive newly signed propagation:
its `traceparent` replaces the application's, and the application's `tracestate`
is dropped. Calls to the collector's own ingestion paths also lose `traceparent`,
`tracestate`, `baggage` and `sentry-trace`. Redirects are checked at each
destination, independently of an overridden Host header.

Use `IgnoreIncomingRequest` for trusted internal callers or health endpoints.
Validate any shared secret before configuring a matching callback. Collector
exports are excluded. If this middleware also runs on a collector server, use
`IgnoreIncomingRequest` in that server's configuration to exclude its known
ingestion routes. The SDK does not infer collector ingress from a Host header,
port or path shared with an unrelated application.

## Approximate IP location

Set `Options.IncomingLocation` to a synchronous
`func(*http.Request) (agentrail.IPLocation, error)` that reads trusted platform
metadata or a local database loaded at startup. `IPLocation` contains `Country`,
`Region`, `City` and `Source`. Country is a two-letter uppercase code; empty place
fields mean unknown. Return `agentrail.IPLocation{}` for an unavailable location.
Region and city are shortened to 128 UTF-16 units; empty values are omitted.
Use `LocationDBIP`, `LocationCloudflare`, `LocationVercel` or
`LocationConfigured` as the source. An empty source defaults to `LocationConfigured`.

Resolve the original client address using your application's trusted-proxy
configuration, skip private and reserved addresses, and never trust an arbitrary
forwarded header. The SDK does not look up the exporter connection's IP or send
client addresses to a geolocation service. The hook must return promptly and be
safe for concurrent calls. Its value is captured before the handler runs and is
shared only with that request's entry spans and nested milestones. Supporting
spans and logs do not gain location attributes. The collector derives the
observation time from each entry span's start time.

Lookup errors, callback panics, invalid country codes and unsupported sources
report `location_failed` through `OnError`; the application response continues
without location. No hook means no location. Approximate locations describe a
network exit, which can belong to a VPN, proxy or hosted agent rather than its user.

## Identity and milestones

```go
// Only after the application has authenticated this identity:
err := capture.Identify(r.Context(), agentrail.VerifiedIdentity{
    Kind: agentrail.PrincipalAgentRegistration,
    ID: authenticatedAgentID,
    ActingUserID: authenticatedUserID,
})
if err != nil { return err }
err = capture.WithMilestone(r.Context(), "checkout.confirm",
    agentrail.MilestoneContext{
        Surface: agentrail.SurfaceCustom, Kind: "checkout.confirm",
    }, func(ctx context.Context) error { return confirmOrder(ctx) })
```

`Identify` hashes IDs before export. Supported principal kinds are user,
agent_registration, agent_instance, oauth_client and api_key. Repeating the same
assertion has no effect; a conflicting assertion records an auth milestone and
preserves the original principal. Shared request state is safe across child
goroutines. Spans already ended before authentication cannot acquire a later
identity assertion. Work must retain the provided context; unrelated contexts
never inherit identity. Identify outside a managed operation reports a capture
issue. Invalid configuration/identity inputs return an error.

`Milestone` records an instant step. `StartMilestone` returns a child context and
an end function taking the application error. `WithMilestone` scopes a callback,
returns its original error and rethrows its original panic. Names/kinds must be
stable non-sensitive labels of 1–256 UTF-16 units, matching the collector limits.
Invalid milestone input reports a capture issue and leaves application work
running. Standalone milestones create their own managed scope.

## Structured logs

```go
logger := slog.New(agentrailslog.NewHandler(capture, existingHandler))
logger.ErrorContext(r.Context(), "private message", "err", applicationError,
    "event.name", "checkout.failed")
capture.Log(r.Context(), agentrail.StructuredLog{
    SeverityNumber: 17, ErrorType: "PaymentDeclined", EventName: "checkout.failed",
})
```

Import the adapter as `agentrailslog "github.com/agentrail-co/agentrail-go/slog"`.
Use context-bearing logger calls for exact span correlation: a log is correlated
to Agentrail's current span in the context, never to another tracer's current
span, whose trace Agentrail does not receive. The adapter
preserves the existing handler's output, groups, filtering and errors.
`LogValuer` attributes are evaluated only by the application handler and are
excluded from capture.

Default exports contain severity, error type, event name, stable per-record ID
and exact span correlation. Message text, arbitrary attributes, exception
messages, request bodies and raw identities stay out. URL evidence retains only
valid Agentrail `h` markers; oversized optional URLs are omitted without losing
the entry. Resource metadata is reduced to service/component/hash-key identity.
Other customer exporters retain their original input.

Message fields require `Logs: agentrail.LogsOptions{IncludeFields: []string{"message"}}`.
Only explicitly selected scalar fields are encoded, in allowlist order, as valid
JSON bounded to 4,096 UTF-16 units including escaping and keys. Grouped slog keys
use dot notation. Do not select credentials or sensitive customer content. Set
`ExcludeUncorrelated: true` to omit logs outside managed requests. Generic logs
never create journey proof. Choose non-sensitive service names, routes, operation
names and user agents, as those remain customer-controlled context.

## Beside Sentry, Datadog and OpenTelemetry

`New` is the only setup, with or without another tracer, and nothing in that
tracer's setup changes. Put its middleware and client transport outside
Agentrail's, as [the beside-otel example](../coexistence/examples/beside-otel/main.go) does
with `otelhttp`:

```go
server := &http.Server{Handler: otelhttp.NewHandler(capture.Middleware(mux), "orders-api")}
client := &http.Client{Transport: otelhttp.NewTransport(capture.Transport(nil))}
```

Sentry's `sentryhttp.New(...).Handle` and `sentryhttpclient.NewSentryRoundTripper`,
and Datadog's `httptrace.WrapHandler` and `httptrace.WrapRoundTripper`, go in the
same places.

Agentrail keeps its current span under a context key of its own. The middleware,
milestones, identity conflicts, MCP spans, outbound calls and logs read and write
that key only: OpenTelemetry's current span (otelhttp's, or one the application
started) is never taken as a parent, cleared or replaced, and Sentry's and
Datadog's spans live in their own context keys. So, inside a request:

- The other tracer continues the caller's trace, its spans stay children of its
  own server span, and `trace.SpanFromContext` returns its span, not Agentrail's.
- A call to an ordinary origin carries the other tracer's `traceparent`,
  `tracestate`, `baggage`, `sentry-trace` and `x-datadog-*` headers as it set them,
  and none of Agentrail's.
- A call to an exact allowed origin carries Agentrail's signed `traceparent` and
  handoff in place of the other tracer's `traceparent`, without its `tracestate`.
  Its other headers go through. That is the one limit, and only for a tracer
  that propagates by `traceparent` alone, as OpenTelemetry does by default: its
  trace for that one hop continues under Agentrail's trace ID. Sentry's
  `sentry-trace` and Datadog's `x-datadog-*` go through, so the allowed origin's
  Sentry or Datadog continues their own trace.
- Agentrail records the same spans as without the other tracer, and its logs
  are correlated to its own spans.

A milestone outside a request, inside another tracer's span, starts its own
trace with a link to that span, which stays current for the work inside it.

The `coexistence` module of this repository tests this with otelhttp,
`sentry-go` and `dd-trace-go`, and holds the beside-otel example; it is a module
of its own so their dependencies never enter agentrail-go's.

`New` sets its exporters' headers, compression, timeout and TLS (no
certificate, client certificate or key), its sampler, and its span and log
record limits itself, so the application's OTEL_* variables for these, which
configure its own OpenTelemetry, never reach Agentrail's exports.

0.5.0 removed the setup that put Agentrail's processors on the application's
tracer provider: `NewProcessors`, `Processors` with its `SpanProcessor`,
`LogProcessor`, `Propagator`, `Bind` and `Sampler`, `Options.Propagator` and
`ErrUnbound`. Spans and OpenTelemetry log records the application records are no
longer copied to Agentrail.

## MCP

Import `github.com/agentrail-co/agentrail-go/mcp`. See
[the MCP example](../examples/mcp/main.go).

**Transport spans.** `Handler(capture, h)` wraps an `sdk.StreamableHTTPHandler`
or `sdk.SSEHandler`; mount it inside `capture.Middleware`. `Transport(capture, t)`
wraps a transport the application passes to `Server.Connect` (stdio, in-memory,
`IOTransport`). Nothing is patched: without a wrapper there are no transport
spans. Each JSON-RPC request or notification the server receives becomes one
span and one step (`agentrail.step.surface` `mcp`; kind `tool.call` for
`tools/call`, `mcp.<method>` otherwise), including `initialize`, `tools/list`,
`notifications/initialized` and requests the SDK refuses before any middleware,
such as an unknown method. Names are `mcp.<method>`, or `mcp.<method>:<target>`
where the target is the tool or prompt name, or the resource URI without its
userinfo, query or fragment, the client sent, bounded to 256 UTF-16 units. Attributes are `agentrail.mcp.layer`
`transport`, `agentrail.mcp.method` (left off when it does not match the
collector's pattern), client name and version (the message's `_meta`
clientInfo, else what initialize declared), the protocol version the message
itself carried (`_meta`, the `Mcp-Protocol-Version` header or initialize params,
else what initialize declared), the keyed hash of a `Mcp-Session-Id` the server
issued on an initialize answer (the same HMAC as principal IDs; never an ID only
a request carried, so absent for stdio, in-memory, SSE and stateless sessions), the encoded size in bytes of the request and of
its response (as `jsonrpc.EncodeMessage` writes them; no response size for a
notification), `agentrail.mcp.jsonrpc.error_code` for a JSON-RPC error (omitted when the code
is outside 32 bits, which the collector refuses) and
`agentrail.mcp.result.is_error` for a failed tool result. Both set status ERROR,
with `error.type` `McpJsonRpcError` or `tool_error`. A tool whose wrapped
callback returned an error or panicked is a failed call, not a failed result:
the SDK answers a typed tool's error with an `IsError` result of its own, so
the transport span keeps `agentrail.mcp.result.is_error` but its `error.type` is
the callback span's (the error's Go type, or `panic`), unless the answer was a
JSON-RPC error. A request the HTTP
layer refuses with status 400 or more and no JSON-RPC answer after reading it
(in protocols before 2026-07-28, a plain-text 400 for an unknown method) is
ERROR with `error.type` `McpTransportRejected` and no code. A request whose
JSON-RPC id repeats one still pending ends the earlier call the same way. The span ends when the response is written, before the
client can read it.

**Request facts.** A transport span of a message `Handler` received also says
what the HTTP request that carried it said of itself (the contract's
`otlp.mcpSpans.requestFacts`): `http.request.method`; `url.full`, its query cut
to valid `h` markers as on HTTP spans; `http.response.status_code` when the
answer came on that request's response (a Streamable HTTP answer, or a refusal;
not a notification, whose span ends as it is read, nor a legacy SSE call,
answered on the stream); `user_agent.original`;
`agentrail.http.request.header_names`, the names only and never a value,
lower-cased and sorted because `http.Header` keeps neither case nor order, cut
at a whole name within 4,096 characters; `agentrail.http.request.accept` and
`agentrail.http.request.accept_encoding`, the values as sent (several lines
joined with `, `), each absent when the request sent none; and
`agentrail.mcp.jsonrpc.id`, the id as text, a number in decimal (absent on a
notification, and past the collector's 128 characters). Every message of a
batch carries its request's facts. The names are those the handler receives,
so a header a middleware in front of it adds is listed; the collector drops the
names proxies add. net/http keeps three names out of `Header`, and each is added
back when the client sent it: `host` on HTTP/1.x (an HTTP/2 request names its
host in `:authority`, which is no header, and a `host` field it does send stays
in `Header`), `transfer-encoding` and `trailer`. A `Content-Length` sent beside
a chunked body, which HTTP forbids, is deleted by net/http and cannot be.
`Content-Length`, `Connection`, `Expect` and `TE` stay in `Header`. `Transport`
sends none of these: stdio and in-memory have no HTTP request, and a
`StreamableServerTransport` the application serves itself shows the wrapper
only its messages. Nor does a handler span that is its own step: the SDK gives
a callback the header map without the host, method, URL or JSON-RPC id, and a
names list without `host` would read as another client.

`Transport` gives each request an empty `*sdk.RequestExtra` when its transport
supplies none, which is how a callback finds its transport span. Like
`sdk.LoggingTransport`, it hides the SDK's private connection hooks, so a stdio
session no longer refuses JSON-RPC batches in protocol 2025-06-18 and later.
`Handler` never reads a POST body itself: it copies the bytes as the SDK reads
them and records the messages when the SDK has read the body whole, which the
SDK does before handling any of them. The SDK's own checks and limits (Host and
cross-origin checks, an unknown session, `MaxRequestBodyBytes`, 4 MiB by
default) therefore run first and unchanged, and a request they refuse before
or while reading the body has no transport span. A body over 64 MiB, possible
only when the application raises that limit, is not recorded. `Handler` also
observes the responses and event streams the SDK writes, preserving streaming
and the writer's optional interfaces. It remembers the client metadata of the
4,096 most recent stateful sessions, and attaches `agentrail.mcp.session.id_hash`
to the HTTP entry span of stateful Streamable HTTP `GET` and `DELETE` requests
carrying a server-issued `Mcp-Session-Id` whose response status is below 400.

**Handler spans.** Wrap registration callbacks with `Tool`, `ToolHandler`,
`Resource` or `Prompt`. Pass stable registration names, which name the
callback's span. Inside a transport span the callback's span is its child,
`agentrail.mcp.layer` `handler`, and no step, so a tool call counts once. The
SDK gives a callback no JSON-RPC id, so when two pending calls on one legacy
SSE stream (or in one HTTP batch) name the same tool, prompt or resource, the
callback's span takes no parent rather than risk another request's; it is
still no step, and each call still counts once through its transport span (a
callback error then reaches only its own span). With
no transport wrapper it is the call's step, as before, with `layer` `handler`,
`agentrail.mcp.method` and, when the request's session has an ID, the keyed
`agentrail.mcp.session.id_hash`. The original typed output, result, error and panic
are preserved; tool `IsError` results mark failure without replacing the result.
Client metadata is untrusted descriptive context, never identity.

Transport and handler spans carry `mcp.method.name`, plus `gen_ai.tool.name`
for a tool or `gen_ai.prompt.name` for a prompt. The transport names the
requested operation; the handler names the registered callback. Resources
have no standard name attribute: `mcp.resource.uri` is omitted.

**Payloads, opt-in.** By default no argument, result, prompt text or resource
content is sent. Set `Options.MCP.CapturePayloads`, which `New` refuses without
`Options.MCP.Redact`, to send each request's params
as `agentrail.mcp.request.payload` and its result, or JSON-RPC error object, as
`agentrail.mcp.response.payload`, as JSON text. `Options.MCP.Redact` receives an
`MCPPayload{Method, Name, Request, Response}` copy and returns what to send, or
false to send none. A hook that panics or returns a payload that is not valid
JSON drops that payload and reports `payload_redact_failed`; the MCP call is
unaffected.
Payloads have no length limit of their own and are exempt from the string caps
elsewhere, except that a span's two payloads together are cut to the contract's
`limits.mcpPayloadBytes` (14 MiB), the longer first, as valid UTF-8, with
`agentrail.mcp.request.truncated` or `.response.truncated` set. At most 64 MiB of payload text is held per span queue, the batch in flight
included; past it a span is sent without its payloads and
`payload_budget` is reported. The collector keeps payloads only for a
source whose Admin turned payload capture on.

Tests exercise official SDK 1.8.0 modern 2026-07-28 and legacy 2025-11-25 protocols
on memory and Streamable HTTP (stateful and stateless), and legacy 2024-11-05 SSE.
Modern HTTP requires the SDK's stateless server mode.

## Delivery and shutdown

Per signal defaults: 2,048 queued/in-flight records, 128 records per batch, a
one-second schedule, five-second export timeout and ten-second flush/shutdown
deadlines. A span batch also closes before its estimated size would pass 15 MiB,
under the collector's 16 MiB body limit. `QueueOptions` overrides must be positive; batch size must fit capacity
and the collector's 10,000-record limit. Flush/shutdown deadlines must cover the
export timeout. One batch exports at a time per signal; official exporters retry
retryable responses within the export deadline. Permanent rejections and exhausted
retries are reported and dropped. Memory queues have no disk persistence.

Stop accepting application requests, wait for handlers, then call
`capture.Shutdown(ctx)`. Shutdown is terminal and idempotent. Calls to `Flush`
wait for attempts for records already accepted when the call starts; successful
completion does not guarantee delivery. Inspect `Diagnostics()` and `OnError`
for overflow, export failure, deadlines and rejected context. Diagnostics report
accepted/exported/dropped/pending records; dropped also includes refused enqueue
attempts. SDK issues never replace an application response.

`OnError` runs synchronously outside queue locks and must return promptly. It
receives a capture-suppressed context: pass that context to your logger to prevent
recursive telemetry. Callback panics are contained with a safe stderr
fallback. An application callback that blocks cannot be forcibly terminated.

## Workflow and plugin evidence

`MilestoneContext.Performance` is checked when the milestone starts. Evidence
the collector would refuse is left off the span and reported to `OnError` as
`invalid_performance`; the milestone and the application's callback still run.
The rules match the collector's contract:

- `Environment` is `EnvironmentProduction` or `EnvironmentTest`.
- An `Operation` needs an `EventName`, a `Plugin`, or both. A `Plugin` alone
  must not carry an `EventName`, and earns no workflow-outcome credit.
- `NamespaceID` and `BindingID` are lowercase canonical UUIDs (version 1–8,
  RFC 4122 variant).
- `InstanceRef` is nonempty valid UTF-8. It is hashed with HMAC-SHA256, keyed
  by the workspace hash key, over the UTF-8 JSON array
  `["agentrail.operation", namespaceId, instanceRef]` encoded as JavaScript's
  `JSON.stringify` does. The full 64-character hex digest is exported; the
  reference itself never is. `testdata/interoperability/operations.json` holds
  vectors produced by Node, including the Node SDK's own test vector.
- `Role` is `RoleStart`, `RoleProgress` or `RoleTerminal`.
- `EventName` is 1–120 ASCII letters, digits, `.`, `_`, `:` or `-`, starting
  with a letter.
- `InvocationID` is 1–256 UTF-16 units of valid UTF-8 without NUL.

Evidence is attached to the milestone's own span only. Child milestones,
outbound calls and logs inside it never inherit it.
