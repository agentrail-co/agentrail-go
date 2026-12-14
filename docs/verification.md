# Initial Go SDK verification

Verified locally on macOS arm64 with Go 1.26.10 and the minimum Go 1.26.0.
No production data, deployment, release tag, GitHub push or publication was used.

## SDK checks

- `go build ./...`
- `go vet ./...`
- `go mod tidy -diff`
- `test -z "$(gofmt -l .)"`
- `go test -race -count=1 -json ./...`
- `GOTOOLCHAIN=go1.26.0 go test -count=1 ./...`
- `go test ./internal/handoff -run '^$' -fuzz FuzzParseAndVerify -fuzztime 10s`
- `go run golang.org/x/vuln/cmd/govulncheck@v1.9.0 ./...`
- `scripts/check-consumer.sh`
- `AGENTRAIL_DIR=/path/to/agentrail integration/run.sh`

All commands passed. Vulnerability scanning reported no reachable vulnerabilities.
The consumer gate installs an unpublished module archive through a temporary file
proxy and tests all public package imports from another module without `replace`.
It does not establish public module-proxy availability; verify that after tagging.

Tests exercise signed cross-language handoffs, malicious/untrusted propagation,
redirects, streaming and upgraded response bodies, body read errors, provider
composition/sampling, concurrent identity, errors/panics, log privacy and source
timestamps, slog behavior, real MCP protocol exchanges, queue limits and terminal
shutdown. Queue stress tests also passed repeated race runs.

Mutation checks caught disabled MAC verification, changed signing JSON escaping,
excluded in-flight queue capacity, removed logger/MCP capture, changed identity
comparison, dropped record-only sampling, replaced application errors, omitted
outbound header cleaning and omitted configuration validation. Each mutation was
restored. Additional RED-to-GREEN regressions caught response status/timing,
diagnostic reentry, collector URL/ingress exemption, missing log event names and
standalone external links.

## Receiver checks

The compatibility worktree is based on the Agentrail receiver
`e0690df0ef5fdece67991016ed97d980ce489bad`, with Go component recognition and docs.
The original checkout was not modified by this work. The Go receiver runner's
transient tests were removed after execution.

Using pinned Node 24.22.2 and pnpm 11.20.0:

- API typecheck passed.
- API lint passed with zero errors and existing repository warnings.
- API unit suite passed: 104 files, 930 tests.
- Targeted OTLP normalization passed: 14 tests, after proving Go admission failed
  before the compatibility patch.
- Existing OTLP ingestion integration passed: 8 tests.
- Real Go-to-Agentrail/PostgreSQL/linker gate passed: one test, verifying four spans,
  two entries, two logs, hashed principal/acting-user identity, canonical event
  names, supporting ancestry, exact log attachment and retry deduplication.
- Public-docs typecheck and unit tests passed; the Go installation page remains
  held outside the published site until release.

## Remaining operator checks

GitHub-hosted CI, the public tag/proxy, deployment and the customer's actual
backend configuration are unverified until the operator completes release and
installation. See [releasing.md](releasing.md). The full monorepo gate was not run:
no root configuration changed.

Git mutations used: `git switch -c feat/backend-sdk` in the SDK checkout;
`git worktree add ... -b feat/go-sdk-compat` for the companion change; task-owned
`git add` and `git commit` in each. Other Git commands were read-only status,
branch/revision/log/remote inspection, diff checks and remote tag/head lookups.
No pull, rebase, merge, amend, force push or push was performed.

## 0.2.0 checks (workflow and plugin evidence, toolchain go1.26.11)

Run on macOS arm64 with Go 1.26.10 (local), go1.26.11 (module toolchain) and
the minimum Go 1.26.0: `gofmt`, `go mod tidy -diff`, `go build`, `go vet`,
`go test -race -count=1 ./...`, `GOTOOLCHAIN=go1.26.0 go test ./...`,
`scripts/check-consumer.sh` (now compiles a milestone with performance evidence
from another module) and `govulncheck` under go1.26.10, go1.26.11 and go1.27.4:
no vulnerabilities found. The real receiver gate passed against Agentrail `main`
b2030266e. Mutations caught: `encoding/json` replacing the JSON.stringify
encoder in the operation hash, a 32-character truncated digest, the raw
reference exported, the namespace left out of the hash, evidence copied to
children through request state, a plugin-only call given a workflow role, the
namespace UUID unchecked, the event-name length unchecked, invalid evidence
dropping the milestone, and invalid evidence not reported.

## 0.3.0 checks (MCP transport capture and payloads, toolchain go1.26.11)

Run on macOS arm64 with go1.26.11: `gofmt`, `go mod tidy -diff`, `go build`,
`go vet`, `go test -race -count=1 ./...` (MCP tests also 10 times under race),
the handoff fuzz target for 10 seconds, `GOTOOLCHAIN=go1.26.0 go test ./...`,
`scripts/check-consumer.sh` (now compiles `mcp.Handler`, `mcp.Transport` and
`MCPOptions` from another module) and `govulncheck` v1.9.0: no vulnerabilities
found. Tests read attribute names and limits from `testdata/sdk-contract.json`.
The real receiver gate was not run: the collector contract was uncommitted.
Mutations caught: payloads exported with capture off, a redact hook's drop
ignored, an oversized result sent whole instead of truncated, the JSON-RPC
error code lost, an unknown-method request never given a transport span, a
handler span counted as a second step, an attribute the contract does not name,
the stateful Streamable HTTP session hash dropped, the payload budget not
enforced or never released, and span batches closed by record count alone.
Parity pass with the Node and Python SDKs: loss codes are `payload_budget` and
`payload_redact_failed` (invalid JSON from the hook included), and a handler
span that is its own step carries the session hash. Mutations caught: the old
budget code, a separate code for invalid JSON, a response size on a
notification, and a standalone handler span without its session hash.
Second parity pass (contract SHA-256 `3bd2c804…`): payload capture without a
redact hook is refused, `Handler` hashes only a session ID the server issued,
a message's own protocol version wins over initialize's, a request refused
without a JSON-RPC answer is `McpTransportRejected`, and payload and batch
limits are the contract's `mcpPayloadBytes` and `exportBatchBytes`. Mutations
caught: each of those reverted, a limit drifting from the contract, and a
transport span named with a trailing colon.

Review fixes (contract SHA-256 `9aa9d124…`): a repeated JSON-RPC id ends the
pending call it replaces, and `Handler` cleans up in a defer, so nothing stays
registered (tests count the registry after 20 duplicate-id batches, a
long-lived connection and a panicking handler); `Handler` reads a POST body
only as the SDK does (a 40 MiB POST and a cross-site POST read no more than
the bare SDK, which read 4,194,305 bytes of the first); pending calls keep params only with
payload capture; resource span names drop userinfo, query and fragment. Each
test failed before its fix. Sizes are still measured by re-encoding, which is
the contract's definition (the SDK's encoding, without whitespace).

Thrown tool as a failed call (contract SHA-256 `a2528488…`, toolchain
go1.26.11): a `Tool` or `ToolHandler` callback that returns an error or panics
under `Handler` or `Transport` now marks its transport span ERROR with the
callback span's `error.type`, and the span keeps `result.is_error` where the
SDK answered with an `IsError` result; an `IsError` result with no error stays
`tool_error`. `gofmt`, `go mod tidy -diff`, `go build`, `go vet`,
`go test -race -count=1 ./...` (MCP tests also 10 times under race), the
handoff fuzz target for 10 seconds, `scripts/check-consumer.sh` and
`govulncheck` v1.9.0 (no vulnerabilities) passed. Mutations caught: the
callback no longer telling its transport span (all five transport modes),
and an `IsError` result marked as a thrown error. A panic is not exercised by
a test: the MCP SDK does not recover one, so it ends the test process.

Request facts on MCP spans (contract SHA-256 `20adfff8…`, toolchain
go1.26.11): transport spans of messages `Handler` receives carry the
contract's `otlp.mcpSpans.requestFacts`. A probe against real `net/http`
servers (HTTP/1.1, and HTTP/2 framed by hand) found that net/http moves
`Host` (HTTP/1.x only), `Transfer-Encoding` and `Trailer` out of `Header`, and
deletes a `Content-Length` sent beside a chunked body; `Content-Length`,
`Connection`, `Expect` and `TE` stay, and a `host` field an HTTP/2 request
sends stays in `Header`. Tests hold the three add-backs, and replay the two
`otlp.mcpRequestFacts` requests (Claude Code 2.1.318, Codex 0.166.0) as their
clients wrote them over TLS, comparing the names as a set. `gofmt`,
`go mod tidy -diff`, `go build`, `go vet`, `go test -race -count=1 ./...` (MCP
tests also 10 times under race), the handoff fuzz target for 10 seconds,
`GOTOOLCHAIN=go1.26.0 go test ./...`, `scripts/check-consumer.sh` and
`govulncheck` v1.9.0 (no vulnerabilities) passed. Mutations caught: `host` not
added back, header values listed beside names, `host` added on HTTP/2,
`transfer-encoding` or `trailer` not added back, names left in Go's canonical
case, Accept-Encoding sent where Codex sent none, `url.full` not cut to the
marker lane, the JSON-RPC id sent in memory, no HTTP status, a status on a
legacy SSE answer, and the names list cut inside a name or not bounded. The
real receiver gate was not run: it sends no MCP traffic, and the collector change
is not merged.

## 0.5.0 checks (one setup beside Sentry, Datadog and OpenTelemetry, toolchain go1.26.11)

Run on macOS arm64 with go1.26.11: `gofmt`, `go mod tidy -diff`, `go build`,
`go vet`, `go test -race -count=1 ./...` (79 tests and 98 subtests passed; the
base revision `7f1c15e` had 77 and 98), `GOTOOLCHAIN=go1.26.0 go test ./...`,
`GOTOOLCHAIN=go1.27.4 go test -race ./...`, the handoff fuzz target for 10
seconds, `scripts/check-consumer.sh` (its module archive now leaves out the
nested `coexistence` module, as a real module zip does) and `govulncheck`
v1.9.0: no vulnerabilities found. In `coexistence/`, with `sentry-go` 0.50.0
and `dd-trace-go` 2.12.0 (mocktracer): `go mod tidy -diff`, `go vet` and
`go test -race -count=1 ./...` (2 tests) passed, also under go1.27.4. The new
tests and the changed MCP overlap test also passed 20 times under race.

Each test runs one request carrying the other tracer's headers through
Agentrail's middleware, with the other tracer's middleware and transport
outside Agentrail's, calling an ordinary origin and an allowed one; it checks
the other tracer's trace continued, the headers each origin got, and that
Agentrail recorded the same spans as without the other tracer. Mutations
caught: OpenTelemetry's span cleared in the middleware again (otelhttp's
spans lost their server span), Agentrail's span put in OpenTelemetry's slot
for the application, the application's trace headers stripped again (otelhttp,
Sentry and Datadog), Datadog's `x-datadog-*` headers stripped, the middleware
dropping the request context's values (Sentry and Datadog lost their spans),
the transport skipping calls another tracer already traces (Agentrail's
spans stopped arriving), a milestone outside a request clearing the
application's span, log correlation read from OpenTelemetry's span (otelhttp,
slog and MCP tests), the application's `tracestate` kept beside Agentrail's
traceparent, a redirect inheriting the first hop's admission, a collector
hostname prefix taken for the collector, CLI facts copied onto outbound
spans, `x-agentrail-cli` sent on, and log times replaced. The real receiver
gate was not run here; `integration/capture` now sends three spans (the
outbound call is the supporting span) to the unchanged receiver test.

Review fixes (toolchain go1.26.11). A new root span is started from a context
with no application span current, so the OTel SDK no longer counts Agentrail's
entry or a standalone milestone among the children of otelhttp's server span or
an application job span. `New` sets its exporters' compression (none), TLS
(standard, never `OTEL_EXPORTER_OTLP_CERTIFICATE` or the client certificate and
key) and its span and log record limits (the SDK defaults); headers, timeout,
endpoint and sampler were already set. A call to the collector's own ingestion
path is tested to lose all six trace headers and record no span. otelhttp, its
tests and the beside-otel example moved into `coexistence/`; the root `go.mod`
and `go.sum` are as on `main`. The Sentry and Datadog tests also run that tracer
on the allowed origin's service and check it continued its own trace. Mutations
caught: the application's span left current for a new root (otelhttp server
span and job span counted 2 children), the collector branch removed or
stripping only Agentrail's headers, compression, TLS, span limits, log record
limits, headers, timeout and sampler each left to the environment, and an
allowed origin losing `sentry-trace` and `baggage` or `x-datadog-parent-id`
(the downstream trace became Agentrail's). Not fixed: the log provider merges
`OTEL_RESOURCE_ATTRIBUTES` and `OTEL_SERVICE_NAME` into the resource of
exported log records (`sdklog.WithResource` merges `resource.Environment()`;
`service.name` stays Agentrail's), as on `main`.
