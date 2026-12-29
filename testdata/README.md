# Collector contract provenance

`sdk-contract.json` is the contract of the collector Agentrail hosts, copied byte
for byte and the same file as agentrail-js's `packages/contract/sdk-contract.json`.
The open-source collector's `apps/api/sdk-contract.json` lacks Actor Trust's
additions, so do not copy that one here.
It includes MCP transport and handler spans, `otlp.mcpAttributes`,
`otlp.mcpSpans`, payload capture and the `otlp.limits`, the HTTP request facts
of `otlp.mcpSpans.requestFacts` with `otlp.mcpRequestFacts`,
`otlp.headerNames`, the browser trust payload, the optional CLI machine digest and self-test marker, `cliHeader` (the `x-agentrail-cli`
header a customer's CLI sends, how it is read, and its vectors), with
`otlp.cliAttributes` and `otlp.cliSpans`, which this SDK's middleware sends,
the event's `cli`, and `gatewayCall` (the signed Agent Gateway assertion,
negative verification vectors, and trace/baggage/`_meta` propagation cases)
(SHA-256
`0d4071eba6a9b76a02e59c561f856e496d5b43e7a041cd3ece4c5aee3f0d5120`).

An event's `session.source` says where a site's edge got a session id. This SDK
sends no such event: it sends the hash of an MCP or CLI session on its spans, and
the collector names the session by its kind.

Do not edit it in this repository. Take a newer one from agentrail-js, copy
it byte for byte and record the SHA-256 here. The SDK uses upstream OTLP
protobuf definitions; the contract's decoded examples are test evidence rather
than a custom transport. Handoff/marker subsets and reproducible JavaScript
interoperability vectors are in `interoperability/`; `operations.json` holds
operation-reference hashes computed by Node's `node:crypto` and
`JSON.stringify`, including agentrail-node's own test vector. Regenerate all of
them with `node testdata/interoperability/generate.mjs` beside an agentrail-js
checkout.

The Go-specific receiver recognition patch accompanies the initial SDK release.
It adds `agentrail-go` beside `agentrail-node` for identity/milestone semantics
(`agentrail-python` is added the same way);
no endpoint, credential type or schema changes are required.
