// Copyright 2026 Agentrail. Licensed under the Apache License, Version 2.0.

package gateway

import (
	"context"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"unicode"

	"go.opentelemetry.io/otel/baggage"
	"go.opentelemetry.io/otel/propagation"
	"go.opentelemetry.io/otel/trace"
)

const (
	maxBaggageBytes    = 8192
	maxBaggageMembers  = 64
	maxTracestateBytes = 512
)

type parentCarrier uint8

const (
	parentNone parentCarrier = iota
	parentHTTP
	parentMeta
)

// Caller describes the agent and customer associated with a gateway call.
//
// When [Call.Proven] is true, all fields come from the verified gateway
// assertion. When [Call.Proven] is false, only Subject, AgentIdentityID,
// GrantID, and SessionHash may be populated from unsigned inbound baggage or
// metadata for logging only.
type Caller struct {
	Subject            string   `json:"subject,omitempty"`
	UserID             string   `json:"userId,omitempty"`
	AgentID            string   `json:"agentId,omitempty"`
	AgentIdentityID    string   `json:"agentIdentityId,omitempty"`
	AgentGrade         string   `json:"agentGrade,omitempty"`
	VerificationMethod string   `json:"verificationMethod,omitempty"`
	GrantID            string   `json:"grantId,omitempty"`
	SessionHash        string   `json:"sessionHash,omitempty"`
	Scopes             []string `json:"scopes,omitempty"`
}

// Call holds the provenance, caller identity, and W3C trace/baggage context
// extracted from an incoming gateway request.
type Call struct {
	// Proven is true only when a verified assertion with a non-empty
	// AgentIdentityID backed this call.
	Proven bool
	// Mismatch is true when Proven is true and any inbound ar.* baggage or
	// _meta value differed from the corresponding verified claim.
	Mismatch bool
	// Caller holds verified caller fields when Proven is true, or best-effort
	// unsigned ar.* values when Proven is false (nil if none were present).
	Caller *Caller
	// Claims holds a copy of the verified assertion claims when Proven is true.
	Claims *VerifiedClaims
	// Traceparent is the selected incoming W3C traceparent, if valid.
	Traceparent string
	// Tracestate is the W3C tracestate paired with Traceparent, if present.
	Tracestate string

	spanContext   trace.SpanContext
	parentSource  parentCarrier
	callerBaggage []string
}

type callContextKey struct{}

// Read combines verified assertion claims (from [Verifier.Verify]) with
// incoming HTTP headers and optional MCP params._meta into a [Call].
//
// Proven is true only when claims != nil && claims.AgentIdentityID != "".
// Valid meta["traceparent"] takes precedence over HTTP headers, always keeping
// traceparent, tracestate, and baggage from the same carrier without mixing.
// All inbound ar.* baggage entries (including percent-encoded, BOM, whitespace,
// and case variants) are stripped from caller baggage.
func Read(headers http.Header, meta map[string]any, claims *VerifiedClaims) Call {
	proven := claims != nil && claims.AgentIdentityID != ""

	var (
		traceparent     string
		tracestate      string
		spanCtx         trace.SpanContext
		parentSource    parentCarrier
		selectedBaggage string
	)

	httpTP, httpSC, httpOK := parseHeaderTraceparent(headers)
	if metaTP, metaSC, ok := parseMetaTraceparent(meta); ok {
		traceparent = metaTP
		spanCtx = metaSC
		tracestate = parseMetaTracestate(meta)
		selectedBaggage, _ = metaString(meta, "baggage")
		// For a single MCP message, the gateway repeats the HTTP traceparent in
		// _meta; treat it as the HTTP request's parent so Attach preserves an
		// active local server span (matching the Node and Python SDKs).
		if httpOK && metaTP == httpTP {
			parentSource = parentHTTP
		} else {
			parentSource = parentMeta
		}
	} else {
		if httpOK {
			traceparent = httpTP
			spanCtx = httpSC
			tracestate = parseHeaderTracestate(headers)
			parentSource = parentHTTP
		}
		selectedBaggage = joinedHeader(headers, "baggage")
	}

	if spanCtx.IsValid() && tracestate != "" {
		if ts, err := trace.ParseTraceState(tracestate); err == nil {
			spanCtx = spanCtx.WithTraceState(ts)
		}
	}

	var trusted []string
	var call Call
	call.Proven = proven
	call.Traceparent = traceparent
	call.Tracestate = tracestate
	call.spanContext = spanCtx
	call.parentSource = parentSource

	if proven {
		call.Claims = cloneClaims(claims)
		call.Caller = callerFromClaims(claims)
		trusted = trustedBaggageMembers(call.Caller)
		call.Mismatch = detectMismatch(headers, meta, claims)
	}

	call.callerBaggage = extractCallerBaggage(selectedBaggage, trusted)

	if !proven {
		call.Caller = readUnprovenCaller(selectedBaggage)
	}

	return call
}

// Attach binds call, its W3C SpanContext, and its sanitized OpenTelemetry
// Baggage onto ctx.
//
// When call's trace parent matches the HTTP request's parent (including a
// single MCP message whose _meta repeats the HTTP traceparent) and ctx already
// carries a valid local (non-remote) span on the same trace (for example one
// created by otelhttp middleware), Attach preserves that active local span
// instead of overwriting it with the remote parent span context. When MCP _meta
// names a distinct trace parent, Attach installs _meta's remote span context so
// each batched message keeps its own parent.
func Attach(ctx context.Context, call Call) context.Context {
	if ctx == nil {
		ctx = context.Background()
	}
	stored := cloneCall(call)
	stored.Tracestate = parseValidTracestate(stored.Tracestate)
	if !stored.spanContext.IsValid() && stored.Traceparent != "" {
		if sc, ok := parseTraceparent(stored.Traceparent); ok {
			if stored.Tracestate != "" {
				if ts, err := trace.ParseTraceState(stored.Tracestate); err == nil {
					sc = sc.WithTraceState(ts)
				}
			}
			stored.spanContext = sc
		}
	}

	ctx = context.WithValue(ctx, callContextKey{}, stored)
	existing := trace.SpanContextFromContext(ctx)
	preserveLocalSpan := stored.parentSource != parentMeta &&
		existing.IsValid() && !existing.IsRemote() &&
		existing.TraceID() == stored.spanContext.TraceID()
	if stored.spanContext.IsValid() && !preserveLocalSpan {
		ctx = trace.ContextWithRemoteSpanContext(ctx, stored.spanContext)
	}
	ctx = baggage.ContextWithBaggage(ctx, buildOTelBaggage(stored))
	return ctx
}

// FromContext retrieves the [Call] previously bound to ctx by [Attach].
func FromContext(ctx context.Context) (Call, bool) {
	if ctx == nil {
		return Call{}, false
	}
	call, ok := ctx.Value(callContextKey{}).(Call)
	if !ok {
		return Call{}, false
	}
	return cloneCall(call), true
}

// OutboundHeaders returns W3C Trace Context and Baggage headers for downstream
// HTTP calls made under ctx.
//
// If a local active child span exists on ctx, its traceparent and tracestate
// are used; otherwise the stored Call traceparent and tracestate are preserved.
// Unproven ar.* baggage entries, Authorization, and
// X-Agentrail-Gateway-Assertion are never emitted.
func OutboundHeaders(ctx context.Context) http.Header {
	tp, ts, bag, _, _ := resolveOutbound(ctx)
	headers := make(http.Header)
	if tp != "" {
		headers.Set("Traceparent", tp)
	}
	if ts != "" {
		headers.Set("Tracestate", ts)
	}
	if bag != "" {
		headers.Set("Baggage", bag)
	}
	return headers
}

// OutboundMeta returns trace, baggage, and (only when Proven is true) raw ar.*
// metadata fields for downstream MCP params._meta propagation.
func OutboundMeta(ctx context.Context) map[string]string {
	tp, ts, bag, call, hasCall := resolveOutbound(ctx)
	meta := make(map[string]string)
	if tp != "" {
		meta["traceparent"] = tp
	}
	if ts != "" {
		meta["tracestate"] = ts
	}
	if bag != "" {
		meta["baggage"] = bag
	}
	if hasCall && call.Proven && call.Caller != nil {
		if call.Caller.SessionHash != "" {
			meta[BaggageKeySession] = call.Caller.SessionHash
		}
		if call.Caller.GrantID != "" {
			meta[BaggageKeyGrant] = call.Caller.GrantID
		}
		if call.Caller.AgentIdentityID != "" {
			meta[BaggageKeyAgent] = call.Caller.AgentIdentityID
		}
		if call.Caller.Subject != "" {
			meta[BaggageKeyCustomer] = call.Caller.Subject
		}
	}
	return meta
}

func resolveOutbound(ctx context.Context) (traceparent, tracestate, bag string, call Call, hasCall bool) {
	if ctx == nil {
		return "", "", "", Call{}, false
	}
	call, hasCall = ctx.Value(callContextKey{}).(Call)

	sc := trace.SpanContextFromContext(ctx)
	if sc.IsValid() && !sc.IsRemote() {
		carrier := propagation.MapCarrier{}
		propagation.TraceContext{}.Inject(ctx, carrier)
		traceparent = carrier["traceparent"]
		tracestate = carrier["tracestate"]
	} else if hasCall && call.Traceparent != "" {
		traceparent = call.Traceparent
		tracestate = call.Tracestate
	} else if sc.IsValid() {
		carrier := propagation.MapCarrier{}
		propagation.TraceContext{}.Inject(ctx, carrier)
		traceparent = carrier["traceparent"]
		tracestate = carrier["tracestate"]
	}

	if hasCall {
		var trusted []string
		if call.Proven && call.Caller != nil {
			trusted = trustedBaggageMembers(call.Caller)
		}
		bag = formatOutboundBaggage(call.callerBaggage, trusted)
	}
	return traceparent, tracestate, bag, call, hasCall
}

func callerFromClaims(claims *VerifiedClaims) *Caller {
	return &Caller{
		Subject:            claims.Subject,
		UserID:             claims.UserID,
		AgentID:            claims.AgentID,
		AgentIdentityID:    claims.AgentIdentityID,
		AgentGrade:         claims.AgentGrade,
		VerificationMethod: claims.VerificationMethod,
		GrantID:            claims.GrantID,
		SessionHash:        claims.SessionHash,
		Scopes:             slices.Clone(claims.Scopes),
	}
}

func trustedBaggageMembers(caller *Caller) []string {
	if caller == nil {
		return nil
	}
	pairs := [4]struct {
		key   string
		value string
	}{
		{BaggageKeySession, caller.SessionHash},
		{BaggageKeyGrant, caller.GrantID},
		{BaggageKeyAgent, caller.AgentIdentityID},
		{BaggageKeyCustomer, caller.Subject},
	}
	members := make([]string, 0, len(pairs))
	size := 0
	for _, p := range pairs {
		if p.value == "" {
			continue
		}
		member := p.key + "=" + encodeBaggageValue(p.value)
		if size+len(member) < maxBaggageBytes {
			size += len(member) + 1
			members = append(members, member)
		}
	}
	return members
}

func extractCallerBaggage(raw string, trusted []string) []string {
	if raw == "" {
		return nil
	}
	size := 0
	for _, m := range trusted {
		size += len(m) + 1
	}
	var members []string
	for _, part := range strings.Split(raw, ",") {
		member := strings.TrimSpace(part)
		rawKey, _, ok := strings.Cut(member, "=")
		if !ok {
			continue
		}
		if isReservedBaggageKey(rawKey) || !isHeaderText(member) {
			continue
		}
		if size+len(member) >= maxBaggageBytes || len(members)+len(trusted) >= maxBaggageMembers {
			break
		}
		size += len(member) + 1
		members = append(members, member)
	}
	return members
}

func formatOutboundBaggage(caller, trusted []string) string {
	total := len(caller) + len(trusted)
	if total == 0 {
		return ""
	}
	all := make([]string, 0, total)
	all = append(all, caller...)
	all = append(all, trusted...)
	return strings.Join(all, ",")
}

func buildOTelBaggage(call Call) baggage.Baggage {
	var bag baggage.Baggage
	if len(call.callerBaggage) > 0 {
		if parsed, err := baggage.Parse(strings.Join(call.callerBaggage, ",")); err == nil || parsed.Len() > 0 {
			for _, m := range parsed.Members() {
				if isReservedBaggageKey(m.Key()) {
					continue
				}
				if next, err := bag.SetMember(m); err == nil {
					bag = next
				}
			}
		}
	}
	if call.Proven && call.Caller != nil {
		pairs := [4]struct {
			key   string
			value string
		}{
			{BaggageKeySession, call.Caller.SessionHash},
			{BaggageKeyGrant, call.Caller.GrantID},
			{BaggageKeyAgent, call.Caller.AgentIdentityID},
			{BaggageKeyCustomer, call.Caller.Subject},
		}
		for _, p := range pairs {
			if p.value == "" {
				continue
			}
			if m, err := baggage.NewMemberRaw(p.key, p.value); err == nil {
				if next, err := bag.SetMember(m); err == nil {
					bag = next
				}
			}
		}
	}
	return bag
}

func detectMismatch(headers http.Header, meta map[string]any, claims *VerifiedClaims) bool {
	expected := map[string]string{
		BaggageKeySession:  claims.SessionHash,
		BaggageKeyGrant:    claims.GrantID,
		BaggageKeyAgent:    claims.AgentIdentityID,
		BaggageKeyCustomer: claims.Subject,
	}

	if baggageHasMismatch(joinedHeader(headers, "baggage"), expected) {
		return true
	}
	if metaBag, ok := metaString(meta, "baggage"); ok {
		if baggageHasMismatch(metaBag, expected) {
			return true
		}
	}
	for k, v := range meta {
		normKey, ok := canonicalMetaARKey(k)
		if !ok {
			continue
		}
		s, isStr := v.(string)
		if !isStr || s != expected[normKey] {
			return true
		}
	}
	return false
}

func baggageHasMismatch(raw string, expected map[string]string) bool {
	if raw == "" {
		return false
	}
	for _, part := range strings.Split(raw, ",") {
		member := strings.TrimSpace(part)
		rawKey, rawValAndProps, ok := strings.Cut(member, "=")
		if !ok {
			continue
		}
		normKey := normalizeBaggageKey(rawKey)
		want, tracked := expected[normKey]
		if !tracked {
			continue
		}
		rawVal, _, _ := strings.Cut(rawValAndProps, ";")
		val := percentDecode(strings.TrimSpace(rawVal))
		if val != want {
			return true
		}
	}
	return false
}

func readUnprovenCaller(selectedBaggage string) *Caller {
	var caller Caller
	if selectedBaggage != "" {
		for _, part := range strings.Split(selectedBaggage, ",") {
			member := strings.TrimSpace(part)
			rawKey, rawValAndProps, ok := strings.Cut(member, "=")
			if !ok {
				continue
			}
			normKey := normalizeBaggageKey(rawKey)
			rawVal, _, _ := strings.Cut(rawValAndProps, ";")
			val := percentDecode(strings.TrimSpace(rawVal))
			if val == "" {
				continue
			}
			switch normKey {
			case BaggageKeyCustomer:
				caller.Subject = val
			case BaggageKeyAgent:
				caller.AgentIdentityID = val
			case BaggageKeyGrant:
				caller.GrantID = val
			case BaggageKeySession:
				caller.SessionHash = val
			}
		}
	}
	if caller.Subject == "" && caller.AgentIdentityID == "" && caller.GrantID == "" && caller.SessionHash == "" {
		return nil
	}
	return &caller
}

func parseMetaTraceparent(meta map[string]any) (string, trace.SpanContext, bool) {
	raw, ok := metaString(meta, "traceparent")
	if !ok {
		return "", trace.SpanContext{}, false
	}
	trimmed := strings.Trim(raw, " \t")
	sc, ok := parseTraceparent(trimmed)
	if !ok {
		return "", trace.SpanContext{}, false
	}
	return trimmed, sc, true
}

func parseMetaTracestate(meta map[string]any) string {
	raw, ok := metaString(meta, "tracestate")
	if !ok {
		return ""
	}
	return parseValidTracestate(raw)
}

func parseHeaderTraceparent(headers http.Header) (string, trace.SpanContext, bool) {
	vals := headerValues(headers, "traceparent")
	if len(vals) != 1 {
		return "", trace.SpanContext{}, false
	}
	trimmed := strings.Trim(vals[0], " \t")
	sc, ok := parseTraceparent(trimmed)
	if !ok {
		return "", trace.SpanContext{}, false
	}
	return trimmed, sc, true
}

func parseHeaderTracestate(headers http.Header) string {
	return parseValidTracestate(joinedHeader(headers, "tracestate"))
}

func parseValidTracestate(raw string) string {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" || len(trimmed) > maxTracestateBytes || !isHeaderText(trimmed) {
		return ""
	}
	parsed, err := trace.ParseTraceState(trimmed)
	if err != nil {
		return ""
	}
	out := parsed.String()
	if out == "" || len(out) > maxTracestateBytes {
		return ""
	}
	return out
}

func parseTraceparent(s string) (trace.SpanContext, bool) {
	if len(s) != 55 || s[:3] != "00-" || s[35] != '-' || s[52] != '-' {
		return trace.SpanContext{}, false
	}
	if !isLowerHex(s[3:35]) || !isLowerHex(s[36:52]) || !isLowerHex(s[53:55]) {
		return trace.SpanContext{}, false
	}
	tid, err := trace.TraceIDFromHex(s[3:35])
	if err != nil {
		return trace.SpanContext{}, false
	}
	sid, err := trace.SpanIDFromHex(s[36:52])
	if err != nil {
		return trace.SpanContext{}, false
	}
	flags, err := strconv.ParseUint(s[53:55], 16, 8)
	if err != nil {
		return trace.SpanContext{}, false
	}
	return trace.NewSpanContext(trace.SpanContextConfig{
		TraceID:    tid,
		SpanID:     sid,
		TraceFlags: trace.TraceFlags(flags),
		Remote:     true,
	}), true
}

func isLowerHex(s string) bool {
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') {
			continue
		}
		return false
	}
	return true
}

func joinedHeader(headers http.Header, name string) string {
	vals := headerValues(headers, name)
	if len(vals) == 0 {
		return ""
	}
	return strings.Join(vals, ",")
}

func metaString(meta map[string]any, key string) (string, bool) {
	if len(meta) == 0 {
		return "", false
	}
	v, ok := meta[key]
	if !ok {
		return "", false
	}
	s, ok := v.(string)
	return s, ok
}

func isHeaderText(s string) bool {
	for i := 0; i < len(s); i++ {
		c := s[i]
		// RFC 9110 field-vchar / obs-text / HTAB / SP. Reject CTLs including CR, LF, NUL, DEL.
		if (c < 0x20 && c != '\t') || c == 0x7f || c >= 0x80 {
			return false
		}
	}
	return true
}

// isReservedBaggageKey reports whether rawKey decodes to an ar.* namespace key
// after handling percent-encoding, '+' space substitution, BOMs, whitespace,
// control characters, and case folding.
func isReservedBaggageKey(rawKey string) bool {
	return strings.HasPrefix(normalizeBaggageKey(rawKey), "ar.")
}

func normalizeBaggageKey(rawKey string) string {
	replaced := strings.ReplaceAll(rawKey, "+", " ")
	decoded := strings.ToValidUTF8(percentDecode(replaced), "\ufffd")
	trimmed := strings.TrimFunc(decoded, isTrimKeyRune)
	return strings.ToLower(trimmed)
}

func canonicalMetaARKey(key string) (string, bool) {
	norm := strings.ToLower(strings.TrimFunc(key, isTrimKeyRune))
	switch norm {
	case BaggageKeySession, BaggageKeyGrant, BaggageKeyAgent, BaggageKeyCustomer:
		return norm, true
	default:
		return "", false
	}
}

func isTrimKeyRune(r rune) bool {
	return unicode.IsSpace(r) || unicode.Is(unicode.C, r)
}

// encodeBaggageValue percent-encodes every byte outside ASCII [A-Za-z0-9] using
// uppercase hexadecimal escapes, matching the gateway's NON_ALPHANUMERIC format.
func encodeBaggageValue(s string) string {
	const hex = "0123456789ABCDEF"
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') {
			b.WriteByte(c)
		} else {
			b.WriteByte('%')
			b.WriteByte(hex[c>>4])
			b.WriteByte(hex[c&0x0f])
		}
	}
	return b.String()
}

// percentDecode decodes valid %XX byte escapes leniently, leaving malformed '%'
// sequences intact rather than failing the whole string.
func percentDecode(s string) string {
	if !strings.ContainsRune(s, '%') {
		return s
	}
	out := make([]byte, 0, len(s))
	for i := 0; i < len(s); i++ {
		if s[i] == '%' && i+2 < len(s) {
			hi, ok1 := unhex(s[i+1])
			lo, ok2 := unhex(s[i+2])
			if ok1 && ok2 {
				out = append(out, hi<<4|lo)
				i += 2
				continue
			}
		}
		out = append(out, s[i])
	}
	return string(out)
}

func unhex(c byte) (byte, bool) {
	switch {
	case c >= '0' && c <= '9':
		return c - '0', true
	case c >= 'a' && c <= 'f':
		return c - 'a' + 10, true
	case c >= 'A' && c <= 'F':
		return c - 'A' + 10, true
	default:
		return 0, false
	}
}

func cloneCall(c Call) Call {
	out := c
	if c.Caller != nil {
		cp := *c.Caller
		cp.Scopes = slices.Clone(c.Caller.Scopes)
		out.Caller = &cp
	}
	out.Claims = cloneClaims(c.Claims)
	out.callerBaggage = slices.Clone(c.callerBaggage)
	return out
}
