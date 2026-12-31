// Copyright 2026 Agentrail. Licensed under the Apache License, Version 2.0.
package mcp_test

import (
	"bufio"
	"bytes"
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/agentrail-co/agentrail-go/internal/handoff"
	agentrailmcp "github.com/agentrail-co/agentrail-go/mcp"
	"github.com/modelcontextprotocol/go-sdk/jsonrpc"
	sdk "github.com/modelcontextprotocol/go-sdk/mcp"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	"go.opentelemetry.io/otel/sdk/trace/tracetest"
	tracepb "go.opentelemetry.io/proto/otlp/trace/v1"
)

func httpServerSpans(got []*tracepb.Span, method string) []*tracepb.Span {
	out := []*tracepb.Span{}
	for _, s := range got {
		if s.Kind == tracepb.Span_SPAN_KIND_SERVER && s.Name == "HTTP "+method {
			out = append(out, s)
		}
	}
	return out
}

func trackInflight(next http.Handler) (http.Handler, func()) {
	var wg sync.WaitGroup
	h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		wg.Add(1)
		defer wg.Done()
		next.ServeHTTP(w, r)
	})
	return h, wg.Wait
}

func sendEmpty(t *testing.T, ctx context.Context, method, endpoint, session, accept string) int {
	t.Helper()
	req, err := http.NewRequestWithContext(ctx, method, endpoint, nil)
	if err != nil {
		t.Fatal(err)
	}
	if session != "" {
		req.Header.Set("Mcp-Session-Id", session)
	}
	if accept != "" {
		req.Header.Set("Accept", accept)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if _, err := io.Copy(io.Discard, resp.Body); err != nil {
		t.Fatal(err)
	}
	return resp.StatusCode
}

// This fails if GET /mcp or DELETE /mcp stops attaching agentrail.mcp.session.id_hash
// matching the POST initialize span, breaks http.Flusher streaming on GET, leaks the
// raw session ID, or keeps emitting the hash on a second DELETE after teardown.
func TestStreamableHTTPGetAndDeleteRecordIssuedSessionHash(t *testing.T) {
	t.Run("raw sequence", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		c, receiver := newCapture(t)
		server := sdk.NewServer(&sdk.Implementation{Name: "synthetic-server", Version: "1.0"}, nil)
		streamable := sdk.NewStreamableHTTPHandler(func(*http.Request) *sdk.Server { return server }, nil)
		var getSawFlusher atomic.Bool
		spy := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method == http.MethodGet {
				_, ok := w.(http.Flusher)
				getSawFlusher.Store(ok)
			}
			streamable.ServeHTTP(w, r)
		})
		handler, wait := trackInflight(c.Middleware(agentrailmcp.Handler(c, spy)))
		app := httptest.NewServer(handler)
		defer app.Close()

		initialize := map[string]any{
			"protocolVersion": "2025-11-25",
			"capabilities":    map[string]any{},
			"clientInfo":      map[string]any{"name": "raw-client", "version": "1"},
		}
		status, issued := rawPost(t, ctx, app.URL, "", "", 1, "initialize", initialize)
		if status != http.StatusOK || issued == "" {
			t.Fatalf("initialize: status %d, session %q", status, issued)
		}
		if status, _ := rawPost(t, ctx, app.URL, issued, "2025-11-25", 0, "notifications/initialized", map[string]any{}); status != http.StatusAccepted {
			t.Fatalf("notifications/initialized: status %d", status)
		}

		// Open a standalone Streamable HTTP GET stream and wait until its initial
		// flushed SSE comment arrives before tearing down the session via DELETE.
		getReq, err := http.NewRequestWithContext(ctx, http.MethodGet, app.URL, nil)
		if err != nil {
			t.Fatal(err)
		}
		getReq.Header.Set("Accept", "text/event-stream")
		getReq.Header.Set("Mcp-Session-Id", issued)
		getResp, err := http.DefaultClient.Do(getReq)
		if err != nil {
			t.Fatal(err)
		}
		if getResp.StatusCode != http.StatusOK {
			getResp.Body.Close()
			t.Fatalf("GET status %d", getResp.StatusCode)
		}
		reader := bufio.NewReader(getResp.Body)
		line, err := reader.ReadString('\n')
		if err != nil || !strings.HasPrefix(line, ":") {
			getResp.Body.Close()
			t.Fatalf("GET did not flush initial SSE comment: %q, %v", line, err)
		}
		if !getSawFlusher.Load() {
			getResp.Body.Close()
			t.Fatal("GET writer lost http.Flusher")
		}

		// DELETE terminates the session, which also unblocks and closes the GET stream.
		if status := sendEmpty(t, ctx, http.MethodDelete, app.URL, issued, ""); status != http.StatusNoContent {
			getResp.Body.Close()
			t.Fatalf("first DELETE status %d", status)
		}
		if _, err := io.Copy(io.Discard, reader); err != nil {
			getResp.Body.Close()
			t.Fatalf("GET stream read after DELETE: %v", err)
		}
		getResp.Body.Close()

		// A second DELETE for the already-terminated session must return 404 and emit no hash.
		if status := sendEmpty(t, ctx, http.MethodDelete, app.URL, issued, ""); status != http.StatusNotFound {
			t.Fatalf("second DELETE status %d", status)
		}
		wait()

		got := spans(t, c, receiver)
		sessionKey := key(t, "sessionHash")
		wantHash := handoff.Hash("synthetic-key", issued)

		initSpan := named1(t, byLayer(t, got, "transport"), "mcp.initialize")
		if gotHash := attr(initSpan, sessionKey); gotHash != wantHash {
			t.Fatalf("POST initialize session hash %q, want %q", gotHash, wantHash)
		}

		gets := httpServerSpans(got, http.MethodGet)
		if len(gets) != 1 {
			t.Fatalf("got %d HTTP GET spans, want 1", len(gets))
		}
		if code, ok := intValue(gets[0], "http.response.status_code"); !ok || code != http.StatusOK {
			t.Fatalf("HTTP GET status %d (%v), want 200", code, ok)
		}
		if gotHash := attr(gets[0], sessionKey); gotHash != wantHash {
			t.Fatalf("HTTP GET session hash %q, want %q", gotHash, wantHash)
		}

		deletes := httpServerSpans(got, http.MethodDelete)
		if len(deletes) != 2 {
			t.Fatalf("got %d HTTP DELETE spans, want 2", len(deletes))
		}
		saw204, saw404 := false, false
		for _, s := range deletes {
			code, ok := intValue(s, "http.response.status_code")
			if !ok {
				t.Fatalf("HTTP DELETE missing status: %v", s)
			}
			switch code {
			case http.StatusNoContent:
				saw204 = true
				if gotHash := attr(s, sessionKey); gotHash != wantHash {
					t.Fatalf("HTTP DELETE (204) session hash %q, want %q", gotHash, wantHash)
				}
			case http.StatusNotFound:
				saw404 = true
				if has(s, sessionKey) {
					t.Fatalf("HTTP DELETE (404) unexpectedly emitted session hash %q", attr(s, sessionKey))
				}
			default:
				t.Fatalf("unexpected HTTP DELETE status %d", code)
			}
		}
		if !saw204 || !saw404 {
			t.Fatalf("missing DELETE spans: saw204=%v saw404=%v", saw204, saw404)
		}
		if strings.Contains(fmtSpans(got), issued) {
			t.Fatal("raw Mcp-Session-Id leaked into exported spans")
		}
	})

	t.Run("official client with standalone SSE", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		c, receiver := newCapture(t)
		server := sdk.NewServer(&sdk.Implementation{Name: "synthetic-server", Version: "1.0"}, nil)
		sdk.AddTool(server, &sdk.Tool{Name: "ping"}, agentrailmcp.Tool(c, "ping", func(context.Context, *sdk.CallToolRequest, struct{}) (*sdk.CallToolResult, any, error) {
			return &sdk.CallToolResult{Content: []sdk.Content{&sdk.TextContent{Text: "ok"}}}, nil, nil
		}))
		streamable := sdk.NewStreamableHTTPHandler(func(*http.Request) *sdk.Server { return server }, nil)
		handler, wait := trackInflight(c.Middleware(agentrailmcp.Handler(c, streamable)))
		app := httptest.NewServer(handler)
		defer app.Close()

		client := sdk.NewClient(&sdk.Implementation{Name: "synthetic-caller", Version: "2.3"}, nil)
		session, err := client.Connect(ctx, &sdk.StreamableClientTransport{Endpoint: app.URL}, &sdk.ClientSessionOptions{ProtocolVersion: "2025-11-25"})
		if err != nil {
			t.Fatal(err)
		}
		sessionID := session.ID()
		if sessionID == "" {
			session.Close()
			t.Fatal("stateful session has no ID")
		}
		if _, err := session.CallTool(ctx, &sdk.CallToolParams{Name: "ping", Arguments: map[string]any{}}); err != nil {
			session.Close()
			t.Fatal(err)
		}
		if err := session.Close(); err != nil {
			t.Fatal(err)
		}
		wait()

		got := spans(t, c, receiver)
		sessionKey := key(t, "sessionHash")
		wantHash := handoff.Hash("synthetic-key", sessionID)

		callSpan := named1(t, byLayer(t, got, "transport"), "mcp.tools/call:ping")
		if gotHash := attr(callSpan, sessionKey); gotHash != wantHash {
			t.Fatalf("POST tools/call session hash %q, want %q", gotHash, wantHash)
		}
		gets := httpServerSpans(got, http.MethodGet)
		if len(gets) == 0 {
			t.Fatal("expected at least one HTTP GET span for standalone SSE")
		}
		for _, s := range gets {
			if gotHash := attr(s, sessionKey); gotHash != wantHash {
				t.Fatalf("HTTP GET session hash %q, want %q", gotHash, wantHash)
			}
		}
		deletes := httpServerSpans(got, http.MethodDelete)
		if len(deletes) != 1 {
			t.Fatalf("got %d HTTP DELETE spans, want 1", len(deletes))
		}
		if gotHash := attr(deletes[0], sessionKey); gotHash != wantHash {
			t.Fatalf("HTTP DELETE session hash %q, want %q", gotHash, wantHash)
		}
		if strings.Contains(fmtSpans(got), sessionID) {
			t.Fatal("raw Mcp-Session-Id leaked into exported spans")
		}
	})

	t.Run("client cancels GET", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		c, receiver := newCapture(t)
		server := sdk.NewServer(&sdk.Implementation{Name: "synthetic-server", Version: "1.0"}, nil)
		streamable := sdk.NewStreamableHTTPHandler(func(*http.Request) *sdk.Server { return server }, nil)
		handler, wait := trackInflight(c.Middleware(agentrailmcp.Handler(c, streamable)))
		app := httptest.NewServer(handler)
		defer app.Close()

		initialize := map[string]any{
			"protocolVersion": "2025-11-25",
			"capabilities":    map[string]any{},
			"clientInfo":      map[string]any{"name": "raw-client", "version": "1"},
		}
		status, issued := rawPost(t, ctx, app.URL, "", "", 1, "initialize", initialize)
		if status != http.StatusOK || issued == "" {
			t.Fatalf("initialize: status %d, session %q", status, issued)
		}

		getCtx, getCancel := context.WithCancel(ctx)
		getReq, err := http.NewRequestWithContext(getCtx, http.MethodGet, app.URL, nil)
		if err != nil {
			getCancel()
			t.Fatal(err)
		}
		getReq.Header.Set("Accept", "text/event-stream")
		getReq.Header.Set("Mcp-Session-Id", issued)
		getResp, err := http.DefaultClient.Do(getReq)
		if err != nil {
			getCancel()
			t.Fatal(err)
		}
		reader := bufio.NewReader(getResp.Body)
		if _, err := reader.ReadString('\n'); err != nil {
			getCancel()
			getResp.Body.Close()
			t.Fatal(err)
		}
		// Client disconnects the standalone SSE stream before any DELETE.
		getCancel()
		getResp.Body.Close()
		wait()

		got := spans(t, c, receiver)
		sessionKey := key(t, "sessionHash")
		wantHash := handoff.Hash("synthetic-key", issued)
		gets := httpServerSpans(got, http.MethodGet)
		if len(gets) != 1 {
			t.Fatalf("got %d HTTP GET spans, want 1", len(gets))
		}
		if gotHash := attr(gets[0], sessionKey); gotHash != wantHash {
			t.Fatalf("cancelled HTTP GET session hash %q, want %q", gotHash, wantHash)
		}
	})
}

// This fails if GET /mcp or DELETE /mcp emits agentrail.mcp.session.id_hash for
// an unissued or forged Mcp-Session-Id even when the handler answers 2xx.
func TestStreamableHTTPUnissuedSessionEmitsNoHashOnGetOrDelete(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	c, receiver := newCapture(t)
	server := sdk.NewServer(&sdk.Implementation{Name: "synthetic-server", Version: "1.0"}, nil)
	streamable := sdk.NewStreamableHTTPHandler(func(*http.Request) *sdk.Server { return server }, nil)
	// Accept POST via the real handler so h.sessions is non-empty, while answering
	// 2xx on GET and DELETE regardless of session ID to isolate the issued check.
	inner := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.Method {
		case http.MethodPost:
			streamable.ServeHTTP(w, r)
		case http.MethodGet:
			w.Header().Set("Content-Type", "text/event-stream")
			w.WriteHeader(http.StatusOK)
			_, _ = io.WriteString(w, ": ok\n\n")
			if f, ok := w.(http.Flusher); ok {
				f.Flush()
			}
		case http.MethodDelete:
			w.WriteHeader(http.StatusNoContent)
		}
	})
	handler, wait := trackInflight(c.Middleware(agentrailmcp.Handler(c, inner)))
	app := httptest.NewServer(handler)
	defer app.Close()

	initialize := map[string]any{
		"protocolVersion": "2025-11-25",
		"capabilities":    map[string]any{},
		"clientInfo":      map[string]any{"name": "raw-client", "version": "1"},
	}
	if status, issued := rawPost(t, ctx, app.URL, "", "", 1, "initialize", initialize); status != http.StatusOK || issued == "" {
		t.Fatalf("initialize: status %d, session %q", status, issued)
	}

	const forged = "forged-client-session-id"
	if status := sendEmpty(t, ctx, http.MethodGet, app.URL, forged, "text/event-stream"); status != http.StatusOK {
		t.Fatalf("GET forged status %d", status)
	}
	if status := sendEmpty(t, ctx, http.MethodDelete, app.URL, forged, ""); status != http.StatusNoContent {
		t.Fatalf("DELETE forged status %d", status)
	}
	if status := sendEmpty(t, ctx, http.MethodGet, app.URL, "", "text/event-stream"); status != http.StatusOK {
		t.Fatalf("GET empty status %d", status)
	}
	if status := sendEmpty(t, ctx, http.MethodDelete, app.URL, "", ""); status != http.StatusNoContent {
		t.Fatalf("DELETE empty status %d", status)
	}
	wait()

	got := spans(t, c, receiver)
	sessionKey := key(t, "sessionHash")
	gets := httpServerSpans(got, http.MethodGet)
	deletes := httpServerSpans(got, http.MethodDelete)
	if len(gets) != 2 || len(deletes) != 2 {
		t.Fatalf("got %d GET and %d DELETE spans, want 2 each", len(gets), len(deletes))
	}
	for _, s := range append(gets, deletes...) {
		if has(s, sessionKey) {
			t.Fatalf("%s unexpectedly emitted session hash %q", s.Name, attr(s, sessionKey))
		}
	}
	if strings.Contains(fmtSpans(got), forged) {
		t.Fatal("forged session ID appeared in exported spans")
	}
}

// This fails if GET /mcp or DELETE /mcp emits agentrail.mcp.session.id_hash for
// a server-issued Mcp-Session-Id when the handler returns a non-2xx status
// (such as 307, 401 or 404), or if a 307/401 rejected DELETE drops a live session.
func TestStreamableHTTPRejectedGetAndDeleteEmitNoSessionHash(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	c, receiver := newCapture(t)
	server := sdk.NewServer(&sdk.Implementation{Name: "synthetic-server", Version: "1.0"}, nil)
	streamable := sdk.NewStreamableHTTPHandler(func(*http.Request) *sdk.Server { return server }, nil)
	var rejectStatus atomic.Int32
	gated := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet || r.Method == http.MethodDelete {
			if code := int(rejectStatus.Load()); code != 0 {
				if code >= 300 && code < 400 {
					w.Header().Set("Location", "/login")
					w.WriteHeader(code)
					return
				}
				http.Error(w, "rejected", code)
				return
			}
		}
		streamable.ServeHTTP(w, r)
	})
	handler, wait := trackInflight(c.Middleware(agentrailmcp.Handler(c, gated)))
	app := httptest.NewServer(handler)
	defer app.Close()

	noRedirect := &http.Client{
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	sendNoRedirect := func(method, session, accept string) int {
		t.Helper()
		req, err := http.NewRequestWithContext(ctx, method, app.URL, nil)
		if err != nil {
			t.Fatal(err)
		}
		if session != "" {
			req.Header.Set("Mcp-Session-Id", session)
		}
		if accept != "" {
			req.Header.Set("Accept", accept)
		}
		resp, err := noRedirect.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		if _, err := io.Copy(io.Discard, resp.Body); err != nil {
			t.Fatal(err)
		}
		return resp.StatusCode
	}

	initialize := map[string]any{
		"protocolVersion": "2025-11-25",
		"capabilities":    map[string]any{},
		"clientInfo":      map[string]any{"name": "raw-client", "version": "1"},
	}
	status, issued := rawPost(t, ctx, app.URL, "", "", 1, "initialize", initialize)
	if status != http.StatusOK || issued == "" {
		t.Fatalf("initialize: status %d, session %q", status, issued)
	}

	for _, code := range []int{http.StatusTemporaryRedirect, http.StatusUnauthorized, http.StatusNotFound} {
		rejectStatus.Store(int32(code))
		if got := sendNoRedirect(http.MethodGet, issued, "text/event-stream"); got != code {
			t.Fatalf("GET status %d, want %d", got, code)
		}
	}
	// A 307 redirect or 401 rejected DELETE emits no hash and keeps the still-live session tracked.
	for _, code := range []int{http.StatusTemporaryRedirect, http.StatusUnauthorized} {
		rejectStatus.Store(int32(code))
		if got := sendNoRedirect(http.MethodDelete, issued, ""); got != code {
			t.Fatalf("DELETE %d status %d", code, got)
		}
	}
	// Once authorized, DELETE succeeds (204) and still records the session hash.
	rejectStatus.Store(0)
	if got := sendNoRedirect(http.MethodDelete, issued, ""); got != http.StatusNoContent {
		t.Fatalf("DELETE 204 status %d", got)
	}

	// A 404 rejected DELETE emits no hash and forgets the stale session.
	status, issued2 := rawPost(t, ctx, app.URL, "", "", 2, "initialize", initialize)
	if status != http.StatusOK || issued2 == "" {
		t.Fatalf("second initialize: status %d, session %q", status, issued2)
	}
	rejectStatus.Store(http.StatusNotFound)
	if got := sendNoRedirect(http.MethodDelete, issued2, ""); got != http.StatusNotFound {
		t.Fatalf("DELETE 404 status %d", got)
	}
	rejectStatus.Store(0)
	if got := sendNoRedirect(http.MethodDelete, issued2, ""); got != http.StatusNoContent {
		t.Fatalf("DELETE after 404 status %d", got)
	}
	wait()

	got := spans(t, c, receiver)
	sessionKey := key(t, "sessionHash")
	wantHash1 := handoff.Hash("synthetic-key", issued)

	gets := httpServerSpans(got, http.MethodGet)
	if len(gets) != 3 {
		t.Fatalf("got %d HTTP GET spans, want 3", len(gets))
	}
	for _, s := range gets {
		code, ok := intValue(s, "http.response.status_code")
		if !ok || code < 300 {
			t.Fatalf("unexpected HTTP GET status %d (%v)", code, ok)
		}
		if has(s, sessionKey) {
			t.Fatalf("rejected HTTP GET (%d) emitted session hash %q", code, attr(s, sessionKey))
		}
	}

	deletes := httpServerSpans(got, http.MethodDelete)
	if len(deletes) != 5 {
		t.Fatalf("got %d HTTP DELETE spans, want 5", len(deletes))
	}
	matchedAuthorized := 0
	for _, s := range deletes {
		code, ok := intValue(s, "http.response.status_code")
		if !ok {
			t.Fatalf("HTTP DELETE missing status: %v", s)
		}
		if code >= 300 {
			if has(s, sessionKey) {
				t.Fatalf("rejected HTTP DELETE (%d) emitted session hash %q", code, attr(s, sessionKey))
			}
			continue
		}
		if gotHash := attr(s, sessionKey); gotHash == wantHash1 {
			matchedAuthorized++
		} else if has(s, sessionKey) {
			t.Fatalf("DELETE after 404 unexpectedly emitted session hash %q", gotHash)
		}
	}
	if matchedAuthorized != 1 {
		t.Fatalf("authorized DELETE after 307/401 matched %d times, want 1", matchedAuthorized)
	}
}

// This fails if Handler stops remembering a server-issued Mcp-Session-Id before
// POST initialize response headers leave the wire (in post's header callback)
// or if capture stops observing implicit 200 OK via http.Flusher.Flush().
func TestStreamableHTTPInitializeRememberedBeforeFlushCompletes(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	c, receiver := newCapture(t)

	const issued = "flushed-before-post-return"
	release := make(chan struct{})
	inner := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.Method {
		case http.MethodPost:
			if _, err := io.ReadAll(r.Body); err != nil {
				t.Errorf("read POST body: %v", err)
				return
			}
			w.Header().Set("Content-Type", "text/event-stream")
			w.Header().Set("Mcp-Session-Id", issued)
			// Flush without an explicit WriteHeader or Write first: net/http
			// commits 200 OK and sends headers to the client while this handler
			// remains blocked on release.
			w.(http.Flusher).Flush()
			<-release
			_, _ = io.WriteString(w, "event: message\ndata: {\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{\"protocolVersion\":\"2025-11-25\",\"capabilities\":{},\"serverInfo\":{\"name\":\"synthetic-server\",\"version\":\"1.0\"}}}\n\n")
		case http.MethodGet:
			w.Header().Set("Content-Type", "text/event-stream")
			w.WriteHeader(http.StatusOK)
			_, _ = io.WriteString(w, ": ok\n\n")
		default:
			w.WriteHeader(http.StatusMethodNotAllowed)
		}
	})
	handler, wait := trackInflight(c.Middleware(agentrailmcp.Handler(c, inner)))
	app := httptest.NewServer(handler)
	defer app.Close()

	body, err := jsonrpc.EncodeMessage(rawRequest(t, 1, "initialize", map[string]any{
		"protocolVersion": "2025-11-25",
		"capabilities":    map[string]any{},
		"clientInfo":      map[string]any{"name": "raw-client", "version": "1"},
	}))
	if err != nil {
		t.Fatal(err)
	}
	postReq, err := http.NewRequestWithContext(ctx, http.MethodPost, app.URL, bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	postReq.Header.Set("Content-Type", "application/json")
	postReq.Header.Set("Accept", "application/json, text/event-stream")
	postResp, err := http.DefaultClient.Do(postReq)
	if err != nil {
		close(release)
		t.Fatal(err)
	}
	if postResp.StatusCode != http.StatusOK || postResp.Header.Get("Mcp-Session-Id") != issued {
		close(release)
		postResp.Body.Close()
		t.Fatalf("POST status %d, session %q", postResp.StatusCode, postResp.Header.Get("Mcp-Session-Id"))
	}

	// While POST initialize is still blocked on release, issue GET /mcp using
	// the flushed session ID.
	if status := sendEmpty(t, ctx, http.MethodGet, app.URL, issued, "text/event-stream"); status != http.StatusOK {
		close(release)
		postResp.Body.Close()
		t.Fatalf("GET status %d", status)
	}
	close(release)
	if _, err := io.Copy(io.Discard, postResp.Body); err != nil {
		postResp.Body.Close()
		t.Fatal(err)
	}
	postResp.Body.Close()
	wait()

	got := spans(t, c, receiver)
	sessionKey := key(t, "sessionHash")
	wantHash := handoff.Hash("synthetic-key", issued)

	initSpan := named1(t, byLayer(t, got, "transport"), "mcp.initialize")
	if gotHash := attr(initSpan, sessionKey); gotHash != wantHash {
		t.Fatalf("POST initialize session hash %q, want %q", gotHash, wantHash)
	}
	gets := httpServerSpans(got, http.MethodGet)
	if len(gets) != 1 {
		t.Fatalf("got %d HTTP GET spans, want 1", len(gets))
	}
	if gotHash := attr(gets[0], sessionKey); gotHash != wantHash {
		t.Fatalf("HTTP GET session hash %q, want %q", gotHash, wantHash)
	}
}

// This fails if recording agentrail.mcp.session.id_hash on GET /mcp or DELETE /mcp
// mutates an outer application OpenTelemetry span in r.Context().
func TestStreamableHTTPGetAndDeleteDoNotMutateApplicationOTelSpan(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	c, receiver := newCapture(t)
	exporter := tracetest.NewInMemoryExporter()
	provider := sdktrace.NewTracerProvider(sdktrace.WithSyncer(exporter))
	defer provider.Shutdown(ctx)

	server := sdk.NewServer(&sdk.Implementation{Name: "synthetic-server", Version: "1.0"}, nil)
	streamable := sdk.NewStreamableHTTPHandler(func(*http.Request) *sdk.Server { return server }, nil)
	inner := c.Middleware(agentrailmcp.Handler(c, streamable))
	wrapped, wait := trackInflight(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rctx, appSpan := provider.Tracer("application").Start(r.Context(), "app."+r.Method)
		defer appSpan.End()
		inner.ServeHTTP(w, r.WithContext(rctx))
	}))
	app := httptest.NewServer(wrapped)
	defer app.Close()

	initialize := map[string]any{
		"protocolVersion": "2025-11-25",
		"capabilities":    map[string]any{},
		"clientInfo":      map[string]any{"name": "raw-client", "version": "1"},
	}
	status, issued := rawPost(t, ctx, app.URL, "", "", 1, "initialize", initialize)
	if status != http.StatusOK || issued == "" {
		t.Fatalf("initialize: status %d, session %q", status, issued)
	}

	getReq, err := http.NewRequestWithContext(ctx, http.MethodGet, app.URL, nil)
	if err != nil {
		t.Fatal(err)
	}
	getReq.Header.Set("Accept", "text/event-stream")
	getReq.Header.Set("Mcp-Session-Id", issued)
	getResp, err := http.DefaultClient.Do(getReq)
	if err != nil {
		t.Fatal(err)
	}
	reader := bufio.NewReader(getResp.Body)
	if _, err := reader.ReadString('\n'); err != nil {
		getResp.Body.Close()
		t.Fatal(err)
	}
	if status := sendEmpty(t, ctx, http.MethodDelete, app.URL, issued, ""); status != http.StatusNoContent {
		getResp.Body.Close()
		t.Fatalf("DELETE status %d", status)
	}
	_, _ = io.Copy(io.Discard, reader)
	getResp.Body.Close()
	wait()

	got := spans(t, c, receiver)
	sessionKey := key(t, "sessionHash")
	wantHash := handoff.Hash("synthetic-key", issued)
	for _, method := range []string{http.MethodGet, http.MethodDelete} {
		list := httpServerSpans(got, method)
		if len(list) != 1 || attr(list[0], sessionKey) != wantHash {
			t.Fatalf("Agentrail HTTP %s missing session hash: %v", method, list)
		}
	}
	for _, appSpan := range exporter.GetSpans() {
		for _, a := range appSpan.Attributes {
			if strings.HasPrefix(string(a.Key), "agentrail.") {
				t.Fatalf("application span %q mutated with %s", appSpan.Name, a.Key)
			}
		}
	}
}
