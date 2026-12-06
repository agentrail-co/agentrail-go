// Copyright 2026 Agentrail. Licensed under the Apache License, Version 2.0.
package agentrail

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

const checkpointResponse = `{"checkpointId":"signup-example","mode":"active","enforced":true,"actorClass":"delegated_agent","accountability":"claimed_owner","behavioralDisposition":"welcome_delegated_agent","rung":2,"riskLevel":"medium","confidence":"high","recommendedAction":"require_owner_claim","signals":[],"reasons":[],"matchedRule":null,"shadowRuleMatches":[],"cluster":{"primaryClusterId":null,"linkedAccounts24h":0},"engineVersion":"example"}`

func mustTrustClient(t *testing.T, options TrustClientOptions) *TrustClient {
	t.Helper()
	client, err := NewTrustClient(options)
	if err != nil {
		t.Fatal(err)
	}
	return client
}

// This fails if nested cluster data becomes optional when parsing a verdict.
func TestTrustCheckpointContract(t *testing.T) {
	for _, tc := range []struct {
		name, body string
		valid      bool
	}{
		{"complete", checkpointResponse, true},
		{"missing cluster count", strings.Replace(checkpointResponse, `,"linkedAccounts24h":0`, "", 1), false},
		{"missing nullable member", strings.Replace(checkpointResponse, `"matchedRule":null,`, "", 1), false},
		{"bad shadow rule", strings.Replace(checkpointResponse, `"shadowRuleMatches":[]`, `"shadowRuleMatches":[{}]`, 1), false},
		{"invalid probability", strings.Replace(checkpointResponse, `"rung":2`, `"pAgent":1.5,"rung":2`, 1), false},
		{"empty reason", strings.Replace(checkpointResponse, `"reasons":[]`, `"reasons":[{"signal":"","summary":"x"}]`, 1), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path != "/v1/trust/checkpoints" || r.Method != "POST" || r.Header.Get("Authorization") != "Bearer synthetic" {
					t.Errorf("incorrect checkpoint request: %s %s", r.Method, r.URL.Path)
				}
				_, _ = io.WriteString(w, tc.body)
			}))
			defer server.Close()
			client := mustTrustClient(t, TrustClientOptions{SecretKey: "synthetic", Endpoint: server.URL, Timeout: time.Second})
			o, err := client.EvaluateCheckpoint(context.Background(), TrustCheckpointInput{Surface: "api", Checkpoint: "signup"})
			if err != nil || tc.valid == o.Degraded || tc.valid && o.RecommendedAction != "require_owner_claim" || !tc.valid && o.RecommendedAction != "allow" {
				t.Fatalf("valid=%v degraded=%v action=%s err=%v", tc.valid, o.Degraded, o.RecommendedAction, err)
			}
		})
	}
}

// This fails if credential refusal becomes a transient allow.
func TestTrustFailurePolicy(t *testing.T) {
	for _, status := range []int{401, 403, 503} {
		s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(status) }))
		c := mustTrustClient(t, TrustClientOptions{Endpoint: s.URL, SecretKey: "synthetic"})
		o, err := c.EvaluateCheckpoint(context.Background(), TrustCheckpointInput{})
		s.Close()
		var refused *TrustClientConfigError
		if status != 503 && (!errors.As(err, &refused) || refused.Status != status) {
			t.Fatalf("HTTP %d: missing config error: %v", status, err)
		}
		if status == 503 && (err != nil || !o.Degraded || o.RecommendedAction != "allow") {
			t.Fatal("server failure did not allow")
		}
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		o, err = c.Checkpoint(ctx, TrustCheckpointInput{})
		if !errors.Is(err, context.Canceled) || o.Degraded {
			t.Fatal("caller cancellation was not returned")
		}
	}
}

// This fails if forwarded or peer addresses are read without explicit opt-in.
func TestTrustExtraction(t *testing.T) {
	r := httptest.NewRequest("GET", "https://example.com/?agentrail_self_test=", nil)
	r.RemoteAddr = "[2001:db8::1]:42"
	r.Header.Set("X-Forwarded-For", "203.0.113.9, 192.0.2.1")
	r.Header.Set("MCP-Protocol-Version", "2025-03-26")
	machine := strings.Repeat("a", 64)
	r.Header.Set(cliHeaderName, `v=1, sdk="x", cli="example", run="00000000-0000-0000-0000-000000000001", seq=1, ses="00000000000000000000000000000000", sesfrom=agent, mode=agent, mid="`+machine+`"`)
	got := ExtractTrustRequest(r)
	if got.Request.IP != "" {
		t.Fatalf("untrusted address accepted by default: %s", got.Request.IP)
	}
	if ExtractTrustRequest(r, TrustRequestOptions{TrustPeerAddress: true}).Request.IP != "2001:db8::1" {
		t.Fatal("opted-in peer address ignored")
	}
	if got.Request.CLIMachineID != machine || got.Request.CLIStartedBy != "agent" || got.Request.MCPProtocolVersion != "2025-03-26" {
		t.Fatalf("missing request metadata: %+v", got.Request)
	}
	wire, err := json.Marshal(got)
	if err != nil || strings.Contains(string(wire), "selfTestToken") {
		t.Fatal("empty token serialized")
	}
	if ExtractTrustRequest(r, TrustRequestOptions{TrustedProxyHops: 1}).Request.IP != "192.0.2.1" {
		t.Fatal("trusted proxy ignored")
	}
	r.Header.Set("x-agentrail-self-test", "test-example")
	if got := ExtractTrustRequest(r, TrustRequestOptions{IP: "192.0.2.3"}); got.Request.IP != "192.0.2.3" || got.SelfTestToken != "test-example" {
		t.Fatal("override or self-test missing")
	}
}

// This fails if a shadow recommendation is returned to the agent as enforced.
func TestTrustGuidance(t *testing.T) {
	o := TrustOutcome{RecommendedAction: "require_owner_claim"}
	if FormatAgentTrustResponse(o) != nil {
		t.Fatal("shadow recommendation enforced")
	}
	o.Enforced = true
	a, b := FormatAgentTrustResponse(o), FormatAgentTrustResponse(o, TrustGuidanceOptions{ClaimURL: "https://example.com/claim"})
	if a.Status != 403 || a.Body.Code != "owner_claim_required" || strings.Contains(a.Body.Message, "URL") || !strings.Contains(b.Body.Message, "URL") {
		t.Fatal("incorrect owner guidance")
	}
}

// This fails if EvaluateCheckpoint detaches the outgoing request from the
// caller's cancellation while it is waiting for a verdict.
func TestTrustInFlightCancellation(t *testing.T) {
	entered := make(chan struct{})
	left := make(chan struct{})
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		close(entered)
		<-r.Context().Done()
		close(left)
	}))
	defer server.Close()
	c := mustTrustClient(t, TrustClientOptions{Endpoint: server.URL, SecretKey: "synthetic", Timeout: 3 * time.Second})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan bool, 1)
	go func() {
		o, err := c.EvaluateCheckpoint(ctx, TrustCheckpointInput{})
		done <- err == nil && o.Degraded && o.RecommendedAction == "allow"
	}()
	select {
	case <-entered:
	case <-time.After(2 * time.Second):
		t.Fatal("checkpoint did not reach receiver")
	}
	cancel()
	select {
	case <-left:
	case <-time.After(time.Second):
		t.Fatal("checkpoint ignored caller cancellation")
	}
	if !<-done {
		t.Fatal("cancelled EvaluateCheckpoint did not return a degraded allow")
	}
	if len(c.pending) != 0 {
		t.Fatal("cancelled checkpoint was queued")
	}
}

// A replay must keep the original key even if the caller omitted it.
func TestTrustReplayRetainsIdempotencyKey(t *testing.T) {
	var calls atomic.Int32
	keys := make(chan string, 4)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var input TrustCheckpointInput
		if err := json.NewDecoder(r.Body).Decode(&input); err != nil {
			t.Error(err)
		}
		keys <- input.IdempotencyKey
		if calls.Add(1) <= 2 {
			w.WriteHeader(503)
			return
		}
		io.WriteString(w, checkpointResponse)
	}))
	defer server.Close()
	client := mustTrustClient(t, TrustClientOptions{Endpoint: server.URL, SecretKey: "synthetic", MaxPendingReplays: 1})
	ctx := context.Background()
	for range 2 {
		outcome, err := client.Checkpoint(ctx, TrustCheckpointInput{Surface: TrustSurfaceAPI, Checkpoint: TrustCheckpointSignup})
		if err != nil || !outcome.Degraded || outcome.Rung != 1 {
			t.Fatalf("unexpected fallback: %+v, %v", outcome, err)
		}
	}
	if flushed, err := client.FlushPendingReplays(ctx); err != nil || flushed != 1 || calls.Load() != 3 {
		t.Fatalf("flushed %d after %d calls: %v", flushed, calls.Load(), err)
	}
	original, other, replay := <-keys, <-keys, <-keys
	if original == "" || other == original || replay != original {
		t.Fatalf("original=%q second=%q replay=%q", original, other, replay)
	}
}

func TestTrustTimeoutAndRedirect(t *testing.T) {
	for _, reason := range []string{"timeout", "http_error"} {
		t.Run(reason, func(t *testing.T) {
			s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				io.Copy(io.Discard, r.Body)
				if r.URL.Path == "/redirect-target" {
					t.Error("followed redirect")
					return
				}
				if reason == "timeout" {
					<-r.Context().Done()
					return
				}
				http.Redirect(w, r, "/redirect-target", http.StatusTemporaryRedirect)
			}))
			defer s.Close()
			var observed string
			client := mustTrustClient(t, TrustClientOptions{Endpoint: s.URL, SecretKey: "synthetic", Timeout: 50 * time.Millisecond,
				OnDegraded: func(reason string, _ error) { observed = reason },
			})
			out, err := client.Checkpoint(context.Background(), TrustCheckpointInput{})
			if err != nil || !out.Degraded || observed != reason {
				t.Fatalf("outcome=%+v err=%v reason=%s", out, err, observed)
			}
		})
	}
}

func TestTrustGrantRevalidation(t *testing.T) {
	var status atomic.Int32
	status.Store(200)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.EscapedPath() != "/v1/trust/grants/team%2Falpha" || r.URL.Query().Get("accountKind") != "org" {
			t.Errorf("incorrect grant target: %s", r.URL)
		}
		if code := int(status.Load()); code != 200 {
			if r.Header.Get("If-None-Match") != `"grant-1"` {
				t.Error("missing validator")
			}
			w.WriteHeader(code)
			return
		}
		w.Header().Set("Cache-Control", "no-cache")
		w.Header().Set("ETag", `"grant-1"`)
		io.WriteString(w, `{"accountHash":"hash","accountKind":"org","state":"granted","version":1,"effectiveTier":"starter","reason":null,"evidenceClusterIds":[],"lastCheckpointId":null,"createdAt":"2026-01-01T00:00:00Z"}`)
	}))
	defer server.Close()
	client := mustTrustClient(t, TrustClientOptions{Endpoint: server.URL, SecretKey: "synthetic"})
	lookup := func() (TrustGrantOutcome, error) {
		return client.GetGrant(context.Background(), "team/alpha", WithTrustAccountKind(TrustAccountOrg))
	}
	first, err := lookup()
	if err != nil || first.FromCache || first.Grant == nil || first.Grant.Version != 1 {
		t.Fatalf("initial response: %+v %v", first, err)
	}
	*first.Grant.EffectiveTier = "changed by caller"
	status.Store(304)
	var group sync.WaitGroup
	for range 12 {
		group.Go(func() {
			out, err := lookup()
			if err != nil || !out.FromCache || out.Degraded || out.Grant == nil || *out.Grant.EffectiveTier != "starter" {
				t.Errorf("304 response: %+v %v", out, err)
			}
		})
	}
	group.Wait()
	status.Store(503)
	stale, err := lookup()
	if err != nil || !stale.Degraded || !stale.FromCache || stale.Grant == nil {
		t.Fatalf("stale response: %+v %v", stale, err)
	}
	status.Store(403)
	_, err = lookup()
	var config *TrustClientConfigError
	if !errors.As(err, &config) || config.Status != 403 {
		t.Fatalf("credential failure: %v", err)
	}
	status.Store(404)
	missing, err := lookup()
	if err != nil || missing.Grant != nil || missing.Degraded {
		t.Fatalf("missing response: %+v %v", missing, err)
	}
}

func TestTrustReplayDropsPermanentFailures(t *testing.T) {
	for _, status := range []int{400, 404, 413, 422, 200} {
		t.Run(http.StatusText(status), func(t *testing.T) {
			var code atomic.Int32
			code.Store(503)
			var calls atomic.Int32
			s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				calls.Add(1)
				w.WriteHeader(int(code.Load()))
				io.WriteString(w, "malformed verdict")
			}))
			defer s.Close()
			c := mustTrustClient(t, TrustClientOptions{Endpoint: s.URL, SecretKey: "synthetic", MaxPendingReplays: 1})
			ctx := context.Background()
			input := TrustCheckpointInput{Surface: TrustSurfaceAPI, Checkpoint: TrustCheckpointSignup}
			if out, err := c.Checkpoint(ctx, input); err != nil || !out.Degraded {
				t.Fatalf("expected transient fallback: %+v %v", out, err)
			}
			code.Store(int32(status))
			if flushed, err := c.FlushPendingReplays(ctx); err != nil || flushed != 0 {
				t.Fatalf("permanent replay failure: sent=%d err=%v", flushed, err)
			}
			if out, err := c.Checkpoint(ctx, input); err != nil || !out.Degraded {
				t.Fatalf("expected permanent fallback: %+v %v", out, err)
			}
			if flushed, err := c.FlushPendingReplays(ctx); err != nil || flushed != 0 || calls.Load() != 3 {
				t.Fatalf("permanent failure was replayed: sent=%d calls=%d err=%v", flushed, calls.Load(), err)
			}
		})
	}
}

func TestTrustGrantInvalidationAndCancellation(t *testing.T) {
	var calls atomic.Int32
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		io.WriteString(w, `{"accountHash":"hash","accountKind":"user","state":"granted","version":1,"effectiveTier":null,"reason":null,"evidenceClusterIds":[],"lastCheckpointId":null,"createdAt":"2026-01-01T00:00:00Z"}`)
	}))
	defer s.Close()
	c := mustTrustClient(t, TrustClientOptions{Endpoint: s.URL, SecretKey: "synthetic"})
	ctx := context.Background()
	if out, err := c.GetGrant(ctx, "account"); err != nil || out.Grant == nil || out.FromCache {
		t.Fatalf("initial lookup: %+v %v", out, err)
	}
	canceled, cancel := context.WithCancel(ctx)
	cancel()
	if out, err := c.GetGrant(canceled, "account"); !errors.Is(err, context.Canceled) || out.Grant != nil {
		t.Fatalf("canceled cached lookup: %+v %v", out, err)
	}
	c.InvalidateGrantByHash("hash")
	if out, err := c.GetGrant(ctx, "account"); err != nil || out.Grant == nil || out.FromCache || calls.Load() != 2 {
		t.Fatalf("lookup after revocation: %+v %v (%d calls)", out, err, calls.Load())
	}
}

func TestTrustReplayDisabledByDefault(t *testing.T) {
	calls := 0
	client := mustTrustClient(t, TrustClientOptions{SecretKey: "synthetic", HTTPClient: &http.Client{
		Transport: trustTestTransport(func(*http.Request) (*http.Response, error) {
			calls++
			return trustTestReply(http.StatusServiceUnavailable, ""), nil
		}),
	}})
	ctx := context.Background()
	if out, err := client.Checkpoint(ctx, TrustCheckpointInput{Email: "example@example.com"}); err != nil || !out.Degraded {
		t.Fatalf("checkpoint: %+v %v", out, err)
	}
	if sent, err := client.FlushPendingReplays(ctx); err != nil || sent != 0 {
		t.Fatalf("disabled replay: sent=%d err=%v", sent, err)
	}
	if calls != 1 || len(client.pending) != 0 {
		t.Fatalf("default client buffered identity evidence, calls=%d pending=%d", calls, len(client.pending))
	}
}

func TestTrustLegacyProxyHeaders(t *testing.T) {
	r := httptest.NewRequest("GET", "https://example.com", nil)
	r.Header.Set("CF-Connecting-IP", "203.0.113.1")
	r.Header.Set("X-Forwarded-For", "203.0.113.2, 192.0.2.1")
	r.Header.Set("X-Real-IP", "203.0.113.3")
	legacy := TrustRequestOptions{TrustedProxyHeaders: true}
	if got := ExtractTrustRequest(r, legacy).Request.IP; got != "203.0.113.1" {
		t.Errorf("legacy Cloudflare address: %q", got)
	}
	r.Header.Set("CF-Connecting-IP", "invalid")
	if got := ExtractTrustRequest(r, legacy).Request.IP; got != "203.0.113.2" {
		t.Errorf("legacy forwarded address: %q", got)
	}
	if got := ExtractTrustRequest(r, TrustRequestOptions{TrustedProxyHeaders: true, TrustedProxyHops: 1}).Request.IP; got != "192.0.2.1" {
		t.Errorf("explicit hop precedence: %q", got)
	}
	if got := ExtractTrustRequest(r, TrustRequestOptions{TrustedProxyHeaders: true, TrustCloudflareHeader: true}).Request.IP; got != "" {
		t.Errorf("explicit Cloudflare trust fell back to legacy headers: %q", got)
	}
	r.Header.Del("X-Forwarded-For")
	if got := ExtractTrustRequest(r, legacy).Request.IP; got != "203.0.113.3" {
		t.Errorf("legacy real IP: %q", got)
	}
	client := mustTrustClient(t, TrustClientOptions{SecretKey: "synthetic", TrustedProxyHeaders: true})
	if got := client.resolveTrustRequest(context.Background(), TrustCheckpointInput{IncomingRequest: r}).Request.IP; got != "203.0.113.3" {
		t.Errorf("client ignored legacy proxy setting: %q", got)
	}
	no, yes := false, true
	if got := client.resolveTrustRequest(context.Background(), TrustCheckpointInput{IncomingRequest: r, TrustedProxyHeaders: &no}).Request.IP; got != "" {
		t.Errorf("request proxy opt-out ignored: %q", got)
	}
	client = mustTrustClient(t, TrustClientOptions{SecretKey: "synthetic"})
	if got := client.resolveTrustRequest(context.Background(), TrustCheckpointInput{IncomingRequest: r, TrustedProxyHeaders: &yes}).Request.IP; got != "203.0.113.3" {
		t.Errorf("request proxy opt-in ignored: %q", got)
	}
}
