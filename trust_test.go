// Copyright 2026 Agentrail. Licensed under the Apache License, Version 2.0.
package agentrail

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

const checkpointResponse = `{"checkpointId":"signup-example","mode":"active","enforced":true,"actorClass":"delegated_agent","accountability":"claimed_owner","behavioralDisposition":"welcome_delegated_agent","rung":2,"riskLevel":"medium","confidence":"high","recommendedAction":"require_owner_claim","signals":[],"reasons":[],"matchedRule":null,"shadowRuleMatches":[],"cluster":{"primaryClusterId":null,"linkedAccounts24h":0},"engineVersion":"example"}`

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
			client, err := NewTrustClient(TrustClientOptions{SecretKey: "synthetic", Endpoint: server.URL, Timeout: time.Second})
			if err != nil {
				t.Fatal(err)
			}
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
		c, err := NewTrustClient(TrustClientOptions{Endpoint: s.URL, SecretKey: "synthetic"})
		if err != nil {
			t.Fatal(err)
		}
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
		o, err = c.EvaluateCheckpoint(ctx, TrustCheckpointInput{})
		if err != nil || !o.Degraded {
			t.Fatal("cancelled request did not degrade")
		}
	}
}

// This fails if forwarded or peer addresses are read without explicit opt-in.
func TestTrustExtraction(t *testing.T) {
	r := httptest.NewRequest("GET", "https://example.com/?agentrail_self_test=", nil)
	r.RemoteAddr = "[2001:db8::1]:42"
	r.Header.Set("X-Forwarded-For", "192.0.2.1, 192.0.2.2")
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
	if ExtractTrustRequest(r, TrustRequestOptions{TrustedProxyHeaders: true}).Request.IP != "192.0.2.1" {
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

// This fails if the verifier consults only the first rotation secret.
func TestTrustWebhookRotation(t *testing.T) {
	opts := TrustWebhookOptions{Now: func() time.Time { return time.Unix(1234, 0) }}
	sig := func(key string) string {
		mac := hmac.New(sha256.New, []byte(key))
		mac.Write([]byte("1234.event"))
		return hex.EncodeToString(mac.Sum(nil))
	}
	header := "t=1234,v1=" + sig("previous") + ",v1=" + sig("current")
	if !VerifyTrustWebhook([]byte("event"), header, []string{"unrelated", "current"}, opts) || !VerifyTrustWebhook([]byte("event"), header, []string{"previous"}, opts) {
		t.Fatal("rotation signature rejected")
	}
	if VerifyTrustWebhook([]byte("modified"), header, []string{"previous", "current"}, opts) || VerifyTrustWebhook([]byte("event"), header, []string{"previous"}) {
		t.Fatal("altered or expired delivery accepted")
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
	c, err := NewTrustClient(TrustClientOptions{Endpoint: server.URL, SecretKey: "synthetic", Timeout: 3 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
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
		t.Fatal("cancelled checkpoint did not allow")
	}
}
