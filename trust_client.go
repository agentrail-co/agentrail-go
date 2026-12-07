// Copyright 2026 Agentrail. Licensed under the Apache License, Version 2.0.
package agentrail

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net/http"
	"net/url"
	"os"
	"slices"
	"strings"
	"sync"
	"time"
)

const (
	DefaultTrustEndpoint     = "https://api.agentrail.co"
	maxTrustResponseBodySize = 1 << 20 // 1 MiB
	trustReplayLifetime      = 23 * time.Hour
)

type TrustDegradedReason = string

type TrustClientOptions struct {
	// Enable only behind a proxy that overwrites all client address headers.
	// Deprecated: configure explicit proxy trust with TrustedProxyHops or TrustCloudflareHeader.
	TrustedProxyHeaders   bool
	TrustedProxyHops      int
	TrustCloudflareHeader bool
	TrustPeerAddress      bool
	// MaxPendingReplays bounds the opt-in queue for serialized checkpoints.
	// Non-positive values disable replay.
	MaxPendingReplays int
	OnDegraded        func(TrustDegradedReason, error)
	Endpoint          string
	SecretKey         string
	HTTPClient        *http.Client
	Timeout           time.Duration
	OnError           func(context.Context, CaptureError)
}

type TrustClient struct {
	options        TrustClientOptions
	client         http.Client
	mu             sync.Mutex
	pending        []trustReplay
	replaying      bool
	inFlight       int
	grantEpoch     uint64
	grants         map[trustGrantKey]*trustGrantCacheEntry
	grantRefreshes map[trustGrantKey]chan struct{}
}

type TrustClientConfigError struct{ Status int }

func (e *TrustClientConfigError) Error() string {
	return fmt.Sprintf("Agentrail refused the Actor Trust credential (HTTP %d)", e.Status)
}

// NewTrustClient validates configuration and creates an Actor Trust client.
func NewTrustClient(options TrustClientOptions) (*TrustClient, error) {
	if strings.TrimSpace(options.SecretKey) == "" {
		return nil, &ConfigurationError{Problem: "Actor Trust requires a secret key"}
	}
	if options.Endpoint == "" {
		options.Endpoint = DefaultTrustEndpoint
	}
	u, err := url.Parse(options.Endpoint)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return nil, &ConfigurationError{Problem: "Actor Trust requires an HTTP(S) endpoint"}
	}
	if options.Timeout == 0 {
		options.Timeout = 1000 * time.Millisecond
	}
	if options.Timeout < 0 {
		return nil, &ConfigurationError{Problem: "Actor Trust timeout must be positive"}
	}
	c := &TrustClient{
		options:        options,
		grants:         make(map[trustGrantKey]*trustGrantCacheEntry),
		grantRefreshes: make(map[trustGrantKey]chan struct{}),
	}
	if options.HTTPClient != nil {
		c.client = *options.HTTPClient
	}
	// A redirect could disclose the checkpoint body or credential to another server.
	c.client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	return c, nil
}

func (c *TrustClient) reportDegraded(ctx context.Context, code string, reason TrustDegradedReason, err error) {
	if hook := c.options.OnDegraded; hook != nil {
		func() {
			defer func() {
				if recover() != nil {
					fmt.Fprintln(os.Stderr, "Agentrail OnDegraded callback panicked")
				}
			}()
			hook(reason, err)
		}()
	}
	if c.options.OnError != nil {
		Options{OnError: c.options.OnError}.report(suppress(ctx), code, "trust", 1)
	}
}

func trustFailOpen() TrustOutcome {
	return TrustOutcome{
		Degraded:              true,
		Mode:                  "active",
		ActorClass:            "unknown",
		Accountability:        "none",
		BehavioralDisposition: "unknown",
		Rung:                  1,
		RiskLevel:             "low",
		Confidence:            "low",
		RecommendedAction:     "allow",
		Signals:               []string{},
		Reasons:               []TrustReason{},
		ShadowRuleMatches:     []TrustRule{},
		EngineVersion:         "degraded",
	}
}

func oneOf(value string, allowed ...string) bool {
	for _, item := range allowed {
		if value == item {
			return true
		}
	}
	return false
}

func validTrustRule(r TrustRule) bool {
	return r.RuleID != "" &&
		r.RuleName != "" &&
		oneOf(r.Mode, "active", "shadow") &&
		r.Rung >= 1 && r.Rung <= 3 &&
		oneOf(r.RecommendedAction, "allow", "allow_sandbox", "allow_with_owner_invite", "require_owner_claim", "step_up", "withhold_free_tier", "block")
}

func parseTrustOutcome(raw []byte) (TrustOutcome, bool) {
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(raw, &fields); err != nil || fields == nil {
		return TrustOutcome{}, false
	}
	required := []string{
		"checkpointId", "mode", "enforced", "actorClass", "accountability",
		"behavioralDisposition", "rung", "riskLevel", "confidence",
		"recommendedAction", "signals", "reasons", "matchedRule",
		"shadowRuleMatches", "cluster", "engineVersion",
	}
	for _, key := range required {
		if _, ok := fields[key]; !ok {
			return TrustOutcome{}, false
		}
	}
	var clusterFields map[string]json.RawMessage
	if err := json.Unmarshal(fields["cluster"], &clusterFields); err != nil || clusterFields == nil {
		return TrustOutcome{}, false
	}
	if _, ok := clusterFields["primaryClusterId"]; !ok {
		return TrustOutcome{}, false
	}
	if value := clusterFields["linkedAccounts24h"]; value == nil || bytes.Equal(value, []byte("null")) {
		return TrustOutcome{}, false
	}

	if bytes.Equal(fields["enforced"], []byte("null")) || bytes.Equal(fields["pAgent"], []byte("null")) {
		return TrustOutcome{}, false
	}
	var outcome TrustOutcome
	if err := json.Unmarshal(raw, &outcome); err != nil {
		return TrustOutcome{}, false
	}
	if outcome.CheckpointID == "" ||
		!oneOf(outcome.Mode, "active", "shadow") ||
		!oneOf(outcome.ActorClass, "human", "delegated_agent", "autonomous_agent", "crawler", "spoofed", "unknown") ||
		!oneOf(outcome.Accountability, "verified_operator", "claimed_owner", "anonymous_agent", "none") ||
		!oneOf(outcome.BehavioralDisposition, "welcome_delegated_agent", "welcome_evaluating_agent", "crawler", "suspicious_scraper_or_prober", "malicious_spoofer", "unknown") ||
		outcome.Rung < 1 || outcome.Rung > 3 ||
		!oneOf(outcome.RiskLevel, "low", "medium", "high", "critical") ||
		!oneOf(outcome.Confidence, "low", "medium", "high") ||
		!oneOf(outcome.RecommendedAction, "allow", "allow_sandbox", "allow_with_owner_invite", "require_owner_claim", "step_up", "withhold_free_tier", "block") ||
		outcome.Signals == nil ||
		outcome.Reasons == nil ||
		outcome.ShadowRuleMatches == nil ||
		outcome.Cluster.LinkedAccounts24h < 0 ||
		(outcome.Cluster.PrimaryClusterID != nil && *outcome.Cluster.PrimaryClusterID == "") ||
		outcome.EngineVersion == "" {
		return TrustOutcome{}, false
	}
	if outcome.PAgent != nil && (math.IsNaN(*outcome.PAgent) || math.IsInf(*outcome.PAgent, 0) || *outcome.PAgent < 0 || *outcome.PAgent > 1) {
		return TrustOutcome{}, false
	}
	for _, s := range outcome.Signals {
		if s == "" {
			return TrustOutcome{}, false
		}
	}
	for _, reason := range outcome.Reasons {
		if reason.Signal == "" || reason.Summary == "" {
			return TrustOutcome{}, false
		}
	}
	if outcome.MatchedRule != nil && !validTrustRule(*outcome.MatchedRule) {
		return TrustOutcome{}, false
	}
	for _, rule := range outcome.ShadowRuleMatches {
		if !validTrustRule(rule) {
			return TrustOutcome{}, false
		}
	}
	return outcome, true
}

// EvaluateCheckpoint evaluates a checkpoint and returns a degraded allow on
// caller cancellation or deadline. Use Checkpoint to receive the context error.
func (c *TrustClient) EvaluateCheckpoint(ctx context.Context, input TrustCheckpointInput) (TrustOutcome, error) {
	outcome, err := c.Checkpoint(ctx, input)
	if ctxErr := ctx.Err(); ctxErr != nil && errors.Is(err, ctxErr) {
		reason := trustFailureReason(err, "network_error")
		c.reportDegraded(ctx, trustCaptureCode(reason), reason, err)
		return trustFailOpen(), nil
	}
	return outcome, err
}

// Checkpoint evaluates a checkpoint. When replay is enabled, it queues
// transient failures in memory.
func (c *TrustClient) Checkpoint(ctx context.Context, input TrustCheckpointInput) (TrustCheckpointOutcome, error) {
	if err := ctx.Err(); err != nil {
		return TrustOutcome{}, err
	}
	if input.IdempotencyKey == "" {
		input.IdempotencyKey = rand.Text()
	}
	input = c.resolveTrustRequest(ctx, input)
	body, err := json.Marshal(input)
	if err != nil {
		return TrustOutcome{}, err
	}
	// The server may store the idempotency key as soon as the request arrives.
	expiresAt := time.Now().Add(trustReplayLifetime)
	outcome, failure, retry, err := c.sendCheckpoint(ctx, body)
	if ctxErr := ctx.Err(); ctxErr != nil {
		return TrustOutcome{}, ctxErr
	}
	if failure == "" {
		return outcome, err
	}
	if retry && c.options.MaxPendingReplays > 0 && time.Now().Before(expiresAt) {
		c.mu.Lock()
		c.pending = pruneTrustReplays(c.pending, time.Now())
		full := len(c.pending)+c.inFlight >= c.options.MaxPendingReplays
		if !full {
			c.pending = append(c.pending, trustReplay{body: body, expiresAt: expiresAt})
		}
		c.mu.Unlock()
		if full {
			c.reportDegraded(ctx, "trust_replay_dropped", "replay_dropped", errors.New("trust replay queue is full"))
		}
	}
	c.reportDegraded(ctx, trustCaptureCode(failure), failure, err)
	return trustFailOpen(), nil
}

func trustCaptureCode(reason TrustDegradedReason) string {
	switch reason {
	case "http_error":
		return "trust_http_error"
	case "invalid_json", "invalid_response":
		return "trust_invalid_response"
	case "read_error":
		return "trust_read_failed"
	default:
		return "trust_request_failed"
	}
}

func (c *TrustClient) sendCheckpoint(ctx context.Context, body []byte) (TrustOutcome, TrustDegradedReason, bool, error) {
	reply, reason, err := c.trustRequest(ctx, http.MethodPost, "/v1/trust/checkpoints", body, "")
	if err != nil {
		return TrustOutcome{}, reason, oneOf(reason, "timeout", "network_error", "read_error"), err
	}
	if reply.status < 200 || reply.status >= 300 {
		retry := trustRetryableHTTPStatus(reply.status)
		return TrustOutcome{}, "http_error", retry, fmt.Errorf("checkpoint returned HTTP %d", reply.status)
	}
	if !json.Valid(reply.body) {
		return TrustOutcome{}, "invalid_json", false, errors.New("invalid checkpoint JSON")
	}
	outcome, ok := parseTrustOutcome(reply.body)
	if !ok {
		return TrustOutcome{}, "invalid_response", false, errors.New("invalid checkpoint verdict")
	}
	return outcome, "", false, nil
}

func trustRetryableHTTPStatus(status int) bool {
	return status == http.StatusRequestTimeout || status == http.StatusTooManyRequests || (status >= 500 && status < 600)
}

type trustReply struct {
	status int
	header http.Header
	body   []byte
}

func (c *TrustClient) trustRequest(ctx context.Context, method, path string, body []byte, etag string) (trustReply, TrustDegradedReason, error) {
	ctx, cancel := context.WithTimeout(ctx, c.options.Timeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, method, strings.TrimRight(c.options.Endpoint, "/")+path, bytes.NewReader(body))
	if err != nil {
		return trustReply{}, "", err
	}
	req.Header.Set("Authorization", "Bearer "+c.options.SecretKey)
	if method == http.MethodPost {
		req.Header.Set("Content-Type", "application/json")
	}
	if etag != "" {
		req.Header.Set("If-None-Match", etag)
	}
	resp, err := c.client.Do(req)
	if err != nil {
		return trustReply{}, trustFailureReason(err, "network_error"), err
	}
	defer resp.Body.Close()
	reply := trustReply{status: resp.StatusCode, header: resp.Header}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		// Best-effort drain preserves keep-alive without changing the status result.
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 64<<10))
	}
	switch {
	case resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden:
		return reply, "", &TrustClientConfigError{Status: resp.StatusCode}
	case resp.StatusCode >= 200 && resp.StatusCode < 300:
		reply.body, err = io.ReadAll(io.LimitReader(resp.Body, maxTrustResponseBodySize+1))
		if err != nil {
			return reply, trustFailureReason(err, "read_error"), err
		}
		if len(reply.body) > maxTrustResponseBodySize {
			return reply, "invalid_response", errors.New("trust response exceeds size limit")
		}
	}
	return reply, "", nil
}

func trustFailureReason(err error, fallback TrustDegradedReason) TrustDegradedReason {
	var timeout interface{ Timeout() bool }
	if errors.As(err, &timeout) && timeout.Timeout() {
		return "timeout"
	}
	return fallback
}

type trustReplay struct {
	body      []byte
	expiresAt time.Time
}

func pruneTrustReplays(pending []trustReplay, now time.Time) []trustReplay {
	return slices.DeleteFunc(pending, func(replay trustReplay) bool { return !now.Before(replay.expiresAt) })
}

// FlushPendingReplays attempts the queued checkpoints once and returns the
// number acknowledged. A credential error stops the flush and keeps the
// rejected checkpoint at the head of the queue until its original expiry.
// A concurrent flush returns zero and nil while this one runs.
func (c *TrustClient) FlushPendingReplays(ctx context.Context) (int, error) {
	c.mu.Lock()
	if c.replaying {
		c.mu.Unlock()
		return 0, nil
	}
	batch := pruneTrustReplays(c.pending, time.Now())
	c.pending = nil
	c.inFlight = len(batch)
	c.replaying = true
	c.mu.Unlock()
	var retained []trustReplay
	sent := 0
	var flushErr error
	for index, replay := range batch {
		if !time.Now().Before(replay.expiresAt) {
			continue
		}
		if flushErr = ctx.Err(); flushErr != nil {
			retained = append(retained, batch[index:]...)
			break
		}
		_, reason, retry, err := c.sendCheckpoint(ctx, replay.body)
		if err == nil {
			sent++
			continue
		}
		if reason == "" {
			flushErr = err
			retained = slices.Insert(retained, 0, replay)
			retained = append(retained, batch[index+1:]...)
			c.reportDegraded(ctx, "trust_replay_failed", "configuration_error", err)
			break
		}
		if flushErr = ctx.Err(); flushErr != nil {
			retained = append(retained, batch[index:]...)
			break
		}
		if retry {
			retained = append(retained, replay)
		}
		c.reportDegraded(ctx, trustCaptureCode(reason), reason, err)
	}
	c.mu.Lock()
	c.pending = pruneTrustReplays(append(retained, c.pending...), time.Now())
	c.inFlight = 0
	c.replaying = false
	c.mu.Unlock()
	return sent, flushErr
}
