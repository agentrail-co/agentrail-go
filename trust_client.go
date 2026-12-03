// Copyright 2026 Agentrail. Licensed under the Apache License, Version 2.0.
package agentrail

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"math"
	"net/http"
	"net/url"
	"strings"
	"time"
)

const (
	DefaultTrustEndpoint     = "https://api.agentrail.co"
	maxTrustResponseBodySize = 1 << 20 // 1 MiB
)

type TrustClientOptions struct {
	Endpoint   string
	SecretKey  string
	HTTPClient *http.Client
	Timeout    time.Duration
	OnError    func(context.Context, CaptureError)
}

type TrustClient struct {
	options TrustClientOptions
	client  http.Client
}

type TrustClientConfigError struct{ Status int }

func (e *TrustClientConfigError) Error() string {
	return fmt.Sprintf("Agentrail refused the checkpoint credential (HTTP %d)", e.Status)
}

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
		options.Timeout = 400 * time.Millisecond
	}
	if options.Timeout < 0 {
		return nil, &ConfigurationError{Problem: "Actor Trust timeout must be positive"}
	}
	c := &TrustClient{options: options}
	if options.HTTPClient != nil {
		c.client = *options.HTTPClient
	}
	// A redirect could disclose the checkpoint body or credential to another server.
	c.client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	return c, nil
}

func (c *TrustClient) degrade(ctx context.Context, code string) (TrustOutcome, error) {
	if c.options.OnError != nil {
		Options{OnError: c.options.OnError}.report(suppress(ctx), code, "trust", 1)
	}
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
	}, nil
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
	if _, ok := clusterFields["linkedAccounts24h"]; !ok {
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

func (c *TrustClient) EvaluateCheckpoint(ctx context.Context, input TrustCheckpointInput) (TrustOutcome, error) {
	body, err := json.Marshal(input)
	if err != nil {
		return TrustOutcome{}, err
	}
	ctx, cancel := context.WithTimeout(ctx, c.options.Timeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, strings.TrimRight(c.options.Endpoint, "/")+"/v1/trust/checkpoints", bytes.NewReader(body))
	if err != nil {
		return TrustOutcome{}, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+c.options.SecretKey)
	resp, err := c.client.Do(req)
	if err != nil {
		return c.degrade(ctx, "trust_request_failed")
	}
	defer func() {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, maxTrustResponseBodySize))
		_ = resp.Body.Close()
	}()
	switch resp.StatusCode {
	case http.StatusUnauthorized, http.StatusForbidden:
		return TrustOutcome{}, &TrustClientConfigError{Status: resp.StatusCode}
	case http.StatusOK:
	default:
		return c.degrade(ctx, "trust_http_error")
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxTrustResponseBodySize+1))
	if err != nil || len(raw) > maxTrustResponseBodySize {
		return c.degrade(ctx, "trust_read_failed")
	}
	outcome, ok := parseTrustOutcome(raw)
	if !ok {
		return c.degrade(ctx, "trust_invalid_response")
	}
	return outcome, nil
}
