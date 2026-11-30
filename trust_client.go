// Copyright 2026 Agentrail. Licensed under the Apache License, Version 2.0.
package agentrail

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/agentrail-co/agentrail-go/internal/trustcontract"
)

const DefaultTrustEndpoint = "https://api.agentrail.co"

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
	return TrustOutcome{Degraded: true, Mode: "active", ActorClass: "unknown", Accountability: "none", BehavioralDisposition: "unknown", Rung: 1, RiskLevel: "low", Confidence: "low", Verdict: "allow", Signals: []string{}, Reasons: []TrustReason{}, ShadowRuleMatches: []TrustRule{}, EngineVersion: "degraded"}, nil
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
	defer resp.Body.Close()
	switch resp.StatusCode {
	case http.StatusUnauthorized, http.StatusForbidden:
		return TrustOutcome{}, &TrustClientConfigError{Status: resp.StatusCode}
	case http.StatusOK:
	default:
		return c.degrade(ctx, "trust_http_error")
	}
	raw, err := io.ReadAll(resp.Body)
	if err != nil {
		return c.degrade(ctx, "trust_read_failed")
	}
	if err = trustcontract.Validate(raw); err != nil {
		return c.degrade(ctx, "trust_invalid_response")
	}
	var outcome TrustOutcome
	if err = json.Unmarshal(raw, &outcome); err != nil {
		return c.degrade(ctx, "trust_invalid_response")
	}
	return outcome, nil
}
