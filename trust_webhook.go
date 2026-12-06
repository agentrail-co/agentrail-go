// Copyright 2026 Agentrail. Licensed under the Apache License, Version 2.0.
package agentrail

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"time"
)

type TrustWebhookOptions struct {
	Now       func() time.Time
	Tolerance time.Duration
}

// VerifyTrustWebhook authenticates the original request body. Pass current and
// previous secrets during rotation. Timestamp tolerance defaults to five minutes.
func VerifyTrustWebhook(payload []byte, signatureHeader string, secrets []string, options ...TrustWebhookOptions) bool {
	return verifyTrustWebhook(payload, signatureHeader, secrets, options).OK
}

// VerifyTrustWebhookHeaders authenticates the original request body using the
// Agentrail signature headers and returns verification and delivery details.
func VerifyTrustWebhookHeaders(payload []byte, headers http.Header, secrets []string, options ...TrustWebhookOptions) TrustWebhookVerificationResult {
	result := verifyTrustWebhook(payload, strings.Join(headers.Values("X-Agentrail-Trust-Signature"), ","), secrets, options)
	if result.OK {
		result.DeliveryID = headers.Get("X-Agentrail-Trust-Delivery-Id")
	}
	return result
}

func verifyTrustWebhook(payload []byte, signatureHeader string, secrets []string, options []TrustWebhookOptions) TrustWebhookVerificationResult {
	if signatureHeader == "" {
		return TrustWebhookVerificationResult{Reason: "missing_header"}
	}
	now, tolerance := time.Now, 5*time.Minute
	if len(options) > 0 {
		if options[0].Now != nil {
			now = options[0].Now
		}
		if options[0].Tolerance != 0 {
			tolerance = options[0].Tolerance
		}
	}
	var timestamp string
	var signatures [][]byte
	for _, part := range strings.Split(signatureHeader, ",") {
		key, value, ok := strings.Cut(part, "=")
		key, value = strings.TrimSpace(key), strings.TrimSpace(value)
		if !ok {
			continue
		}
		switch key {
		case "t":
			if timestamp != "" {
				return TrustWebhookVerificationResult{Reason: "invalid_header"}
			}
			timestamp = value
		case "v1":
			if len(value) != sha256.Size*2 {
				continue
			}
			if sig, err := hex.DecodeString(value); err == nil {
				signatures = append(signatures, sig)
			}
		}
	}
	ts, err := strconv.ParseUint(timestamp, 10, 63)
	if err != nil || len(signatures) == 0 {
		return TrustWebhookVerificationResult{Reason: "invalid_header"}
	}
	current := now()
	if int64(ts) < current.Add(-tolerance).Unix() || int64(ts) > current.Add(tolerance).Unix() {
		return TrustWebhookVerificationResult{Reason: "expired"}
	}
	matched := false
	for _, secret := range secrets {
		if secret == "" {
			continue
		}
		mac := hmac.New(sha256.New, []byte(secret))
		mac.Write([]byte(timestamp + "."))
		mac.Write(payload)
		sum := mac.Sum(nil)
		for _, sig := range signatures {
			matched = hmac.Equal(sum, sig) || matched
		}
	}
	if !matched {
		return TrustWebhookVerificationResult{Reason: "invalid_signature"}
	}
	return TrustWebhookVerificationResult{OK: true, Timestamp: int64(ts)}
}

type TrustWebhookOption = TrustWebhookOptions

type TrustWebhookVerificationResult struct {
	OK         bool
	Reason     string
	Timestamp  int64
	DeliveryID string
}

var trustUUID = regexp.MustCompile(`(?i)^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)

// ParseTrustGrantRevokedWebhook decodes a previously authenticated event.
func ParseTrustGrantRevokedWebhook(rawBody []byte) (TrustGrantRevokedWebhook, error) {
	var event TrustGrantRevokedWebhook
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(rawBody, &fields); err != nil {
		return event, err
	}
	if err := json.Unmarshal(rawBody, &event); err != nil {
		return TrustGrantRevokedWebhook{}, err
	}
	if event.Type != "trust.grant.revoked" || !trustUUID.MatchString(event.WorkspaceID) ||
		event.AccountHash == "" || !oneOf(event.AccountKind, TrustAccountUser, TrustAccountOrg) ||
		!validTrustGrantState(event.PreviousState) || event.Version < 1 || event.OccurredAt.IsZero() ||
		fields["reason"] == nil || (event.Reason != nil && *event.Reason == "") ||
		fields["checkpointId"] == nil || (event.CheckpointID != nil && !trustUUID.MatchString(*event.CheckpointID)) {
		return TrustGrantRevokedWebhook{}, errors.New("invalid trust grant revoked event")
	}
	return event, nil
}
