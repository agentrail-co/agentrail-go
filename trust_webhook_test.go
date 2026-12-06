// Copyright 2026 Agentrail. Licensed under the Apache License, Version 2.0.
package agentrail

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"testing"
	"time"
)

// This fails if the verifier consults only the first rotation secret.
func TestTrustWebhookRotation(t *testing.T) {
	opts := TrustWebhookOptions{Now: func() time.Time { return time.Unix(1234, 0) }}
	sig := func(key string) string {
		mac := hmac.New(sha256.New, []byte(key))
		mac.Write([]byte("01234.event"))
		return hex.EncodeToString(mac.Sum(nil))
	}
	header := http.Header{"X-Agentrail-Trust-Signature": {"t=01234,v1=" + sig("previous"), "v1=" + sig("current")}}
	if !VerifyTrustWebhook([]byte("event"), header.Get("X-Agentrail-Trust-Signature"), []string{"previous"}, opts) {
		t.Fatal("legacy verifier rejected signed timestamp")
	}
	header.Set("X-Agentrail-Trust-Delivery-Id", "example-delivery")
	result := VerifyTrustWebhookHeaders([]byte("event"), header, []string{"current"}, opts)
	if result.Timestamp != 1234 || result.DeliveryID != "example-delivery" {
		t.Fatalf("verification details: %+v", result)
	}
	if !VerifyTrustWebhookHeaders([]byte("event"), header, []string{"unrelated", "current"}, opts).OK || !VerifyTrustWebhookHeaders([]byte("event"), header, []string{"previous"}, opts).OK {
		t.Fatal("rotation signature rejected")
	}
	if VerifyTrustWebhookHeaders([]byte("modified"), header, []string{"previous", "current"}, opts).OK || VerifyTrustWebhookHeaders([]byte("event"), header, []string{"previous"}).OK {
		t.Fatal("altered or expired delivery accepted")
	}
}

func TestTrustWebhookMissingSignature(t *testing.T) {
	result := VerifyTrustWebhookHeaders(nil, nil, []string{"synthetic"})
	if result.OK || result.Reason != "missing_header" {
		t.Fatalf("missing header: %+v", result)
	}
}

func TestParseTrustGrantRevokedWebhook(t *testing.T) {
	raw := []byte(`{"type":"trust.grant.revoked","workspaceId":"d67a3961-d160-421c-8051-63cb6dce65ab","accountHash":"hash","accountKind":"user","previousState":"granted","version":2,"reason":null,"checkpointId":null,"occurredAt":"2026-01-01T00:00:00Z"}`)
	event, err := ParseTrustGrantRevokedWebhook(raw)
	if err != nil || event.Version != 2 || event.PreviousState != "granted" {
		t.Fatalf("valid event: %+v %v", event, err)
	}
	if _, err := ParseTrustGrantRevokedWebhook([]byte(`{"type":"trust.grant.revoked"}`)); err == nil {
		t.Fatal("accepted incomplete revocation")
	}
}
