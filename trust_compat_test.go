// Copyright 2026 Agentrail. Licensed under the Apache License, Version 2.0.
package agentrail_test

import (
	"testing"

	"github.com/agentrail-co/agentrail-go"
)

var (
	_ func(agentrail.TrustClientOptions) (*agentrail.TrustClient, error)    = agentrail.NewTrustClient
	_ func([]byte, string, []string, ...agentrail.TrustWebhookOptions) bool = agentrail.VerifyTrustWebhook
)

func TestNewTrustClientRejectsInvalidConfiguration(t *testing.T) {
	client, err := agentrail.NewTrustClient(agentrail.TrustClientOptions{})
	if client != nil || err == nil {
		t.Fatalf("client=%v err=%v", client, err)
	}
}
