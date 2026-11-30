// Copyright 2026 Agentrail. Licensed under the Apache License, Version 2.0.
package agentrail

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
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
		key, value, ok := strings.Cut(strings.TrimSpace(part), "=")
		if !ok {
			continue
		}
		switch key {
		case "t":
			if timestamp != "" {
				return false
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
		return false
	}
	current := now()
	if int64(ts) < current.Add(-tolerance).Unix() || int64(ts) > current.Add(tolerance).Unix() {
		return false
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
	return matched
}
