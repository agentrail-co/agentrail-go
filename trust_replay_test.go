// Copyright 2026 Agentrail. Licensed under the Apache License, Version 2.0.
package agentrail

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"testing"
	"testing/synctest"
	"time"
)

func TestTrustReplayExpires(t *testing.T) {
	for _, expiresDuringFlush := range []bool{false, true} {
		name := "before sending"
		if expiresDuringFlush {
			name = "before retaining"
		}
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				calls := 0
				client := mustTrustClient(t, TrustClientOptions{SecretKey: "synthetic", MaxPendingReplays: 1,
					HTTPClient: &http.Client{Transport: trustTestTransport(func(*http.Request) (*http.Response, error) {
						calls++
						return trustTestReply(http.StatusServiceUnavailable, ""), nil
					})},
				})
				ctx := context.Background()
				if out, err := client.Checkpoint(ctx, TrustCheckpointInput{}); err != nil || !out.Degraded {
					t.Fatalf("checkpoint: %+v %v", out, err)
				}
				expectedCalls := 1
				if expiresDuringFlush {
					time.Sleep(23*time.Hour - time.Second)
					client.options.OnDegraded = func(string, error) { time.Sleep(time.Second) }
					expectedCalls = 2
				} else {
					time.Sleep(23 * time.Hour)
				}
				if sent, err := client.FlushPendingReplays(ctx); err != nil || sent != 0 {
					t.Fatalf("flush: sent=%d err=%v", sent, err)
				}
				if calls != expectedCalls || len(client.pending) != 0 {
					t.Fatalf("expired checkpoint: calls=%d want=%d pending=%d", calls, expectedCalls, len(client.pending))
				}
			})
		})
	}
}

func TestTrustReplayReturnsCredentialErrorAndRetainsRejectedCheckpoint(t *testing.T) {
	for _, status := range []int{http.StatusUnauthorized, http.StatusForbidden} {
		t.Run(http.StatusText(status), func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				calls := 0
				client := mustTrustClient(t, TrustClientOptions{SecretKey: "synthetic", MaxPendingReplays: 4,
					HTTPClient: &http.Client{Transport: trustTestTransport(func(r *http.Request) (*http.Response, error) {
						calls++
						switch calls {
						case 5:
							return trustTestReply(http.StatusOK, checkpointResponse), nil
						case 7:
							return trustTestReply(status, ""), nil
						default:
							return trustTestReply(http.StatusServiceUnavailable, ""), nil
						}
					})},
				})
				ctx := context.Background()
				for _, key := range []string{"delivered", "retryable", "rejected"} {
					if out, err := client.Checkpoint(ctx, TrustCheckpointInput{IdempotencyKey: key}); err != nil || !out.Degraded {
						t.Fatalf("checkpoint %s: %+v %v", key, out, err)
					}
				}
				time.Sleep(time.Hour)
				if out, err := client.Checkpoint(ctx, TrustCheckpointInput{IdempotencyKey: "queued"}); err != nil || !out.Degraded {
					t.Fatalf("checkpoint: %+v %v", out, err)
				}
				time.Sleep(21 * time.Hour)
				sent, err := client.FlushPendingReplays(ctx)
				var config *TrustClientConfigError
				if sent != 1 || !errors.As(err, &config) || config.Status != status || calls != 7 {
					t.Fatalf("flush: sent=%d err=%v calls=%d", sent, err, calls)
				}
				if len(client.pending) != 3 || !strings.Contains(string(client.pending[0].body), `"idempotencyKey":"rejected"`) {
					t.Fatal("rejected checkpoint was not retained at the head")
				}
				time.Sleep(time.Hour)
				if sent, err := client.FlushPendingReplays(ctx); err != nil || sent != 0 || calls != 8 || len(client.pending) != 1 {
					t.Fatalf("flush after original expiry: sent=%d err=%v calls=%d pending=%d", sent, err, calls, len(client.pending))
				}
			})
		})
	}
}
