// Copyright 2026 Agentrail. Licensed under the Apache License, Version 2.0.
package agentrail

import (
	"context"
	"errors"
	"io"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"
)

const exampleUserGrant = `{"accountHash":"hash","accountKind":"user","state":"granted","version":1,"effectiveTier":null,"reason":null,"evidenceClusterIds":[],"lastCheckpointId":null,"createdAt":"2026-01-01T00:00:00Z"}`

type trustTestTransport func(*http.Request) (*http.Response, error)

func (f trustTestTransport) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func trustTestReply(status int, body string) *http.Response {
	return &http.Response{StatusCode: status, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(body))}
}

func TestTrustGrantInvalidatedDuringRefresh(t *testing.T) {
	for _, status := range []int{http.StatusOK, http.StatusNotModified} {
		t.Run(http.StatusText(status), func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				ctx := context.Background()
				entered, release := make(chan struct{}), make(chan struct{})
				calls := 0
				client := mustTrustClient(t, TrustClientOptions{SecretKey: "synthetic", HTTPClient: &http.Client{
					Transport: trustTestTransport(func(r *http.Request) (*http.Response, error) {
						calls++
						if status == http.StatusNotModified && calls == 1 {
							reply := trustTestReply(http.StatusOK, exampleUserGrant)
							reply.Header.Set("Cache-Control", "no-cache")
							reply.Header.Set("ETag", `"grant-1"`)
							return reply, nil
						}
						close(entered)
						<-release
						return trustTestReply(status, exampleUserGrant), nil
					}),
				}})
				if status == http.StatusNotModified {
					if out, err := client.GetGrant(ctx, "account"); err != nil || out.Grant == nil {
						t.Fatalf("prime cache: %+v %v", out, err)
					}
				}
				done := make(chan struct{})
				go func() {
					defer close(done)
					out, err := client.GetGrant(ctx, "account")
					if err != nil || !out.Degraded || out.Grant != nil {
						t.Errorf("refresh crossed invalidation: %+v %v", out, err)
					}
				}()
				<-entered
				client.InvalidateGrantByHash("hash")
				close(release)
				<-done
			})
		})
	}
}

func TestTrustGrantSerializesRefreshForSameKey(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx := context.Background()
		release := make(chan struct{})
		var calls atomic.Int32
		client := mustTrustClient(t, TrustClientOptions{SecretKey: "synthetic", HTTPClient: &http.Client{
			Transport: trustTestTransport(func(r *http.Request) (*http.Response, error) {
				if r.URL.Query().Get("accountKind") == "org" {
					return trustTestReply(http.StatusNotFound, ""), nil
				}
				switch call := calls.Add(1); call {
				case 1:
					reply := trustTestReply(http.StatusOK, exampleUserGrant)
					reply.Header.Set("ETag", `"grant-1"`)
					reply.Header.Set("Cache-Control", "no-cache")
					return reply, nil
				case 2:
					<-release
					return trustTestReply(http.StatusNotModified, ""), nil
				default:
					if call > 3 && r.Header.Get("If-None-Match") != "" {
						t.Error("404 left a cached validator")
					}
					return trustTestReply(http.StatusNotFound, ""), nil
				}
			}),
		}})
		if out, err := client.GetGrant(ctx, "account"); err != nil || out.Grant == nil {
			t.Fatalf("prime cache: %+v %v", out, err)
		}
		firstDone := make(chan struct{})
		go func() {
			defer close(firstDone)
			if out, err := client.GetGrant(ctx, "account"); err != nil || out.Grant == nil || !out.FromCache {
				t.Errorf("304: %+v %v", out, err)
			}
		}()
		synctest.Wait()
		secondDone := make(chan struct{})
		canceled, cancel := context.WithCancel(ctx)
		defer cancel()
		go func() {
			defer close(secondDone)
			if _, err := client.GetGrant(canceled, "account"); !errors.Is(err, context.Canceled) {
				t.Errorf("waiting lookup: %v", err)
			}
		}()
		missDone := make(chan struct{})
		go func() {
			defer close(missDone)
			if out, err := client.GetGrant(ctx, "account"); err != nil || out.Grant != nil || out.Degraded {
				t.Errorf("404: %+v %v", out, err)
			}
		}()
		synctest.Wait()
		if calls.Load() != 2 {
			t.Errorf("refreshes for one key overlapped: %d requests started", calls.Load())
		}
		cancel()
		<-secondDone
		if out, err := client.GetGrant(ctx, "account", WithTrustAccountKind(TrustAccountOrg)); err != nil || out.Degraded {
			t.Errorf("different key was blocked: %+v %v", out, err)
		}
		close(release)
		<-firstDone
		<-missDone
		if out, err := client.GetGrant(ctx, "account"); err != nil || out.Grant != nil || calls.Load() != 4 {
			t.Fatalf("lookup after eviction: %+v %v, calls=%d", out, err, calls.Load())
		}
	})
}

func TestTrustGrantFallbackRequiresTransientFailureAndRecentGrant(t *testing.T) {
	for _, tc := range []struct {
		name    string
		status  int
		body    string
		elapsed time.Duration
		cached  bool
	}{
		{"request timeout status", http.StatusRequestTimeout, "", time.Minute, true},
		{"rate limit", http.StatusTooManyRequests, "", time.Minute, true},
		{"unavailable", http.StatusServiceUnavailable, "", time.Minute, true},
		{"permanent error", http.StatusBadRequest, "", time.Minute, false},
		{"malformed grant", http.StatusOK, `{}`, time.Minute, false},
		{"stale window elapsed", http.StatusServiceUnavailable, "", 6 * time.Minute, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				first := true
				client := mustTrustClient(t, TrustClientOptions{SecretKey: "synthetic", HTTPClient: &http.Client{
					Transport: trustTestTransport(func(*http.Request) (*http.Response, error) {
						if first {
							first = false
							reply := trustTestReply(http.StatusOK, exampleUserGrant)
							reply.Header.Set("Cache-Control", "no-cache")
							return reply, nil
						}
						return trustTestReply(tc.status, tc.body), nil
					}),
				}})
				ctx := context.Background()
				if out, err := client.GetGrant(ctx, "account"); err != nil || out.Grant == nil {
					t.Fatalf("prime cache: %+v %v", out, err)
				}
				time.Sleep(tc.elapsed)
				out, err := client.GetGrant(ctx, "account")
				if err != nil || !out.Degraded || out.FromCache != tc.cached || (out.Grant != nil) != tc.cached {
					t.Fatalf("fallback: %+v %v", out, err)
				}
			})
		})
	}
}

func TestTrustGrantAccountIDUsesUTF16Length(t *testing.T) {
	calls := 0
	client := mustTrustClient(t, TrustClientOptions{SecretKey: "synthetic", HTTPClient: &http.Client{
		Transport: trustTestTransport(func(r *http.Request) (*http.Response, error) {
			calls++
			if r.URL.Path != "/v1/trust/grants/"+strings.Repeat("😀", 128) {
				t.Errorf("unexpected path: %q", r.URL.Path)
			}
			return trustTestReply(http.StatusOK, exampleUserGrant), nil
		}),
	}})
	ctx := context.Background()
	if out, err := client.GetGrant(ctx, strings.Repeat("😀", 128)); err != nil || out.Grant == nil {
		t.Fatalf("256 UTF-16 units rejected: %+v %v", out, err)
	}
	if _, err := client.GetGrant(ctx, strings.Repeat("😀", 129)); err == nil || calls != 1 {
		t.Fatalf("258 UTF-16 units accepted: %v, calls=%d", err, calls)
	}
}
