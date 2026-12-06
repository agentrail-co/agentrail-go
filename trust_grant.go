// Copyright 2026 Agentrail. Licensed under the Apache License, Version 2.0.
package agentrail

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"
)

const (
	maxTrustGrants         = 1024
	maxTrustGrantStaleness = 5 * time.Minute
)

type trustGrantKey struct {
	id   string
	kind TrustAccountKind
}

type trustGrantCacheEntry struct {
	cacheControl []string
	grant        TrustGrant
	etag         string
	expires      time.Time
	confirmedAt  time.Time
}

type TrustGrantOption func(*trustGrantKey)

// WithTrustAccountKind selects the ledger to query. The default is user.
func WithTrustAccountKind(kind TrustAccountKind) TrustGrantOption {
	return func(key *trustGrantKey) { key.kind = kind }
}

func validTrustGrantState(s string) bool {
	return oneOf(s, "provisional", "sandbox", "granted", "withheld", "revoked")
}

func copyTrustGrant(grant TrustGrant) *TrustGrant {
	grant.EvidenceClusterIDs = slices.Clone(grant.EvidenceClusterIDs)
	for _, field := range []**string{&grant.EffectiveTier, &grant.Reason, &grant.LastCheckpointID} {
		if *field != nil {
			value := **field
			*field = &value
		}
	}
	return &grant
}

// GetGrant looks up the standing account decision. Degraded cached results may
// be stale and should be handled according to the application's fallback policy.
func (c *TrustClient) GetGrant(ctx context.Context, accountID string, opts ...TrustGrantOption) (TrustGrantOutcome, error) {
	if err := ctx.Err(); err != nil {
		return TrustGrantOutcome{}, err
	}
	key := trustGrantKey{id: accountID, kind: TrustAccountUser}
	for _, option := range opts {
		option(&key)
	}
	if accountID == "" || !validText(accountID, 256) || !oneOf(key.kind, TrustAccountUser, TrustAccountOrg) {
		return TrustGrantOutcome{}, errors.New("trust grant requires a valid account ID of at most 256 UTF-16 code units and a supported account kind")
	}
	for {
		c.mu.Lock()
		cached := c.grants[key]
		if cached != nil && time.Now().Before(cached.expires) {
			outcome := TrustGrantOutcome{Grant: copyTrustGrant(cached.grant), FromCache: true}
			c.mu.Unlock()
			return outcome, nil
		}
		if pending := c.grantRefreshes[key]; pending != nil {
			c.mu.Unlock()
			select {
			case <-ctx.Done():
				return TrustGrantOutcome{}, ctx.Err()
			case <-pending:
				if err := ctx.Err(); err != nil {
					return TrustGrantOutcome{}, err
				}
				continue
			}
		}
		pending := make(chan struct{})
		c.grantRefreshes[key] = pending
		epoch := c.grantEpoch
		c.mu.Unlock()

		outcome, reason, retry, err := c.refreshTrustGrant(ctx, key, cached, epoch, pending)
		if reason == "" {
			return outcome, err
		}
		c.reportDegraded(ctx, trustCaptureCode(reason), reason, err)
		c.mu.Lock()
		defer c.mu.Unlock()
		if retry && c.grantEpoch == epoch && cached != nil && c.grants[key] == cached &&
			time.Since(cached.confirmedAt) < maxTrustGrantStaleness {
			return TrustGrantOutcome{Degraded: true, Grant: copyTrustGrant(cached.grant), FromCache: true}, nil
		}
		return TrustGrantOutcome{Degraded: true}, nil
	}
}

func (c *TrustClient) refreshTrustGrant(ctx context.Context, key trustGrantKey, cached *trustGrantCacheEntry, epoch uint64, pending chan struct{}) (outcome TrustGrantOutcome, reason TrustDegradedReason, retry bool, err error) {
	defer func() {
		c.mu.Lock()
		defer c.mu.Unlock()
		// A revocation can arrive before a cold lookup learns the account hash.
		if c.grantEpoch != epoch && err == nil {
			outcome = TrustGrantOutcome{Degraded: true}
		}
		delete(c.grantRefreshes, key)
		close(pending)
	}()
	var etag string
	if cached != nil {
		etag = cached.etag
	}
	accountID := key.id
	escaped := url.PathEscape(accountID)
	if accountID == "." || accountID == ".." {
		escaped = strings.ReplaceAll(accountID, ".", "%2E")
	}
	reply, reason, err := c.trustRequest(ctx, http.MethodGet, "/v1/trust/grants/"+escaped+"?accountKind="+url.QueryEscape(key.kind), nil, etag)
	if ctxErr := ctx.Err(); ctxErr != nil {
		return TrustGrantOutcome{}, "", false, ctxErr
	}
	if err != nil {
		return TrustGrantOutcome{}, reason, oneOf(reason, "timeout", "network_error", "read_error"), err
	}
	switch reply.status {
	case http.StatusNotFound:
		c.storeTrustGrant(key, epoch, nil)
		return TrustGrantOutcome{}, "", false, nil
	case http.StatusNotModified:
		if etag == "" {
			return TrustGrantOutcome{}, "invalid_response", false, errors.New("trust grant returned 304 without a cached validator")
		}
		if validator := reply.header.Get("ETag"); validator != "" {
			etag = validator
		}
		if len(reply.header.Values("Cache-Control")) == 0 {
			reply.header["Cache-Control"] = cached.cacheControl
		}
		c.cacheTrustGrant(key, epoch, cached.grant, etag, reply.header)
		return TrustGrantOutcome{Grant: copyTrustGrant(cached.grant), FromCache: true}, "", false, nil
	case http.StatusOK:
		grant, valid := parseTrustGrant(reply.body, key.kind)
		if !valid {
			return TrustGrantOutcome{}, "invalid_response", false, errors.New("invalid trust grant")
		}
		c.cacheTrustGrant(key, epoch, grant, reply.header.Get("ETag"), reply.header)
		return TrustGrantOutcome{Grant: copyTrustGrant(grant)}, "", false, nil
	default:
		return TrustGrantOutcome{}, "http_error", trustRetryableHTTPStatus(reply.status), fmt.Errorf("trust grant returned HTTP %d", reply.status)
	}
}

func (c *TrustClient) cacheTrustGrant(key trustGrantKey, epoch uint64, grant TrustGrant, etag string, header http.Header) {
	policy := header.Values("Cache-Control")
	ttl := int64(60)
	revalidate := false
	for _, directive := range strings.Split(strings.Join(policy, ","), ",") {
		name, value, _ := strings.Cut(strings.TrimSpace(directive), "=")
		switch strings.ToLower(name) {
		case "no-store":
			c.storeTrustGrant(key, epoch, nil)
			return
		case "no-cache":
			revalidate = true
		case "max-age":
			if seconds, err := strconv.ParseUint(strings.Trim(value, "\""), 10, 31); err == nil {
				ttl = int64(seconds)
			}
		}
	}
	if age, err := strconv.ParseUint(header.Get("Age"), 10, 31); err == nil {
		ttl = max(0, ttl-int64(age))
	}
	if revalidate {
		ttl = 0
	}
	now := time.Now()
	c.storeTrustGrant(key, epoch, &trustGrantCacheEntry{
		cacheControl: policy,
		grant:        grant,
		etag:         etag,
		expires:      now.Add(time.Duration(ttl) * time.Second),
		confirmedAt:  now,
	})
}

func (c *TrustClient) storeTrustGrant(key trustGrantKey, epoch uint64, entry *trustGrantCacheEntry) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if entry == nil {
		delete(c.grants, key)
		return
	}
	if c.grantEpoch != epoch {
		return
	}
	if c.grants[key] == nil && len(c.grants) >= maxTrustGrants {
		for evicted := range c.grants {
			delete(c.grants, evicted)
			break
		}
	}
	c.grants[key] = entry
}

func parseTrustGrant(raw []byte, kind TrustAccountKind) (TrustGrant, bool) {
	var grant TrustGrant
	var fields map[string]json.RawMessage
	if json.Unmarshal(raw, &fields) != nil || json.Unmarshal(raw, &grant) != nil ||
		grant.AccountKind != kind || grant.AccountHash == "" || grant.Version <= 0 ||
		!validTrustGrantState(grant.State) || grant.CreatedAt.IsZero() ||
		grant.EvidenceClusterIDs == nil || fields["effectiveTier"] == nil || fields["reason"] == nil ||
		fields["lastCheckpointId"] == nil || (grant.EffectiveTier != nil && *grant.EffectiveTier == "") ||
		(grant.Reason != nil && *grant.Reason == "") ||
		(grant.LastCheckpointID != nil && !trustUUID.MatchString(*grant.LastCheckpointID)) {
		return TrustGrant{}, false
	}
	for _, id := range grant.EvidenceClusterIDs {
		if !trustUUID.MatchString(id) {
			return TrustGrant{}, false
		}
	}
	return grant, true
}

// InvalidateGrantByHash evicts cached grants identified by a verified revocation webhook.
func (c *TrustClient) InvalidateGrantByHash(accountHash string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.grantEpoch++
	for key, entry := range c.grants {
		if entry.grant.AccountHash == accountHash {
			delete(c.grants, key)
		}
	}
}
