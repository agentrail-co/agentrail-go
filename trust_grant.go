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

const maxTrustGrants = 1024

type trustGrantKey struct {
	id   string
	kind TrustAccountKind
}

type trustGrantCacheEntry struct {
	cacheControl []string
	grant        TrustGrant
	etag         string
	expires      time.Time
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
	if c.configErr != nil {
		return TrustGrantOutcome{}, c.configErr
	}
	key := trustGrantKey{id: accountID, kind: TrustAccountUser}
	for _, option := range opts {
		option(&key)
	}
	if accountID == "" || !validText(accountID, 256) || len(accountID) > 256 || !oneOf(key.kind, TrustAccountUser, TrustAccountOrg) {
		return TrustGrantOutcome{}, errors.New("trust grant requires a valid account ID of at most 256 bytes and a supported account kind")
	}
	c.mu.Lock()
	cached := c.grants[key]
	epoch := c.grantEpoch
	c.mu.Unlock()
	var etag string
	if cached != nil {
		if time.Now().Before(cached.expires) {
			return TrustGrantOutcome{Grant: copyTrustGrant(cached.grant), FromCache: true}, nil
		}
		etag = cached.etag
	}
	escaped := url.PathEscape(accountID)
	if accountID == "." || accountID == ".." {
		escaped = strings.ReplaceAll(accountID, ".", "%2E")
	}
	reply, reason, err := c.trustRequest(ctx, http.MethodGet, "/v1/trust/grants/"+escaped+"?accountKind="+url.QueryEscape(key.kind), nil, etag)
	if ctxErr := ctx.Err(); ctxErr != nil {
		return TrustGrantOutcome{}, ctxErr
	}
	if err == nil {
		switch reply.status {
		case http.StatusNotFound:
			c.storeTrustGrant(key, epoch, cached, nil)
			return TrustGrantOutcome{}, nil
		case http.StatusNotModified:
			if cached != nil && etag != "" {
				if validator := reply.header.Get("ETag"); validator != "" {
					etag = validator
				}
				if len(reply.header.Values("Cache-Control")) == 0 {
					reply.header["Cache-Control"] = cached.cacheControl
				}
				c.cacheTrustGrant(key, epoch, cached, cached.grant, etag, reply.header)
				return TrustGrantOutcome{Grant: copyTrustGrant(cached.grant), FromCache: true}, nil
			}
			reason, err = "invalid_response", errors.New("trust grant returned 304 without a cached validator")
		case http.StatusOK:
			grant, valid := parseTrustGrant(reply.body, key.kind)
			if valid {
				c.cacheTrustGrant(key, epoch, cached, grant, reply.header.Get("ETag"), reply.header)
				return TrustGrantOutcome{Grant: copyTrustGrant(grant)}, nil
			}
			reason, err = "invalid_response", errors.New("invalid trust grant")
		default:
			reason, err = "http_error", fmt.Errorf("trust grant returned HTTP %d", reply.status)
		}
	}
	if reason == "" {
		return TrustGrantOutcome{}, err
	}
	c.reportDegraded(ctx, trustCaptureCode(reason), reason, err)
	c.mu.Lock()
	cached = c.grants[key]
	c.mu.Unlock()
	if cached != nil {
		return TrustGrantOutcome{Degraded: true, Grant: copyTrustGrant(cached.grant), FromCache: true}, nil
	}
	return TrustGrantOutcome{Degraded: true}, nil
}

func (c *TrustClient) cacheTrustGrant(key trustGrantKey, epoch uint64, previous *trustGrantCacheEntry, grant TrustGrant, etag string, header http.Header) {
	policy := header.Values("Cache-Control")
	ttl := int64(60)
	revalidate := false
	for _, directive := range strings.Split(strings.Join(policy, ","), ",") {
		name, value, _ := strings.Cut(strings.TrimSpace(directive), "=")
		switch strings.ToLower(name) {
		case "no-store":
			c.storeTrustGrant(key, epoch, previous, nil)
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
	c.storeTrustGrant(key, epoch, previous, &trustGrantCacheEntry{cacheControl: policy, grant: grant, etag: etag, expires: time.Now().Add(time.Duration(ttl) * time.Second)})
}

func (c *TrustClient) storeTrustGrant(key trustGrantKey, epoch uint64, previous, entry *trustGrantCacheEntry) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.grantEpoch != epoch || c.grants[key] != previous {
		return
	}
	if entry == nil {
		delete(c.grants, key)
		return
	}
	if previous == nil && len(c.grants) >= maxTrustGrants {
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
		!validTrustGrantState(grant.State) || grant.CreatedAt.IsZero() || grant.UpdatedAt.IsZero() ||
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
