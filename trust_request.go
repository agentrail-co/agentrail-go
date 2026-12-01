// Copyright 2026 Agentrail. Licensed under the Apache License, Version 2.0.
package agentrail

import (
	"net"
	"net/http"
	"net/netip"
	"sort"
	"strings"

	"golang.org/x/net/http/httpguts"
)

type TrustRequestOptions struct {
	// IP is the caller-resolved address and takes precedence over any headers.
	IP string
	// Enable only behind a proxy which overwrites client-supplied address headers.
	TrustedProxyHeaders bool
	// Enable only when no reverse proxy or load balancer sits in front of this server.
	TrustPeerAddress bool
}

func trustText(s string, limit int) string {
	s = strings.TrimSpace(s)
	if validText(s, limit) && httpguts.ValidHeaderFieldValue(s) {
		return s
	}
	return ""
}

func trustIP(r *http.Request, opt TrustRequestOptions) string {
	candidates := []string{opt.IP}
	if opt.IP == "" {
		if opt.TrustedProxyHeaders {
			xff, _, _ := strings.Cut(r.Header.Get("X-Forwarded-For"), ",")
			candidates = append(candidates, r.Header.Get("CF-Connecting-IP"), xff, r.Header.Get("X-Real-IP"))
		}
		if opt.TrustPeerAddress {
			peer := r.RemoteAddr
			if host, _, err := net.SplitHostPort(peer); err == nil {
				peer = host
			}
			candidates = append(candidates, peer)
		}
	}
	for _, s := range candidates {
		if addr, err := netip.ParseAddr(strings.TrimSpace(s)); err == nil && addr.Zone() == "" {
			return addr.String()
		}
	}
	return ""
}

// ExtractTrustRequest collects checkpoint fields from an incoming request.
// Set Surface, Checkpoint and verified application identity before evaluating.
func ExtractTrustRequest(r *http.Request, options ...TrustRequestOptions) TrustCheckpointInput {
	var input TrustCheckpointInput
	if r == nil {
		return input
	}
	var opt TrustRequestOptions
	if len(options) > 0 {
		opt = options[0]
	}
	facts := CLITrustRequestFacts(r.Header.Values(cliHeaderName))
	facts.IP = trustIP(r, opt)
	facts.UserAgent = trustText(r.UserAgent(), 1024)
	facts.MCPProtocolVersion = trustText(r.Header.Get("MCP-Protocol-Version"), 64)
	for name := range r.Header {
		if len(name) <= 128 && httpguts.ValidHeaderFieldName(name) {
			facts.HeaderNames = append(facts.HeaderNames, strings.ToLower(name))
		}
	}
	sort.Strings(facts.HeaderNames)
	if len(facts.HeaderNames) > 100 {
		facts.HeaderNames = facts.HeaderNames[:100]
	}
	if len(facts.HeaderNames) > 0 || facts.IP != "" || facts.UserAgent != "" || facts.MCPProtocolVersion != "" || facts.CLIStartedBy != "" || facts.CLIMachineID != "" {
		input.Request = &facts
	}
	if cookie, err := r.Cookie("agentrail_at"); err == nil {
		input.ActorToken = trustText(cookie.Value, 4096)
	}
	input.SelfTestToken = trustText(r.Header.Get("x-agentrail-self-test"), 128)
	if input.SelfTestToken == "" && r.URL != nil {
		q := r.URL.Query()
		for _, key := range []string{"agentrail_self_test", "agentrail_test"} {
			if token := trustText(q.Get(key), 128); token != "" {
				input.SelfTestToken = token
				break
			}
		}
	}
	return input
}
