// Copyright 2026 Agentrail. Licensed under the Apache License, Version 2.0.
package agentrail

import (
	"context"
	"net"
	"net/http"
	"net/netip"
	"regexp"
	"sort"
	"strings"

	"golang.org/x/net/http/httpguts"
)

type TrustRequestOptions struct {
	// IP is the caller-resolved address and takes precedence over any headers.
	IP string
	// Enable only behind a proxy that overwrites all client address headers.
	// Deprecated: configure explicit proxy trust with TrustedProxyHops or TrustCloudflareHeader.
	TrustedProxyHeaders bool
	// Number of trusted proxies that append to X-Forwarded-For.
	TrustedProxyHops int
	// Enable only if your edge verifies that Cloudflare supplied the header.
	TrustCloudflareHeader bool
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
		if opt.TrustedProxyHeaders && opt.TrustedProxyHops == 0 && !opt.TrustCloudflareHeader {
			xff, _, _ := strings.Cut(r.Header.Get("X-Forwarded-For"), ",")
			candidates = append(candidates, r.Header.Get("CF-Connecting-IP"), xff, r.Header.Get("X-Real-IP"))
		}
		if opt.TrustCloudflareHeader {
			candidates = append(candidates, r.Header.Get("CF-Connecting-IP"))
		}
		if opt.TrustedProxyHops > 0 {
			parts := strings.Split(strings.Join(r.Header.Values("X-Forwarded-For"), ","), ",")
			if index := len(parts) - opt.TrustedProxyHops; index >= 0 {
				candidates = append(candidates, parts[index])
			}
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
			return addr.Unmap().String()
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
	if startedBy := r.Header.Get("X-Agentrail-CLI-Started-By"); oneOf(startedBy, "agent", "ci", "terminal", "script") {
		facts.CLIStartedBy = startedBy
	}
	if id := trustText(r.Header.Get("X-Agentrail-CLI-Machine-Id"), 128); cliMachineID.MatchString(id) {
		facts.CLIMachineID = id
	}
	facts.Signature = trustText(strings.Join(r.Header.Values("Signature"), ", "), 4096)
	facts.SignatureInput = trustText(strings.Join(r.Header.Values("Signature-Input"), ", "), 2048)
	facts.SignatureAgent = trustText(r.Header.Get("Signature-Agent"), 512)
	facts.Authority = trustText(r.Host, 255)
	facts.EdgeAttestation = trustText(r.Header.Get("X-Agentrail-Edge-Attestation"), 4096)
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
	if len(facts.HeaderNames) > 0 || facts.IP != "" || facts.UserAgent != "" || facts.MCPProtocolVersion != "" || facts.CLIStartedBy != "" || facts.CLIMachineID != "" || facts.Authority != "" || facts.Signature != "" || facts.SignatureInput != "" || facts.SignatureAgent != "" || facts.EdgeAttestation != "" {
		input.Request = &facts
	}
	if cookie, err := r.Cookie("agentrail_at"); err == nil {
		input.ActorToken = trustText(cookie.Value, 4096)
	}
	input.SelfTestToken = trustSelfTest(r.Header.Get("x-agentrail-self-test"))
	if input.SelfTestToken == "" && r.URL != nil {
		q := r.URL.Query()
		for _, key := range []string{"agentrail_self_test", "agentrail_test"} {
			if token := trustSelfTest(q.Get(key)); token != "" {
				input.SelfTestToken = token
				break
			}
		}
	}
	return input
}

var trustSelfTestPattern = regexp.MustCompile(`^[a-zA-Z0-9._-]{1,128}$`)

func trustSelfTest(value string) string {
	value = strings.TrimSpace(value)
	if trustSelfTestPattern.MatchString(value) {
		return value
	}
	return ""
}

func (c *TrustClient) resolveTrustRequest(ctx context.Context, input TrustCheckpointInput) TrustCheckpointInput {
	incoming := input.IncomingRequest
	if incoming == nil {
		incoming, _ = ctx.Value(trustHTTPContextKey{}).(*http.Request)
	}
	if incoming == nil {
		return input
	}
	opt := TrustRequestOptions{
		TrustedProxyHeaders:   c.options.TrustedProxyHeaders,
		TrustedProxyHops:      c.options.TrustedProxyHops,
		TrustCloudflareHeader: c.options.TrustCloudflareHeader,
		TrustPeerAddress:      c.options.TrustPeerAddress,
	}
	if input.TrustedProxyHeaders != nil {
		opt.TrustedProxyHeaders = *input.TrustedProxyHeaders
		if !opt.TrustedProxyHeaders {
			opt.TrustedProxyHops = 0
			opt.TrustCloudflareHeader = false
		}
	}
	extracted := ExtractTrustRequest(incoming, opt)
	if input.ActorToken == "" {
		input.ActorToken = extracted.ActorToken
	}
	if input.SelfTestToken == "" {
		input.SelfTestToken = extracted.SelfTestToken
	}
	if input.Request == nil {
		input.Request = extracted.Request
	} else if extracted.Request != nil {
		facts := *input.Request
		if facts.IP == "" {
			facts.IP = extracted.Request.IP
		}
		if facts.UserAgent == "" {
			facts.UserAgent = extracted.Request.UserAgent
		}
		if facts.HeaderNames == nil {
			facts.HeaderNames = extracted.Request.HeaderNames
		}
		if facts.CLIStartedBy == "" {
			facts.CLIStartedBy = extracted.Request.CLIStartedBy
		}
		if facts.CLIMachineID == "" {
			facts.CLIMachineID = extracted.Request.CLIMachineID
		}
		if facts.MCPProtocolVersion == "" {
			facts.MCPProtocolVersion = extracted.Request.MCPProtocolVersion
		}
		if facts.Signature == "" {
			facts.Signature = extracted.Request.Signature
		}
		if facts.SignatureInput == "" {
			facts.SignatureInput = extracted.Request.SignatureInput
		}
		if facts.SignatureAgent == "" {
			facts.SignatureAgent = extracted.Request.SignatureAgent
		}
		if facts.Authority == "" {
			facts.Authority = extracted.Request.Authority
		}
		if facts.EdgeAttestation == "" {
			facts.EdgeAttestation = extracted.Request.EdgeAttestation
		}
		input.Request = &facts
	}
	return input
}
