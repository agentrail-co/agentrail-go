// Copyright 2026 Agentrail. Licensed under the Apache License, Version 2.0.
package agentrail

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func TestTrustIncomingAttestation(t *testing.T) {
	r := httptest.NewRequest("POST", "https://example.com/mcp?agentrail_test=demo", nil)
	r.Header.Set("X-Agentrail-Edge-Attestation", "attestation")
	r.Header.Set("Signature", "sample")
	r.Header.Set("X-Forwarded-For", "192.0.2.1")
	facts := ExtractMCPTrustRequest(r)
	if facts.Request == nil || facts.Request.EdgeAttestation != "attestation" || facts.Request.Signature != "sample" || facts.Request.Authority != "example.com" || facts.Request.IP != "" || facts.SelfTestToken != "demo" {
		t.Fatalf("unexpected MCP trust input: %+v", facts)
	}
}

func TestTrustMiddlewareObservationsAcrossSurfaces(t *testing.T) {
	inputs := make(chan TrustCheckpointInput, 6)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var input TrustCheckpointInput
		if err := json.NewDecoder(r.Body).Decode(&input); err != nil {
			t.Error(err)
		}
		inputs <- input
		io.WriteString(w, checkpointResponse)
	}))
	defer server.Close()
	client := mustTrustClient(t, TrustClientOptions{Endpoint: server.URL, SecretKey: "synthetic", TrustedProxyHops: 1})
	for _, surface := range []TrustSurface{TrustSurfaceBrowser, TrustSurfaceEdge, TrustSurfaceAPI, TrustSurfaceMCP, TrustSurfaceCLI, TrustSurfaceConnector} {
		request := httptest.NewRequest("POST", "https://example.com/signup?agentrail_test=query", nil)
		request.AddCookie(&http.Cookie{Name: "agentrail_at", Value: "actor"})
		request.Header.Set("X-Agentrail-Self-Test", "header")
		request.Header.Set("X-Forwarded-For", "203.0.113.9, 192.0.2.1")
		request.Header.Set("User-Agent", "fixture")
		request.Header.Set("MCP-Protocol-Version", "2025-06-18")
		request.Header.Set("X-Agentrail-CLI-Machine-Id", strings.Repeat("a", 64))
		request.Header.Set("X-Agentrail-CLI-Started-By", "ci")
		handler := TrustHTTPMiddleware(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
			outcome, err := client.Checkpoint(r.Context(), TrustCheckpointInput{
				Surface: surface, Checkpoint: TrustCheckpointSignup,
				Request: &TrustRequestMetadata{UserAgent: "explicit"},
			})
			if err != nil || outcome.Degraded {
				t.Errorf("checkpoint %s: %+v %v", surface, outcome, err)
			}
		}))
		handler.ServeHTTP(httptest.NewRecorder(), request)
		select {
		case wire := <-inputs:
			facts := wire.Request
			if wire.Surface != surface || wire.ActorToken != "actor" || wire.SelfTestToken != "header" ||
				facts == nil || facts.IP != "192.0.2.1" || facts.UserAgent != "explicit" ||
				facts.MCPProtocolVersion != "2025-06-18" || facts.CLIMachineID != strings.Repeat("a", 64) ||
				facts.CLIStartedBy != "ci" || !slices.Contains(facts.HeaderNames, "cookie") {
				t.Fatalf("unexpected checkpoint wire input: %+v (%+v)", wire, facts)
			}
		default:
			t.Fatalf("checkpoint %s was never received", surface)
		}
	}
}

func TestCLIMachineNamespace(t *testing.T) {
	path := filepath.Join(t.TempDir(), "secret")
	first := cliMachineIDForPath(path, "workspace-a")
	if !cliMachineID.MatchString(first) || cliMachineIDForPath(path, "workspace-a") != first {
		t.Fatal("namespace ID must be valid and stable across calls")
	}
	other := cliMachineIDForPath(path, "workspace-b")
	if !cliMachineID.MatchString(other) || first == other {
		t.Fatal("distinct workspaces must receive distinct IDs")
	}
}
