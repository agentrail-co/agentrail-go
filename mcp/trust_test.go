package mcp_test

import (
	"slices"
	"testing"

	capturemcp "github.com/agentrail-co/agentrail-go/mcp"
	sdk "github.com/modelcontextprotocol/go-sdk/mcp"
)

// This fails if checkpoint extraction drops per-message MCP capabilities.
func TestMCPCheckpointMetadata(t *testing.T) {
	p := &sdk.CallToolParamsRaw{}
	p.SetMeta(map[string]any{sdk.MetaKeyProtocolVersion: "2026-07-28", sdk.MetaKeyClientCapabilities: map[string]any{"experimental": map[string]any{"private-setting": "private-value"}, "elicitation": map[string]any{}}})
	facts := capturemcp.TrustRequestFacts(&sdk.CallToolRequest{Params: p})
	if facts.MCPProtocolVersion != "2026-07-28" || !slices.Equal(facts.MCPCapabilities, []string{"elicitation", "experimental"}) {
		t.Fatalf("MCP checkpoint fields = %+v", facts)
	}
}
