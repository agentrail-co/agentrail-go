// Copyright 2026 Agentrail. Licensed under the Apache License, Version 2.0.
package mcp

import (
	agentrail "github.com/agentrail-co/agentrail-go"
	sdk "github.com/modelcontextprotocol/go-sdk/mcp"
)

// TrustRequestFacts extracts the protocol and capability names for an MCP
// checkpoint from the SDK request's per-message or initialized session metadata.
func TrustRequestFacts(req interface {
	ProtocolVersion() string
	ClientCapabilities() *sdk.ClientCapabilities
}) agentrail.TrustRequestFacts {
	facts := agentrail.TrustRequestFacts{MCPProtocolVersion: req.ProtocolVersion()}
	if c := req.ClientCapabilities(); c != nil {
		if c.Elicitation != nil {
			facts.MCPCapabilities = append(facts.MCPCapabilities, "elicitation")
		}
		if c.Experimental != nil {
			facts.MCPCapabilities = append(facts.MCPCapabilities, "experimental")
		}
		if c.Extensions != nil {
			facts.MCPCapabilities = append(facts.MCPCapabilities, "extensions")
		}
		if c.RootsV2 != nil || c.Roots.ListChanged {
			facts.MCPCapabilities = append(facts.MCPCapabilities, "roots")
		}
		if c.Sampling != nil {
			facts.MCPCapabilities = append(facts.MCPCapabilities, "sampling")
		}
	}
	return facts
}
