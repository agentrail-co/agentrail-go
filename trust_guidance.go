// Copyright 2026 Agentrail. Licensed under the Apache License, Version 2.0.
package agentrail

// EffectiveTrustAction is the action the server should apply at this checkpoint.
func EffectiveTrustAction(outcome TrustOutcome) TrustRecommendedAction {
	if !outcome.Enforced || outcome.Degraded {
		return "allow"
	}
	return outcome.RecommendedAction
}

type TrustGuidanceOptions struct {
	ClaimURL    string `json:"claimUrl,omitempty"`
	MCPEndpoint string `json:"mcpEndpoint,omitempty"`
	DocsURL     string `json:"docsUrl,omitempty"`
}

type TrustGuidance struct {
	Status int               `json:"status"`
	Body   TrustGuidanceBody `json:"body"`
}

type TrustGuidanceBody struct {
	TrustGuidanceOptions
	Code    string `json:"code"`
	Action  string `json:"action"`
	Message string `json:"message"`
}

// FormatAgentTrustResponse returns nil when the checkpoint allows the request.
func FormatAgentTrustResponse(outcome TrustOutcome, options ...TrustGuidanceOptions) *TrustGuidance {
	var opts TrustGuidanceOptions
	if len(options) > 0 {
		opts = options[0]
	}
	body := TrustGuidanceBody{TrustGuidanceOptions: opts, Action: EffectiveTrustAction(outcome)}
	var status int
	switch body.Action {
	case "allow_sandbox":
		status, body.Code, body.Message = 200, "sandbox_access_granted", "Access granted in sandbox mode. Have a workspace owner confirm this account for full access."
	case "allow_with_owner_invite":
		status, body.Code, body.Message = 200, "owner_confirmation_requested", "Access granted while awaiting owner confirmation."
	case "require_owner_claim":
		status, body.Code, body.Message = 403, "owner_claim_required", "A human account owner must claim this agent before continuing."
	case "step_up":
		status, body.Code, body.Message = 403, "verification_required", "Additional account verification is required before completing this action."
	case "withhold_free_tier":
		status, body.Code, body.Message = 402, "free_tier_withheld", "Account created without complimentary credits. Add a payment method or verify ownership to unlock credits."
	case "block":
		status, body.Code, body.Message = 403, "access_blocked", "This request cannot be completed automatically."
	default:
		return nil
	}
	if opts.ClaimURL != "" {
		switch body.Action {
		case TrustActionAllowWithOwnerInvite:
			body.Message += " Share the claim URL with the account owner."
		case TrustActionRequireOwnerClaim:
			body.Message += " Open the claim URL to verify."
		}
	}
	return &TrustGuidance{Status: status, Body: body}
}

type AgentTrustResponseOptions = TrustGuidanceOptions
type AgentTrustGuidanceResponse = TrustGuidance
