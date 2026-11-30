// Copyright 2026 Agentrail. Licensed under the Apache License, Version 2.0.
package agentrail

type TrustOwner struct {
	ID     string `json:"id"`
	Method string `json:"method"`
}

type TrustRequestFacts struct {
	IP                 string   `json:"ip,omitempty"`
	UserAgent          string   `json:"userAgent,omitempty"`
	JA4                string   `json:"ja4,omitempty"`
	HeaderNames        []string `json:"headerNames,omitempty"`
	CLIStartedBy       string   `json:"cliStartedBy,omitempty"`
	CLIMachineID       string   `json:"cliMachineId,omitempty"`
	MCPProtocolVersion string   `json:"mcpProtocolVersion,omitempty"`
	MCPCapabilities    []string `json:"mcpCapabilities,omitempty"`
	MatchedWireHarness string   `json:"matchedWireHarness,omitempty"`
	DeclaredHarness    string   `json:"declaredHarness,omitempty"`
	WebBotAuthVerified *bool    `json:"webBotAuthVerified,omitempty"`
	VerifiedOperator   string   `json:"verifiedOperator,omitempty"`
}

type TrustBehaviour struct {
	ToolCallsCount        *int64   `json:"toolCallsCount,omitempty"`
	ToolThinkTimeMedianMs *float64 `json:"toolThinkTimeMedianMs,omitempty"`
	OTPTurnaroundMs       *float64 `json:"otpTurnaroundMs,omitempty"`
}

type TrustCheckpointInput struct {
	Surface        string             `json:"surface"`
	Checkpoint     string             `json:"checkpoint"`
	IdempotencyKey string             `json:"idempotencyKey,omitempty"`
	PrincipalID    string             `json:"principalId,omitempty"`
	PrincipalLabel string             `json:"principalLabel,omitempty"`
	AuthMethod     string             `json:"authMethod,omitempty"`
	Email          string             `json:"email,omitempty"`
	EmailVerified  *bool              `json:"emailVerified,omitempty"`
	Owner          *TrustOwner        `json:"owner,omitempty"`
	ActorToken     string             `json:"actorToken,omitempty"`
	SelfTestToken  string             `json:"selfTestToken,omitempty"`
	Request        *TrustRequestFacts `json:"request,omitempty"`
	Behaviour      *TrustBehaviour    `json:"behaviour,omitempty"`
}

type TrustReason struct {
	Signal  string `json:"signal"`
	Summary string `json:"summary"`
}

type TrustRule struct {
	RuleID            string `json:"ruleId"`
	RuleName          string `json:"ruleName"`
	Mode              string `json:"mode"`
	Rung              int    `json:"rung"`
	RecommendedAction string `json:"recommendedAction"`
}

type TrustCluster struct {
	PrimaryClusterID  *string `json:"primaryClusterId"`
	LinkedAccounts24h int64   `json:"linkedAccounts24h"`
}

type TrustOutcome struct {
	CheckpointID          string        `json:"checkpointId"`
	Mode                  string        `json:"mode"`
	Enforced              bool          `json:"enforced"`
	ActorClass            string        `json:"actorClass"`
	Accountability        string        `json:"accountability"`
	BehavioralDisposition string        `json:"behavioralDisposition"`
	Rung                  int           `json:"rung"`
	RiskLevel             string        `json:"riskLevel"`
	Confidence            string        `json:"confidence"`
	Verdict               string        `json:"recommendedAction"`
	Signals               []string      `json:"signals"`
	Reasons               []TrustReason `json:"reasons"`
	MatchedRule           *TrustRule    `json:"matchedRule"`
	ShadowRuleMatches     []TrustRule   `json:"shadowRuleMatches"`
	Cluster               TrustCluster  `json:"cluster"`
	PAgent                *float64      `json:"pAgent,omitempty"`
	EngineVersion         string        `json:"engineVersion"`
	Degraded              bool          `json:"-"`
}
