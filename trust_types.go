// Copyright 2026 Agentrail. Licensed under the Apache License, Version 2.0.
package agentrail

import (
	"net/http"
	"time"
)

type TrustOwner struct {
	ID     string `json:"id"`
	Method string `json:"method"`
}

type TrustRequestFacts struct {
	EdgeAttestation    string   `json:"edgeAttestation,omitempty"`
	Authority          string   `json:"authority,omitempty"`
	SignatureAgent     string   `json:"signatureAgent,omitempty"`
	SignatureInput     string   `json:"signatureInput,omitempty"`
	Signature          string   `json:"signature,omitempty"`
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
	TrustedProxyHeaders *bool                `json:"-"`
	IncomingRequest     *http.Request        `json:"-"`
	EgressHash          string               `json:"egressHash,omitempty"`
	SessionHash         string               `json:"sessionHash,omitempty"`
	Provenance          *TrustProvenance     `json:"provenance,omitempty"`
	TargetResource      *TrustTargetResource `json:"targetResource,omitempty"`
	PaymentFingerprint  string               `json:"paymentFingerprint,omitempty"`
	PhoneHash           string               `json:"phoneHash,omitempty"`
	OAuthSubject        *TrustOAuthSubject   `json:"oauthSubject,omitempty"`
	CredentialKind      string               `json:"credentialKind,omitempty"`
	Account             *TrustAccount        `json:"account,omitempty"`
	Surface             TrustSurface         `json:"surface"`
	Checkpoint          TrustCheckpointKind  `json:"checkpoint"`
	IdempotencyKey      string               `json:"idempotencyKey,omitempty"`
	PrincipalID         string               `json:"principalId,omitempty"`
	PrincipalLabel      string               `json:"principalLabel,omitempty"`
	AuthMethod          TrustAuthMethod      `json:"authMethod,omitempty"`
	Email               string               `json:"email,omitempty"`
	EmailVerified       *bool                `json:"emailVerified,omitempty"`
	Owner               *TrustOwner          `json:"owner,omitempty"`
	ActorToken          string               `json:"actorToken,omitempty"`
	SelfTestToken       string               `json:"selfTestToken,omitempty"`
	Request             *TrustRequestFacts   `json:"request,omitempty"`
	Behaviour           *TrustBehaviour      `json:"behaviour,omitempty"`
}

type TrustReason struct {
	Signal  string `json:"signal"`
	Summary string `json:"summary"`
}

type TrustRule struct {
	RuleID            string                 `json:"ruleId"`
	RuleName          string                 `json:"ruleName"`
	Mode              TrustMode              `json:"mode"`
	Rung              int                    `json:"rung"`
	RecommendedAction TrustRecommendedAction `json:"recommendedAction"`
}

type TrustCluster struct {
	PrimaryClusterID  *string `json:"primaryClusterId"`
	LinkedAccounts24h int64   `json:"linkedAccounts24h"`
}

type TrustOutcome struct {
	CheckpointID          string                 `json:"checkpointId"`
	Mode                  TrustMode              `json:"mode"`
	Enforced              bool                   `json:"enforced"`
	ActorClass            string                 `json:"actorClass"`
	Accountability        string                 `json:"accountability"`
	BehavioralDisposition string                 `json:"behavioralDisposition"`
	Rung                  int                    `json:"rung"`
	RiskLevel             string                 `json:"riskLevel"`
	Confidence            string                 `json:"confidence"`
	RecommendedAction     TrustRecommendedAction `json:"recommendedAction"`
	Signals               []string               `json:"signals"`
	Reasons               []TrustReason          `json:"reasons"`
	MatchedRule           *TrustRule             `json:"matchedRule"`
	ShadowRuleMatches     []TrustRule            `json:"shadowRuleMatches"`
	Cluster               TrustCluster           `json:"cluster"`
	PAgent                *float64               `json:"pAgent,omitempty"`
	EngineVersion         string                 `json:"engineVersion"`
	Degraded              bool                   `json:"-"`
}

type TrustSurface = string

const (
	TrustSurfaceBrowser   TrustSurface = "browser"
	TrustSurfaceEdge      TrustSurface = "edge"
	TrustSurfaceAPI       TrustSurface = "api"
	TrustSurfaceMCP       TrustSurface = "mcp"
	TrustSurfaceCLI       TrustSurface = "cli"
	TrustSurfaceConnector TrustSurface = "connector"
)

type TrustCheckpointKind = string

const (
	TrustCheckpointSignup                TrustCheckpointKind = "signup"
	TrustCheckpointFreeTierClaimed       TrustCheckpointKind = "free_tier_claimed"
	TrustCheckpointAPIKeyCreated         TrustCheckpointKind = "api_key_created"
	TrustCheckpointMCPConnected          TrustCheckpointKind = "mcp_connected"
	TrustCheckpointOwnerClaimed          TrustCheckpointKind = "owner_claimed"
	TrustCheckpointCredentialCreated     TrustCheckpointKind = "credential_created"
	TrustCheckpointOAuthClientRegistered TrustCheckpointKind = "oauth_client_registered"
	TrustCheckpointAccountJoined         TrustCheckpointKind = "account_joined"
	TrustCheckpointQuotaGrant            TrustCheckpointKind = "quota_grant"
)

type TrustAccountKind = string

const (
	TrustAccountUser TrustAccountKind = "user"
	TrustAccountOrg  TrustAccountKind = "org"
)

type TrustAuthMethod = string

const (
	TrustAuthEmailPassword TrustAuthMethod = "email_password"
	TrustAuthMagicLink     TrustAuthMethod = "magic_link"
	TrustAuthOAuthGoogle   TrustAuthMethod = "oauth_google"
	TrustAuthOAuthGitHub   TrustAuthMethod = "oauth_github"
	TrustAuthOAuthSSO      TrustAuthMethod = "oauth_sso"
	TrustAuthAPIKey        TrustAuthMethod = "api_key"
	TrustAuthMCPOAuth      TrustAuthMethod = "mcp_oauth"
	TrustAuthCLIDeviceCode TrustAuthMethod = "cli_device_code"
	TrustAuthUnknown       TrustAuthMethod = "unknown"
)

type TrustMode = string

const (
	TrustModeShadow TrustMode = "shadow"
	TrustModeActive TrustMode = "active"
)

type TrustRecommendedAction = string

const (
	TrustActionAllow                TrustRecommendedAction = "allow"
	TrustActionAllowSandbox         TrustRecommendedAction = "allow_sandbox"
	TrustActionAllowWithOwnerInvite TrustRecommendedAction = "allow_with_owner_invite"
	TrustActionRequireOwnerClaim    TrustRecommendedAction = "require_owner_claim"
	TrustActionStepUp               TrustRecommendedAction = "step_up"
	TrustActionWithholdFreeTier     TrustRecommendedAction = "withhold_free_tier"
	TrustActionBlock                TrustRecommendedAction = "block"
)

type TrustCheckpointOutcome = TrustOutcome
type TrustRequestMetadata = TrustRequestFacts
type TrustBehaviourMetadata = TrustBehaviour

type TrustAccount struct {
	ID   string           `json:"id"`
	Kind TrustAccountKind `json:"kind"`
}

type TrustOAuthSubject struct {
	Provider string `json:"provider"`
	ID       string `json:"id"`
}

type TrustTargetResource struct {
	Kind  string `json:"kind"`
	Value string `json:"value"`
}

type TrustProvenance struct {
	IP            string `json:"ip,omitempty"`
	JA4           string `json:"ja4,omitempty"`
	WebBotAuth    string `json:"webBotAuth,omitempty"`
	EmailVerified string `json:"emailVerified,omitempty"`
	Owner         string `json:"owner,omitempty"`
}

type TrustGrant struct {
	AccountHash        string           `json:"accountHash"`
	AccountKind        TrustAccountKind `json:"accountKind"`
	State              string           `json:"state"`
	Version            int64            `json:"version"`
	EffectiveTier      *string          `json:"effectiveTier"`
	Reason             *string          `json:"reason"`
	EvidenceClusterIDs []string         `json:"evidenceClusterIds"`
	LastCheckpointID   *string          `json:"lastCheckpointId"`
	CreatedAt          time.Time        `json:"createdAt"`
	UpdatedAt          time.Time        `json:"updatedAt"`
}

type TrustGrantOutcome struct {
	Degraded  bool
	Grant     *TrustGrant
	FromCache bool
}

type TrustGrantRevokedWebhook struct {
	Type          string           `json:"type"`
	WorkspaceID   string           `json:"workspaceId"`
	AccountHash   string           `json:"accountHash"`
	AccountKind   TrustAccountKind `json:"accountKind"`
	PreviousState string           `json:"previousState"`
	Version       int64            `json:"version"`
	Reason        *string          `json:"reason"`
	CheckpointID  *string          `json:"checkpointId"`
	OccurredAt    time.Time        `json:"occurredAt"`
}
