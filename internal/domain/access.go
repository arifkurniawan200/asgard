package domain

import "time"

type PolicyEffect string

const (
	EffectAllow PolicyEffect = "allow"
	EffectDeny  PolicyEffect = "deny"
)

type SubjectType string

const (
	SubjectGroup SubjectType = "group"
	SubjectUser  SubjectType = "user"
)

type DecisionOutcome string

const (
	DecisionAllow           DecisionOutcome = "allow"
	DecisionDeny            DecisionOutcome = "deny"
	DecisionUnauthenticated DecisionOutcome = "unauthenticated"
	DecisionStepUpRequired  DecisionOutcome = "step_up_required"
)

// TimeWindow constrains when a Policy is active using weekday names, HH:MM bounds, and an IANA timezone.
type TimeWindow struct {
	Days     []string `json:"days"`
	Start    string   `json:"start"`
	End      string   `json:"end"`
	Timezone string   `json:"timezone"`
}

// ProtectedApp represents an internal web application registered under a distinct hostname.
type ProtectedApp struct {
	ID          string    `json:"id"`
	Slug        string    `json:"slug"`
	Name        string    `json:"name"`
	Host        string    `json:"host"`
	Description string    `json:"description"`
	Category    string    `json:"category"`
	IconKey     string    `json:"icon_key"`
	BypassPaths []string  `json:"bypass_paths"`
	IsEnabled   bool      `json:"is_enabled"`
	CreatedAt   time.Time `json:"created_at"`
	UpdatedAt   time.Time `json:"updated_at"`
}

// Policy binds a User or Group subject to a ProtectedApp, path pattern, HTTP methods, and optional Phase 2 constraints.
type Policy struct {
	ID                      string       `json:"id"`
	Name                    string       `json:"name"`
	AppID                   *string      `json:"app_id,omitempty"`
	SubjectType             SubjectType  `json:"subject_type"`
	SubjectID               string       `json:"subject_id"`
	PathPattern             string       `json:"path_pattern"`
	Methods                 []string     `json:"methods"`
	Effect                  PolicyEffect `json:"effect"`
	Priority                int          `json:"priority"`
	IsEnabled               bool         `json:"is_enabled"`
	AllowedCIDRs            []string     `json:"allowed_cidrs,omitempty"`
	TimeWindow              *TimeWindow  `json:"time_window,omitempty"`
	ExpiresAt               *time.Time   `json:"expires_at,omitempty"`
	RequireRecentMFASeconds int          `json:"require_recent_mfa_seconds,omitempty"`
	CreatedAt               time.Time    `json:"created_at"`
	UpdatedAt               time.Time    `json:"updated_at"`
}

// HostPolicyBundle caches a ProtectedApp alongside its active applicable Policy rules.
type HostPolicyBundle struct {
	AppFound bool         `json:"app_found"`
	App      ProtectedApp `json:"app"`
	Policies []Policy     `json:"policies"`
}

// AccessDecision is the deterministic outcome of evaluating a request.
type AccessDecision struct {
	Outcome                  DecisionOutcome `json:"outcome"`
	Reason                   string          `json:"reason"`
	MatchedPolicyID          *string         `json:"matched_policy_id,omitempty"`
	Bypassed                 bool            `json:"bypassed"`
	RequiredMFAMaxAgeSeconds int             `json:"required_mfa_max_age_seconds,omitempty"`
}

// SimulationResult records the outcome of a non-mutating Policy Simulation.
type SimulationResult struct {
	UserID                   string          `json:"user_id"`
	Host                     string          `json:"host"`
	Path                     string          `json:"path"`
	Method                   string          `json:"method"`
	ClientIP                 string          `json:"client_ip,omitempty"`
	EvaluatedAt              string          `json:"evaluated_at,omitempty"`
	Decision                 DecisionOutcome `json:"decision"`
	Reason                   string          `json:"reason"`
	MatchedPolicyID          *string         `json:"matched_policy_id,omitempty"`
	MatchedPolicy            *Policy         `json:"matched_policy,omitempty"`
	RequiredMFAMaxAgeSeconds int             `json:"required_mfa_max_age_seconds,omitempty"`
}
