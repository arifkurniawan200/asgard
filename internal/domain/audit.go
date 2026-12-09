package domain

import "time"

type ExportFormat string

const (
	ExportCSV   ExportFormat = "csv"
	ExportJSONL ExportFormat = "jsonl"
)

type AuditDecision string

const (
	AuditAllow AuditDecision = "allow"
	AuditDeny  AuditDecision = "deny"
	AuditInfo  AuditDecision = "info"
)

// AuditEvent is an immutable chronological record of auth actions and access decisions.
type AuditEvent struct {
	ID              string        `json:"id"`
	EventType       string        `json:"event_type"`
	ActorUserID     *string       `json:"actor_user_id,omitempty"`
	ActorEmail      string        `json:"actor_email"`
	ClientIP        string        `json:"client_ip"`
	UserAgent       string        `json:"user_agent"`
	TargetHost      string        `json:"target_host"`
	TargetPath      string        `json:"target_path"`
	HTTPMethod      string        `json:"http_method"`
	Decision        AuditDecision `json:"decision"`
	Reason          string        `json:"reason"`
	MatchedPolicyID *string       `json:"matched_policy_id,omitempty"`
	RequestID       string        `json:"request_id"`
	LatencyMS       int           `json:"latency_ms"`
	CreatedAt       time.Time     `json:"created_at"`
}

// AuditFilter narrows AuditEvent queries and exports.
type AuditFilter struct {
	ActorUserID *string        `json:"actor_user_id,omitempty"`
	TargetHost  string         `json:"target_host,omitempty"`
	Decision    *AuditDecision `json:"decision,omitempty"`
	EventType   string         `json:"event_type,omitempty"`
	From        *time.Time     `json:"from,omitempty"`
	To          *time.Time     `json:"to,omitempty"`
	Limit       int            `json:"limit"`
	Offset      int            `json:"offset"`
}
