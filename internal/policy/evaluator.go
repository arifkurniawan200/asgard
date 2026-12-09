package policy

import (
	"errors"
	"slices"
	"sort"
	"time"

	"github.com/arifkurniawan200/asgard/internal/domain"
)

var errMalformedPath = errors.New("malformed request path")

// Subject identifies the authenticated caller being authorized.
type Subject struct {
	UserID       string
	GroupIDs     []string
	IsSuperadmin bool
}

// IsBypassed reports whether rawPath matches an explicit BypassPath on an enabled ProtectedApp.
// Unregistered apps, disabled apps, and malformed paths never bypass authentication.
func IsBypassed(bundle domain.HostPolicyBundle, rawPath string) bool {
	if !bundle.AppFound || !bundle.App.IsEnabled {
		return false
	}
	cleaned, err := CleanPath(rawPath)
	if err != nil {
		return false
	}
	return MatchBypass(bundle.App.BypassPaths, cleaned)
}

// Evaluate computes a deterministic Default-Deny AccessDecision using the current UTC time.
func Evaluate(subj Subject, bundle domain.HostPolicyBundle, rawPath, method string) domain.AccessDecision {
	return EvaluateWithContext(subj, bundle, rawPath, method, EvalContext{Now: time.Now().UTC()})
}

// EvaluateWithContext computes a deterministic Default-Deny AccessDecision with Phase 2
// context-aware (CIDR, TimeWindow, JIT expiration) and Step-Up MFA enforcement.
func EvaluateWithContext(subj Subject, bundle domain.HostPolicyBundle, rawPath, method string, evalCtx EvalContext) domain.AccessDecision {
	if !bundle.AppFound {
		return domain.AccessDecision{
			Outcome: domain.DecisionDeny,
			Reason:  "app_not_registered",
		}
	}
	if !bundle.App.IsEnabled {
		return domain.AccessDecision{
			Outcome: domain.DecisionDeny,
			Reason:  "app_disabled",
		}
	}

	cleaned, err := CleanPath(rawPath)
	if err != nil {
		return domain.AccessDecision{
			Outcome: domain.DecisionDeny,
			Reason:  "malformed_path",
		}
	}

	now := evalCtx.Now
	if now.IsZero() {
		now = time.Now().UTC()
	} else {
		now = now.UTC()
	}

	var matched []domain.Policy
	var sawExpiredAllow bool
	var sawCIDRRejectedAllow bool
	var sawTimeWindowRejectedAllow bool

	for _, p := range bundle.Policies {
		if !p.IsEnabled {
			continue
		}
		if p.AppID != nil && *p.AppID != bundle.App.ID {
			continue
		}
		if !matchesSubject(subj, p) {
			continue
		}
		if !MatchPath(p.PathPattern, cleaned) {
			continue
		}
		if !MatchMethod(p.Methods, method) {
			continue
		}

		if p.ExpiresAt != nil && !now.Before(*p.ExpiresAt) {
			if p.Effect == domain.EffectAllow {
				sawExpiredAllow = true
			}
			continue
		}
		if len(p.AllowedCIDRs) > 0 && !MatchCIDRs(p.AllowedCIDRs, evalCtx.ClientIP) {
			if p.Effect == domain.EffectAllow {
				sawCIDRRejectedAllow = true
			}
			continue
		}
		if p.TimeWindow != nil && !MatchTimeWindow(*p.TimeWindow, now) {
			if p.Effect == domain.EffectAllow {
				sawTimeWindowRejectedAllow = true
			}
			continue
		}

		matched = append(matched, p)
	}

	sort.Slice(matched, func(i, j int) bool {
		if matched[i].Priority == matched[j].Priority {
			return matched[i].ID < matched[j].ID
		}
		return matched[i].Priority < matched[j].Priority
	})

	// Explicit deny always overrides any allow or step-up rule.
	for i := range matched {
		if matched[i].Effect == domain.EffectDeny {
			id := matched[i].ID
			return domain.AccessDecision{
				Outcome:         domain.DecisionDeny,
				Reason:          "explicit_deny",
				MatchedPolicyID: &id,
			}
		}
	}

	var stepUpCandidate *domain.Policy
	for i := range matched {
		if matched[i].Effect != domain.EffectAllow {
			continue
		}
		if matched[i].RequireRecentMFASeconds > 0 {
			if isMFAFresh(evalCtx.MFAVerifiedAt, now, matched[i].RequireRecentMFASeconds) {
				id := matched[i].ID
				return domain.AccessDecision{
					Outcome:         domain.DecisionAllow,
					Reason:          "policy_allow",
					MatchedPolicyID: &id,
				}
			}
			if stepUpCandidate == nil {
				cp := matched[i]
				stepUpCandidate = &cp
			}
			continue
		}

		id := matched[i].ID
		return domain.AccessDecision{
			Outcome:         domain.DecisionAllow,
			Reason:          "policy_allow",
			MatchedPolicyID: &id,
		}
	}

	if stepUpCandidate != nil {
		id := stepUpCandidate.ID
		return domain.AccessDecision{
			Outcome:                  domain.DecisionStepUpRequired,
			Reason:                   "step_up_mfa_required",
			MatchedPolicyID:          &id,
			RequiredMFAMaxAgeSeconds: stepUpCandidate.RequireRecentMFASeconds,
		}
	}

	switch {
	case sawCIDRRejectedAllow:
		return domain.AccessDecision{Outcome: domain.DecisionDeny, Reason: "cidr_not_allowed"}
	case sawTimeWindowRejectedAllow:
		return domain.AccessDecision{Outcome: domain.DecisionDeny, Reason: "outside_time_window"}
	case sawExpiredAllow:
		return domain.AccessDecision{Outcome: domain.DecisionDeny, Reason: "policy_expired"}
	default:
		return domain.AccessDecision{Outcome: domain.DecisionDeny, Reason: "default_deny"}
	}
}

func isMFAFresh(verifiedAt *time.Time, now time.Time, maxAgeSeconds int) bool {
	if verifiedAt == nil || maxAgeSeconds <= 0 {
		return false
	}
	v := verifiedAt.UTC()
	if v.After(now) {
		return false
	}
	return now.Sub(v) <= time.Duration(maxAgeSeconds)*time.Second
}

// Simulate runs Evaluate without mutating state using current time.
func Simulate(subj Subject, bundle domain.HostPolicyBundle, rawPath, method string) domain.SimulationResult {
	return SimulateWithContext(subj, bundle, rawPath, method, EvalContext{Now: time.Now().UTC()})
}

// SimulateWithContext runs EvaluateWithContext without mutating state and includes matched Policy details.
func SimulateWithContext(subj Subject, bundle domain.HostPolicyBundle, rawPath, method string, evalCtx EvalContext) domain.SimulationResult {
	now := evalCtx.Now
	if now.IsZero() {
		now = time.Now().UTC()
	}
	evalCtx.Now = now

	cleaned, err := CleanPath(rawPath)
	displayPath := cleaned
	if err != nil {
		displayPath = rawPath
	}

	if IsBypassed(bundle, rawPath) {
		return domain.SimulationResult{
			UserID:      subj.UserID,
			Host:        bundle.App.Host,
			Path:        displayPath,
			Method:      method,
			ClientIP:    evalCtx.ClientIP,
			EvaluatedAt: now.UTC().Format(time.RFC3339),
			Decision:    domain.DecisionAllow,
			Reason:      "bypass_path",
		}
	}

	dec := EvaluateWithContext(subj, bundle, rawPath, method, evalCtx)
	res := domain.SimulationResult{
		UserID:                   subj.UserID,
		Host:                     bundle.App.Host,
		Path:                     displayPath,
		Method:                   method,
		ClientIP:                 evalCtx.ClientIP,
		EvaluatedAt:              now.UTC().Format(time.RFC3339),
		Decision:                 dec.Outcome,
		Reason:                   dec.Reason,
		MatchedPolicyID:          dec.MatchedPolicyID,
		RequiredMFAMaxAgeSeconds: dec.RequiredMFAMaxAgeSeconds,
	}
	if dec.MatchedPolicyID != nil {
		for i := range bundle.Policies {
			if bundle.Policies[i].ID == *dec.MatchedPolicyID {
				cp := bundle.Policies[i]
				res.MatchedPolicy = &cp
				break
			}
		}
	}
	return res
}

func matchesSubject(subj Subject, p domain.Policy) bool {
	switch p.SubjectType {
	case domain.SubjectUser:
		return subj.UserID != "" && p.SubjectID == subj.UserID
	case domain.SubjectGroup:
		return slices.Contains(subj.GroupIDs, p.SubjectID)
	default:
		return false
	}
}
