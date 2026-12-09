package policy

import (
	"errors"
	"slices"
	"sort"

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

// Evaluate computes a deterministic Default-Deny AccessDecision where explicit deny always wins.
func Evaluate(subj Subject, bundle domain.HostPolicyBundle, rawPath, method string) domain.AccessDecision {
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

	var matched []domain.Policy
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
		matched = append(matched, p)
	}

	sort.Slice(matched, func(i, j int) bool {
		if matched[i].Priority == matched[j].Priority {
			return matched[i].ID < matched[j].ID
		}
		return matched[i].Priority < matched[j].Priority
	})

	// Explicit deny always overrides any allow rule.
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

	for i := range matched {
		if matched[i].Effect == domain.EffectAllow {
			id := matched[i].ID
			return domain.AccessDecision{
				Outcome:         domain.DecisionAllow,
				Reason:          "policy_allow",
				MatchedPolicyID: &id,
			}
		}
	}

	return domain.AccessDecision{
		Outcome: domain.DecisionDeny,
		Reason:  "default_deny",
	}
}

// Simulate runs Evaluate without mutating state and includes the matched Policy details.
func Simulate(subj Subject, bundle domain.HostPolicyBundle, rawPath, method string) domain.SimulationResult {
	cleaned, err := CleanPath(rawPath)
	displayPath := cleaned
	if err != nil {
		displayPath = rawPath
	}

	if IsBypassed(bundle, rawPath) {
		return domain.SimulationResult{
			UserID:   subj.UserID,
			Host:     bundle.App.Host,
			Path:     displayPath,
			Method:   method,
			Decision: domain.DecisionAllow,
			Reason:   "bypass_path",
		}
	}

	dec := Evaluate(subj, bundle, rawPath, method)
	res := domain.SimulationResult{
		UserID:          subj.UserID,
		Host:            bundle.App.Host,
		Path:            displayPath,
		Method:          method,
		Decision:        dec.Outcome,
		Reason:          dec.Reason,
		MatchedPolicyID: dec.MatchedPolicyID,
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
