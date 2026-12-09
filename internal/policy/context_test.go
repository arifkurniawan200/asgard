package policy

import (
	"testing"
	"time"

	"github.com/arifkurniawan200/asgard/internal/domain"
)

func TestValidateAndMatchCIDRs(t *testing.T) {
	if err := ValidateCIDRs([]string{"10.0.0.0/8", "192.168.1.5/32", "2001:db8::/32"}); err != nil {
		t.Fatalf("expected valid CIDRs, got: %v", err)
	}
	if err := ValidateCIDRs([]string{"not-a-cidr"}); err == nil {
		t.Fatalf("expected invalid CIDR error")
	}

	cidrs := []string{"10.20.0.0/16", "2001:db8:abcd::/48"}
	if !MatchCIDRs(cidrs, "10.20.5.9") {
		t.Fatalf("expected IPv4 inside CIDR")
	}
	if !MatchCIDRs(cidrs, "10.20.5.9:51234") {
		t.Fatalf("expected IPv4:port inside CIDR")
	}
	if !MatchCIDRs(cidrs, "::ffff:10.20.5.9") {
		t.Fatalf("expected IPv4-mapped IPv6 inside IPv4 CIDR")
	}
	if !MatchCIDRs(cidrs, "2001:db8:abcd:0001::1") {
		t.Fatalf("expected IPv6 inside CIDR")
	}
	if MatchCIDRs(cidrs, "172.16.0.1") {
		t.Fatalf("expected out-of-range IP rejected")
	}
	if MatchCIDRs(cidrs, "") || MatchCIDRs(cidrs, "unknown") {
		t.Fatalf("expected empty/invalid IP to fail closed")
	}
}

func TestValidateAndMatchTimeWindow(t *testing.T) {
	if err := ValidateTimeWindow(&domain.TimeWindow{
		Days: []string{"Mon", "Tue"}, Start: "09:00", End: "17:00", Timezone: "Asia/Jakarta",
	}); err != nil {
		t.Fatalf("expected valid time window, got: %v", err)
	}
	if err := ValidateTimeWindow(&domain.TimeWindow{
		Days: []string{"Funday"}, Start: "09:00", End: "17:00", Timezone: "UTC",
	}); err == nil {
		t.Fatalf("expected invalid weekday error")
	}
	if err := ValidateTimeWindow(&domain.TimeWindow{
		Days: []string{"Mon"}, Start: "09:00", End: "09:00", Timezone: "UTC",
	}); err == nil {
		t.Fatalf("expected equal start/end rejected")
	}
	if err := ValidateTimeWindow(&domain.TimeWindow{
		Days: []string{"Mon"}, Start: "09:00", End: "17:00", Timezone: "Mars/Olympus",
	}); err == nil {
		t.Fatalf("expected invalid timezone rejected")
	}

	// Normal weekday window in Asia/Jakarta (UTC+7):
	// Monday 2026-12-07 03:00 UTC == 10:00 WIB (inside 09:00-17:00)
	// Monday 2026-12-07 10:00 UTC == 17:00 WIB (end boundary exclusive -> outside)
	tw := domain.TimeWindow{
		Days:     []string{"Mon", "Tue", "Wed", "Thu", "Fri"},
		Start:    "09:00",
		End:      "17:00",
		Timezone: "Asia/Jakarta",
	}
	inWork := time.Date(2026, 12, 7, 3, 0, 0, 0, time.UTC)
	atEnd := time.Date(2026, 12, 7, 10, 0, 0, 0, time.UTC)
	sundayWorkHour := time.Date(2026, 12, 6, 3, 0, 0, 0, time.UTC)

	if !MatchTimeWindow(tw, inWork) {
		t.Fatalf("expected Monday 10:00 WIB to match window")
	}
	if MatchTimeWindow(tw, atEnd) {
		t.Fatalf("expected exclusive end boundary 17:00 WIB to fail")
	}
	if MatchTimeWindow(tw, sundayWorkHour) {
		t.Fatalf("expected Sunday to fail Mon-Fri window")
	}

	// Overnight maintenance window: Fri 22:00 UTC -> Sat 06:00 UTC
	overnight := domain.TimeWindow{
		Days:     []string{"Fri"},
		Start:    "22:00",
		End:      "06:00",
		Timezone: "UTC",
	}
	friLate := time.Date(2026, 12, 4, 23, 30, 0, 0, time.UTC)  // Friday 23:30 UTC
	satEarly := time.Date(2026, 12, 5, 2, 15, 0, 0, time.UTC) // Saturday 02:15 UTC (continuation of Friday night)
	satNoon := time.Date(2026, 12, 5, 12, 0, 0, 0, time.UTC)  // Saturday 12:00 UTC (outside)
	if !MatchTimeWindow(overnight, friLate) {
		t.Fatalf("expected Fri 23:30 UTC to match Fri overnight window")
	}
	if !MatchTimeWindow(overnight, satEarly) {
		t.Fatalf("expected Sat 02:15 UTC to match Fri 22:00-06:00 overnight window")
	}
	if MatchTimeWindow(overnight, satNoon) {
		t.Fatalf("expected Sat 12:00 UTC not to match Fri overnight window")
	}
}

func TestEvaluateWithContext_JIT_CIDR_TimeWindow_And_StepUp(t *testing.T) {
	appID := "app-adminer"
	now := time.Date(2026, 12, 7, 10, 0, 0, 0, time.UTC) // Monday 10:00 UTC
	futureExp := now.Add(24 * time.Hour)
	pastExp := now.Add(-1 * time.Minute)
	freshMFA := now.Add(-5 * time.Minute)
	staleMFA := now.Add(-20 * time.Minute)

	subj := Subject{UserID: "u-1", GroupIDs: []string{"g-dba"}}
	bundle := domain.HostPolicyBundle{
		AppFound: true,
		App: domain.ProtectedApp{
			ID:        appID,
			Host:      "adminer.asgard.localhost",
			IsEnabled: true,
		},
		Policies: []domain.Policy{
			{
				ID:                      "pol-jit",
				Name:                    "dba-jit-stepup",
				AppID:                   &appID,
				SubjectType:             domain.SubjectGroup,
				SubjectID:               "g-dba",
				PathPattern:             "/**",
				Methods:                 []string{"*"},
				Effect:                  domain.EffectAllow,
				Priority:                100,
				IsEnabled:               true,
				AllowedCIDRs:            []string{"10.8.0.0/24"},
				TimeWindow:              &domain.TimeWindow{Days: []string{"Mon"}, Start: "09:00", End: "17:00", Timezone: "UTC"},
				ExpiresAt:               &futureExp,
				RequireRecentMFASeconds: 900, // 15m
			},
		},
	}

	// 1. Wrong IP -> cidr_not_allowed
	dec := EvaluateWithContext(subj, bundle, "/", "GET", EvalContext{
		ClientIP:      "203.0.113.10",
		Now:           now,
		MFAVerifiedAt: &freshMFA,
	})
	if dec.Outcome != domain.DecisionDeny || dec.Reason != "cidr_not_allowed" {
		t.Fatalf("expected cidr_not_allowed, got %+v", dec)
	}

	// 2. Right IP, outside time window -> outside_time_window
	dec = EvaluateWithContext(subj, bundle, "/", "GET", EvalContext{
		ClientIP:      "10.8.0.42",
		Now:           time.Date(2026, 12, 7, 20, 0, 0, 0, time.UTC),
		MFAVerifiedAt: &freshMFA,
	})
	if dec.Outcome != domain.DecisionDeny || dec.Reason != "outside_time_window" {
		t.Fatalf("expected outside_time_window, got %+v", dec)
	}

	// 3. Stale MFA (or no MFA) -> DecisionStepUpRequired
	dec = EvaluateWithContext(subj, bundle, "/", "GET", EvalContext{
		ClientIP:      "10.8.0.42",
		Now:           now,
		MFAVerifiedAt: &staleMFA,
	})
	if dec.Outcome != domain.DecisionStepUpRequired || dec.Reason != "step_up_mfa_required" || dec.RequiredMFAMaxAgeSeconds != 900 {
		t.Fatalf("expected step_up_required(900), got %+v", dec)
	}

	// 4. Fresh MFA + valid IP + valid window + valid JIT -> DecisionAllow
	dec = EvaluateWithContext(subj, bundle, "/", "GET", EvalContext{
		ClientIP:      "10.8.0.42",
		Now:           now,
		MFAVerifiedAt: &freshMFA,
	})
	if dec.Outcome != domain.DecisionAllow || dec.Reason != "policy_allow" {
		t.Fatalf("expected allow, got %+v", dec)
	}

	// 5. Explicit deny overrides Step-Up allow
	bundleWithDeny := bundle
	bundleWithDeny.Policies = append(bundleWithDeny.Policies, domain.Policy{
		ID:          "pol-deny-drop",
		Name:        "deny-delete",
		AppID:       &appID,
		SubjectType: domain.SubjectGroup,
		SubjectID:   "g-dba",
		PathPattern: "/drop/**",
		Methods:     []string{"DELETE"},
		Effect:      domain.EffectDeny,
		Priority:    200,
		IsEnabled:   true,
	})
	dec = EvaluateWithContext(subj, bundleWithDeny, "/drop/db", "DELETE", EvalContext{
		ClientIP:      "10.8.0.42",
		Now:           now,
		MFAVerifiedAt: nil,
	})
	if dec.Outcome != domain.DecisionDeny || dec.Reason != "explicit_deny" {
		t.Fatalf("expected explicit_deny overriding step-up, got %+v", dec)
	}

	// 6. Expired JIT grant -> policy_expired
	bundle.Policies[0].ExpiresAt = &pastExp
	dec = EvaluateWithContext(subj, bundle, "/", "GET", EvalContext{
		ClientIP:      "10.8.0.42",
		Now:           now,
		MFAVerifiedAt: &freshMFA,
	})
	if dec.Outcome != domain.DecisionDeny || dec.Reason != "policy_expired" {
		t.Fatalf("expected policy_expired, got %+v", dec)
	}
}
