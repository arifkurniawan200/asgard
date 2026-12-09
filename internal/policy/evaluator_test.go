package policy

import (
	"testing"

	"github.com/arifkurniawan200/asgard/internal/domain"
)

func strPtr(s string) *string { return &s }

func TestEvaluate_DefaultDenyAndAppState(t *testing.T) {
	subj := Subject{UserID: "u1", GroupIDs: []string{"g-qa"}}

	t.Run("unregistered app denied", func(t *testing.T) {
		dec := Evaluate(subj, domain.HostPolicyBundle{AppFound: false}, "/", "GET")
		if dec.Outcome != domain.DecisionDeny || dec.Reason != "app_not_registered" {
			t.Fatalf("expected app_not_registered deny, got %+v", dec)
		}
	})

	t.Run("disabled app denied even with allow policy", func(t *testing.T) {
		bundle := domain.HostPolicyBundle{
			AppFound: true,
			App:      domain.ProtectedApp{ID: "app1", Host: "grafana.asgard.localhost", IsEnabled: false},
			Policies: []domain.Policy{
				{ID: "p1", AppID: strPtr("app1"), SubjectType: domain.SubjectGroup, SubjectID: "g-qa", PathPattern: "/**", Methods: []string{"*"}, Effect: domain.EffectAllow, Priority: 1, IsEnabled: true},
			},
		}
		dec := Evaluate(subj, bundle, "/dashboards", "GET")
		if dec.Outcome != domain.DecisionDeny || dec.Reason != "app_disabled" {
			t.Fatalf("expected app_disabled deny, got %+v", dec)
		}
	})

	t.Run("enabled app without matching policy defaults to deny", func(t *testing.T) {
		bundle := domain.HostPolicyBundle{
			AppFound: true,
			App:      domain.ProtectedApp{ID: "app1", Host: "adminer.asgard.localhost", IsEnabled: true},
		}
		dec := Evaluate(subj, bundle, "/", "GET")
		if dec.Outcome != domain.DecisionDeny || dec.Reason != "default_deny" {
			t.Fatalf("expected default_deny, got %+v", dec)
		}
	})
}

func TestEvaluate_ExplicitDenyWinsAndGranularMethods(t *testing.T) {
	appID := "app-grafana"
	bundle := domain.HostPolicyBundle{
		AppFound: true,
		App:      domain.ProtectedApp{ID: appID, Host: "grafana.asgard.localhost", IsEnabled: true},
		Policies: []domain.Policy{
			{
				ID:          "allow-qa-read",
				AppID:       &appID,
				SubjectType: domain.SubjectGroup,
				SubjectID:   "g-qa",
				PathPattern: "/api/**",
				Methods:     []string{"GET", "HEAD"},
				Effect:      domain.EffectAllow,
				Priority:    10,
				IsEnabled:   true,
			},
			{
				ID:          "allow-sre-all",
				AppID:       &appID,
				SubjectType: domain.SubjectGroup,
				SubjectID:   "g-sre",
				PathPattern: "/**",
				Methods:     []string{"*"},
				Effect:      domain.EffectAllow,
				Priority:    50,
				IsEnabled:   true,
			},
			{
				ID:          "deny-user-delete",
				AppID:       &appID,
				SubjectType: domain.SubjectUser,
				SubjectID:   "u-alice",
				PathPattern: "/api/admin/**",
				Methods:     []string{"DELETE"},
				Effect:      domain.EffectDeny,
				Priority:    200, // Lower precedence number = higher priority, yet explicit deny must still win!
				IsEnabled:   true,
			},
		},
	}

	qaSubj := Subject{UserID: "u-bob", GroupIDs: []string{"g-qa"}}
	if dec := Evaluate(qaSubj, bundle, "/api/dashboards?orgId=1", "GET"); dec.Outcome != domain.DecisionAllow {
		t.Fatalf("expected GET /api/dashboards allowed for qa, got %+v", dec)
	}
	if dec := Evaluate(qaSubj, bundle, "/api/dashboards", "POST"); dec.Outcome != domain.DecisionDeny {
		t.Fatalf("expected POST /api/dashboards denied for qa, got %+v", dec)
	}
	// Prefix boundary check: /apiv2 must NOT match /api/**
	if dec := Evaluate(qaSubj, bundle, "/apiv2/dashboards", "GET"); dec.Outcome != domain.DecisionDeny {
		t.Fatalf("expected /apiv2 not to match /api/**, got %+v", dec)
	}

	alice := Subject{UserID: "u-alice", GroupIDs: []string{"g-sre"}}
	if dec := Evaluate(alice, bundle, "/api/admin/users", "GET"); dec.Outcome != domain.DecisionAllow {
		t.Fatalf("expected GET allowed for alice in sre, got %+v", dec)
	}
	dec := Evaluate(alice, bundle, "/api/admin/users", "DELETE")
	if dec.Outcome != domain.DecisionDeny || dec.Reason != "explicit_deny" || dec.MatchedPolicyID == nil || *dec.MatchedPolicyID != "deny-user-delete" {
		t.Fatalf("expected explicit deny to override allow, got %+v", dec)
	}
}

func TestCleanPathAndTraversalPrevention(t *testing.T) {
	bundle := domain.HostPolicyBundle{
		AppFound: true,
		App: domain.ProtectedApp{
			ID:          "app1",
			Host:        "grafana.asgard.localhost",
			BypassPaths: []string{"/healthz"},
			IsEnabled:   true,
		},
		Policies: []domain.Policy{
			{
				ID:          "allow-health",
				AppID:       strPtr("app1"),
				SubjectType: domain.SubjectGroup,
				SubjectID:   "g-dev",
				PathPattern: "/public/*",
				Methods:     []string{"GET"},
				Effect:      domain.EffectAllow,
				Priority:    10,
				IsEnabled:   true,
			},
		},
	}

	subj := Subject{UserID: "u1", GroupIDs: []string{"g-dev"}}

	// Traversal out of bypass path MUST NOT bypass.
	if IsBypassed(bundle, "/healthz/../admin") {
		t.Fatalf("traversal /healthz/../admin must NOT bypass")
	}
	if IsBypassed(bundle, "/%68ealthz/%2e%2e/admin") {
		t.Fatalf("percent-encoded traversal must NOT bypass")
	}
	if !IsBypassed(bundle, "/healthz?check=1") {
		t.Fatalf("exact /healthz?check=1 should bypass")
	}

	// Traversal out of /public/* must NOT be allowed.
	if dec := Evaluate(subj, bundle, "/public/../admin", "GET"); dec.Outcome != domain.DecisionDeny {
		t.Fatalf("expected /public/../admin to resolve to /admin and deny, got %+v", dec)
	}
	if dec := Evaluate(subj, bundle, "/public/%2e%2e/admin", "GET"); dec.Outcome != domain.DecisionDeny {
		t.Fatalf("expected encoded traversal to deny, got %+v", dec)
	}
	// Malformed percent encoding must fail closed.
	if dec := Evaluate(subj, bundle, "/public/%zz", "GET"); dec.Outcome != domain.DecisionDeny || dec.Reason != "malformed_path" {
		t.Fatalf("expected malformed_path deny, got %+v", dec)
	}
	// Valid single-segment wildcard match.
	if dec := Evaluate(subj, bundle, "/public/logo.png", "GET"); dec.Outcome != domain.DecisionAllow {
		t.Fatalf("expected /public/logo.png allowed, got %+v", dec)
	}
	// Single * must not match multiple segments.
	if dec := Evaluate(subj, bundle, "/public/nested/logo.png", "GET"); dec.Outcome != domain.DecisionDeny {
		t.Fatalf("expected /public/* not to match nested segments, got %+v", dec)
	}
}

func TestSimulate_ReturnsMatchedPolicyDetails(t *testing.T) {
	appID := "app1"
	bundle := domain.HostPolicyBundle{
		AppFound: true,
		App:      domain.ProtectedApp{ID: appID, Host: "grafana.asgard.localhost", BypassPaths: []string{"/ping"}, IsEnabled: true},
		Policies: []domain.Policy{
			{ID: "pol-1", Name: "Allow Dev", AppID: &appID, SubjectType: domain.SubjectGroup, SubjectID: "g-dev", PathPattern: "/dashboards/**", Methods: []string{"GET"}, Effect: domain.EffectAllow, Priority: 10, IsEnabled: true},
		},
	}

	sim := Simulate(Subject{UserID: "u1", GroupIDs: []string{"g-dev"}}, bundle, "/dashboards/main", "GET")
	if sim.Decision != domain.DecisionAllow || sim.MatchedPolicy == nil || sim.MatchedPolicy.Name != "Allow Dev" {
		t.Fatalf("unexpected simulation result: %+v", sim)
	}

	bypassSim := Simulate(Subject{UserID: "u1"}, bundle, "/ping", "GET")
	if bypassSim.Decision != domain.DecisionAllow || bypassSim.Reason != "bypass_path" {
		t.Fatalf("unexpected bypass simulation result: %+v", bypassSim)
	}
}
