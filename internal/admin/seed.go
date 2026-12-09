package admin

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/arifkurniawan200/asgard/internal/domain"
)

// SeedDemoData idempotently creates demo groups, a non-admin QA user, Protected Apps
// (whoami, grafana, adminer, traefik), and baseline RBAC policies when ASGARD_SEED_DEMO=true.
func (s *Service) SeedDemoData(ctx context.Context, baseDomain string) error {
	baseDomain = strings.ToLower(strings.TrimSpace(baseDomain))
	if baseDomain == "" {
		baseDomain = "asgard.localhost"
	}

	actor := Actor{
		Email: "system@asgard.local",
		ReqID: "seed-demo",
	}

	// 1. Ensure demo groups exist.
	existingGroups, err := s.primary.ListGroups(ctx)
	if err != nil {
		return fmt.Errorf("seed list groups: %w", err)
	}
	groupByName := make(map[string]domain.Group, len(existingGroups))
	for _, g := range existingGroups {
		groupByName[g.Name] = g
	}
	ensureGroup := func(name, desc string) (domain.Group, error) {
		if g, ok := groupByName[name]; ok {
			return g, nil
		}
		g, err := s.CreateGroup(ctx, GroupInput{Name: name, Description: desc}, actor)
		if err != nil {
			return domain.Group{}, err
		}
		groupByName[name] = g
		return g, nil
	}

	adminsGrp, err := ensureGroup("admins", "Asgard platform administrators")
	if err != nil {
		return err
	}
	if _, err := ensureGroup("sre", "Site reliability & observability engineers"); err != nil {
		return err
	}
	qaGrp, err := ensureGroup("qa", "Quality assurance and staging testers")
	if err != nil {
		return err
	}

	// 2. Ensure demo non-admin QA user exists.
	qaEmail := "qa@" + baseDomain
	if _, err := s.primary.GetUserByEmailOrUsername(ctx, qaEmail); errors.Is(err, domain.ErrNotFound) {
		if _, err := s.CreateUser(ctx, CreateUserInput{
			Email:        qaEmail,
			Username:     "qauser",
			DisplayName:  "QA Demo User",
			Password:     "qa-demo-password",
			IsActive:     true,
			IsSuperadmin: false,
			GroupIDs:     []string{qaGrp.ID},
		}, actor); err != nil && !errors.Is(err, domain.ErrConflict) {
			return fmt.Errorf("seed create qa user: %w", err)
		}
	} else if err != nil {
		return fmt.Errorf("seed lookup qa user: %w", err)
	}

	// 3. Ensure Protected Apps exist.
	existingApps, err := s.primary.ListApps(ctx)
	if err != nil {
		return fmt.Errorf("seed list apps: %w", err)
	}
	appBySlug := make(map[string]domain.ProtectedApp, len(existingApps))
	for _, a := range existingApps {
		appBySlug[a.Slug] = a
	}
	ensureApp := func(in AppInput) (domain.ProtectedApp, error) {
		if a, ok := appBySlug[in.Slug]; ok {
			return a, nil
		}
		a, err := s.CreateApp(ctx, in, actor)
		if err != nil {
			return domain.ProtectedApp{}, err
		}
		appBySlug[in.Slug] = a
		return a, nil
	}

	whoamiApp, err := ensureApp(AppInput{
		Slug:        "whoami",
		Name:        "Whoami Header Inspector",
		Host:        "whoami." + baseDomain,
		Description: "Displays ForwardAuth Trusted Identity Headers injected by Asgard.",
		Category:    "Diagnostics",
		BypassPaths: []string{"/healthz"},
		IsEnabled:   true,
	})
	if err != nil {
		return err
	}

	grafanaApp, err := ensureApp(AppInput{
		Slug:        "grafana",
		Name:        "Grafana Observability",
		Host:        "grafana." + baseDomain,
		Description: "Metrics and dashboards with automatic Auth Proxy SSO login.",
		Category:    "Monitoring",
		BypassPaths: []string{"/api/health"},
		IsEnabled:   true,
	})
	if err != nil {
		return err
	}

	if _, err := ensureApp(AppInput{
		Slug:        "adminer",
		Name:        "Adminer DB Console",
		Host:        "adminer." + baseDomain,
		Description: "Restricted database administration console for admins.",
		Category:    "Database",
		IsEnabled:   true,
	}); err != nil {
		return err
	}

	if _, err := ensureApp(AppInput{
		Slug:        "traefik",
		Name:        "Traefik Dashboard",
		Host:        "traefik." + baseDomain,
		Description: "Edge router dashboard dogfooded behind Asgard ForwardAuth.",
		Category:    "Infrastructure",
		IsEnabled:   true,
	}); err != nil {
		return err
	}

	// 4. Ensure baseline RBAC policies exist.
	existingPolicies, err := s.primary.ListPolicies(ctx)
	if err != nil {
		return fmt.Errorf("seed list policies: %w", err)
	}
	policyByName := make(map[string]domain.Policy, len(existingPolicies))
	for _, p := range existingPolicies {
		policyByName[p.Name] = p
	}
	ensurePolicy := func(in PolicyInput) error {
		if _, ok := policyByName[in.Name]; ok {
			return nil
		}
		p, err := s.CreatePolicy(ctx, in, actor)
		if err != nil {
			return err
		}
		policyByName[p.Name] = p
		return nil
	}

	if err := ensurePolicy(PolicyInput{
		Name:        "admins-all-apps",
		AppID:       nil,
		SubjectType: domain.SubjectGroup,
		SubjectID:   adminsGrp.ID,
		PathPattern: "/**",
		Methods:     []string{"*"},
		Effect:      domain.EffectAllow,
		Priority:    10,
		IsEnabled:   true,
	}); err != nil {
		return err
	}

	if err := ensurePolicy(PolicyInput{
		Name:        "qa-whoami-read",
		AppID:       &whoamiApp.ID,
		SubjectType: domain.SubjectGroup,
		SubjectID:   qaGrp.ID,
		PathPattern: "/**",
		Methods:     []string{"GET", "HEAD"},
		Effect:      domain.EffectAllow,
		Priority:    20,
		IsEnabled:   true,
	}); err != nil {
		return err
	}

	if err := ensurePolicy(PolicyInput{
		Name:        "qa-whoami-deny-delete",
		AppID:       &whoamiApp.ID,
		SubjectType: domain.SubjectGroup,
		SubjectID:   qaGrp.ID,
		PathPattern: "/api/**",
		Methods:     []string{"DELETE"},
		Effect:      domain.EffectDeny,
		Priority:    5,
		IsEnabled:   true,
	}); err != nil {
		return err
	}

	if err := ensurePolicy(PolicyInput{
		Name:        "qa-grafana-read",
		AppID:       &grafanaApp.ID,
		SubjectType: domain.SubjectGroup,
		SubjectID:   qaGrp.ID,
		PathPattern: "/**",
		Methods:     []string{"GET", "HEAD"},
		Effect:      domain.EffectAllow,
		Priority:    20,
		IsEnabled:   true,
	}); err != nil {
		return err
	}

	_ = s.cache.InvalidateAllHostBundles(ctx)
	return nil
}
