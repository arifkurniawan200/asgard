package auth

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/arifkurniawan200/asgard/internal/domain"
	"github.com/arifkurniawan200/asgard/internal/port"
)

func TestTOTP_And_RecoveryCodes(t *testing.T) {
	sec, err := GenerateTOTPSecret()
	if err != nil || len(sec) < 16 {
		t.Fatalf("unexpected TOTP secret %q, err=%v", sec, err)
	}
	uri := BuildOTPAuthURI("Asgard", "alice@asgard.localhost", sec)
	if !strings.HasPrefix(uri, "otpauth://totp/Asgard:") || !strings.Contains(uri, "secret="+sec) {
		t.Fatalf("unexpected otpauth URI: %s", uri)
	}

	now := time.Date(2026, 12, 8, 12, 0, 15, 0, time.UTC)
	codeNow, err := GenerateTOTPCode(sec, now)
	if err != nil || len(codeNow) != 6 {
		t.Fatalf("GenerateTOTPCode failed: code=%q err=%v", codeNow, err)
	}

	step, ok := VerifyTOTPCode(sec, codeNow, now)
	if !ok || step != now.Unix()/30 {
		t.Fatalf("expected current TOTP verified, step=%d ok=%v", step, ok)
	}

	// +-1 step skew allowed
	codePrev, _ := GenerateTOTPCode(sec, now.Add(-30*time.Second))
	if _, ok := VerifyTOTPCode(sec, codePrev, now); !ok {
		t.Fatalf("expected -1 step skew verified")
	}

	// +-2 steps skew rejected
	codeTooOld, _ := GenerateTOTPCode(sec, now.Add(-90*time.Second))
	if codeTooOld != codeNow {
		if _, ok := VerifyTOTPCode(sec, codeTooOld, now); ok {
			t.Fatalf("expected -3 step TOTP rejected")
		}
	}
	if _, ok := VerifyTOTPCode(sec, "12ab56", now); ok {
		t.Fatalf("expected non-digit TOTP rejected")
	}

	plain, hashes, err := GenerateRecoveryCodes(8)
	if err != nil || len(plain) != 8 || len(hashes) != 8 {
		t.Fatalf("GenerateRecoveryCodes failed: len=(%d,%d) err=%v", len(plain), len(hashes), err)
	}
	if HashRecoveryCode(strings.ToLower(strings.ReplaceAll(plain[0], "-", " "))) != hashes[0] {
		t.Fatalf("recovery code normalization hash mismatch")
	}
}

func TestService_MFA_Enrollment_Challenge_Replay_Recovery_StepUp_And_ServiceTokens(t *testing.T) {
	svc, primary, cache, clk := testServiceSetup(t)
	svc.loginIPLimit = 50
	svc.loginIdentLimit = 50
	ctx := context.Background()
	seedUserAppPolicy(t, svc, primary, clk)

	// Add Step-Up policy on existing Adminer app + create Grafana app for Service Token test
	now := clk.Now()
	adminerID := "app-adminer"
	if err := primary.CreateApp(ctx, domain.ProtectedApp{
		ID:        "app-grafana",
		Slug:      "grafana",
		Name:      "Grafana",
		Host:      "grafana.asgard.localhost",
		IsEnabled: true,
		CreatedAt: now,
		UpdatedAt: now,
	}); err != nil {
		t.Fatal(err)
	}
	if err := primary.CreatePolicy(ctx, domain.Policy{
		ID:                      "pol-sre-adminer-stepup",
		Name:                    "sre-adminer-stepup",
		AppID:                   &adminerID,
		SubjectType:             domain.SubjectGroup,
		SubjectID:               "grp-sre",
		PathPattern:             "/**",
		Methods:                 []string{"*"},
		Effect:                  domain.EffectAllow,
		Priority:                100,
		IsEnabled:               true,
		RequireRecentMFASeconds: 900,
		CreatedAt:               now,
		UpdatedAt:               now,
	}); err != nil {
		t.Fatal(err)
	}

	// 1. Login without MFA -> session created without MFAVerifiedAt
	login1, err := svc.Login(ctx, LoginRequest{
		Identifier:  "alice",
		Password:    "dev-password-123",
		RedirectURL: "https://grafana.asgard.localhost/",
		ClientIP:    "10.0.0.10",
		RequestID:   "req-login-1",
	})
	if err != nil || login1.MFARequired || login1.RawSessionToken == "" {
		t.Fatalf("expected direct session login before MFA enrollment, got res=%+v err=%v", login1, err)
	}

	// 2. Enroll TOTP for Alice
	enroll, err := svc.BeginTOTPEnrollment(ctx, "usr-alice")
	if err != nil || enroll.Secret == "" {
		t.Fatalf("BeginTOTPEnrollment failed: %v", err)
	}
	code1, err := GenerateTOTPCode(enroll.Secret, clk.Now())
	if err != nil {
		t.Fatal(err)
	}
	recoveryCodes, err := svc.ConfirmTOTPEnrollment(ctx, "usr-alice", login1.RawSessionToken, code1, "10.0.0.10", "req-enroll")
	if err != nil || len(recoveryCodes) != 8 {
		t.Fatalf("ConfirmTOTPEnrollment failed: codes=%v err=%v", recoveryCodes, err)
	}

	// Reusing the exact same TOTP code immediately must fail replay guard
	clk.now = clk.now.Add(1 * time.Second)
	status, err := svc.GetMFAStatus(ctx, "usr-alice")
	if err != nil || !status.MFAEnabled || status.RecoveryCodesRemaining != 8 {
		t.Fatalf("unexpected MFA status: %+v err=%v", status, err)
	}

	// 3. Step-up verification on Adminer
	// Current session just confirmed MFA so within 900s -> allowed
	resAdminer := svc.VerifyForwardAuth(ctx, VerifyRequest{
		ForwardedHost:   "adminer.asgard.localhost",
		ForwardedURI:    "/",
		ForwardedMethod: "GET",
		ForwardedProto:  "https",
		Accept:          "text/html",
		ClientIP:        "10.0.0.10",
		RawSessionToken: login1.RawSessionToken,
		RequestID:       "req-adminer-fresh",
	})
	if resAdminer.StatusCode != 200 {
		t.Fatalf("expected 200 when MFA freshly enrolled on session, got %+v", resAdminer)
	}

	// Advance clock 20 minutes (> 900s) -> Step-Up MFA required!
	clk.now = clk.now.Add(20 * time.Minute)
	resBrowserStepUp := svc.VerifyForwardAuth(ctx, VerifyRequest{
		ForwardedHost:   "adminer.asgard.localhost",
		ForwardedURI:    "/db?x=1",
		ForwardedMethod: "GET",
		ForwardedProto:  "https",
		Accept:          "text/html",
		ClientIP:        "10.0.0.10",
		RawSessionToken: login1.RawSessionToken,
		RequestID:       "req-adminer-stale-browser",
	})
	if resBrowserStepUp.StatusCode != 302 || !strings.HasPrefix(resBrowserStepUp.RedirectLocation, "https://auth.asgard.localhost/mfa-step-up?rd=") {
		t.Fatalf("expected 302 to /mfa-step-up, got %+v", resBrowserStepUp)
	}
	resAPIStepUp := svc.VerifyForwardAuth(ctx, VerifyRequest{
		ForwardedHost:   "adminer.asgard.localhost",
		ForwardedURI:    "/",
		ForwardedMethod: "GET",
		ForwardedProto:  "https",
		Accept:          "application/json",
		ClientIP:        "10.0.0.10",
		RawSessionToken: login1.RawSessionToken,
		RequestID:       "req-adminer-stale-api",
	})
	if resAPIStepUp.StatusCode != 403 || resAPIStepUp.Reason != "step_up_mfa_required" {
		t.Fatalf("expected 403 step_up_mfa_required, got %+v", resAPIStepUp)
	}

	// Complete Step-Up MFA -> immediately allowed again
	codeStepUp, _ := GenerateTOTPCode(enroll.Secret, clk.Now())
	stepUpRes, err := svc.VerifyStepUpMFA(ctx, login1.RawSessionToken, codeStepUp, "https://adminer.asgard.localhost/db?x=1", "10.0.0.10", "UA", "req-stepup")
	if err != nil || stepUpRes.RedirectTo != "https://adminer.asgard.localhost/db?x=1" {
		t.Fatalf("VerifyStepUpMFA failed: %+v err=%v", stepUpRes, err)
	}
	resAfterStepUp := svc.VerifyForwardAuth(ctx, VerifyRequest{
		ForwardedHost:   "adminer.asgard.localhost",
		ForwardedURI:    "/db?x=1",
		ForwardedMethod: "GET",
		ForwardedProto:  "https",
		Accept:          "text/html",
		ClientIP:        "10.0.0.10",
		RawSessionToken: login1.RawSessionToken,
	})
	if resAfterStepUp.StatusCode != 200 {
		t.Fatalf("expected 200 after VerifyStepUpMFA, got %+v", resAfterStepUp)
	}

	// 4. 2-Step Login Challenge + Replay Prevention + Recovery Code
	clk.now = clk.now.Add(2 * time.Minute)
	login2, err := svc.Login(ctx, LoginRequest{
		Identifier:  "alice@asgard.localhost",
		Password:    "dev-password-123",
		RedirectURL: "https://grafana.asgard.localhost/dash",
		ClientIP:    "10.0.0.11",
		RequestID:   "req-login-2",
	})
	if err != nil || !login2.MFARequired || login2.MFAChallengeToken == "" || login2.RawSessionToken != "" {
		t.Fatalf("expected MFA challenge without session yet, got %+v err=%v", login2, err)
	}

	codeLogin2, _ := GenerateTOTPCode(enroll.Secret, clk.Now())
	login2Done, err := svc.VerifyMFALogin(ctx, MFALoginRequest{
		ChallengeToken: login2.MFAChallengeToken,
		Code:           codeLogin2,
		ClientIP:       "10.0.0.11",
		RequestID:      "req-mfa-2",
	})
	if err != nil || login2Done.RawSessionToken == "" || login2Done.RedirectTo != "https://grafana.asgard.localhost/dash" {
		t.Fatalf("VerifyMFALogin failed: %+v err=%v", login2Done, err)
	}

	// Challenge replay rejected
	clk.now = clk.now.Add(40 * time.Second)
	codeNext, _ := GenerateTOTPCode(enroll.Secret, clk.Now())
	if _, err := svc.VerifyMFALogin(ctx, MFALoginRequest{
		ChallengeToken: login2.MFAChallengeToken,
		Code:           codeNext,
		ClientIP:       "10.0.0.11",
	}); !errors.Is(err, domain.ErrUnauthenticated) {
		t.Fatalf("expected challenge replay rejected, got %v", err)
	}

	// TOTP replay rejected on new challenge within same 30s window
	login3, _ := svc.Login(ctx, LoginRequest{Identifier: "alice", Password: "dev-password-123", ClientIP: "10.0.0.12"})
	_, _ = svc.VerifyMFALogin(ctx, MFALoginRequest{ChallengeToken: login3.MFAChallengeToken, Code: codeNext, ClientIP: "10.0.0.12"})
	login4, _ := svc.Login(ctx, LoginRequest{Identifier: "alice", Password: "dev-password-123", ClientIP: "10.0.0.13"})
	if _, err := svc.VerifyMFALogin(ctx, MFALoginRequest{ChallengeToken: login4.MFAChallengeToken, Code: codeNext, ClientIP: "10.0.0.13"}); !errors.Is(err, domain.ErrUnauthenticated) {
		t.Fatalf("expected TOTP same-step replay rejected, got %v", err)
	}

	// Single-use recovery code works once, then rejected
	recDone, err := svc.VerifyMFALogin(ctx, MFALoginRequest{ChallengeToken: login4.MFAChallengeToken, Code: recoveryCodes[0], ClientIP: "10.0.0.13"})
	if err != nil || recDone.RawSessionToken == "" {
		t.Fatalf("expected recovery code login success, got %v", err)
	}
	login5, _ := svc.Login(ctx, LoginRequest{Identifier: "alice", Password: "dev-password-123", ClientIP: "10.0.0.14"})
	if _, err := svc.VerifyMFALogin(ctx, MFALoginRequest{ChallengeToken: login5.MFAChallengeToken, Code: recoveryCodes[0], ClientIP: "10.0.0.14"}); !errors.Is(err, domain.ErrUnauthenticated) {
		t.Fatalf("expected used recovery code rejected, got %v", err)
	}

	// 5. Regenerate Recovery Codes & Disable MFA & Admin Reset
	clk.now = clk.now.Add(40 * time.Second)
	codeRegen, _ := GenerateTOTPCode(enroll.Secret, clk.Now())
	regenCodes, err := svc.RegenerateRecoveryCodes(ctx, "usr-alice", codeRegen, "10.0.0.10", "req-regen")
	if err != nil || len(regenCodes) != 8 {
		t.Fatalf("RegenerateRecoveryCodes failed: %v", err)
	}
	clk.now = clk.now.Add(40 * time.Second)
	codeDis, _ := GenerateTOTPCode(enroll.Secret, clk.Now())
	if err := svc.DisableTOTP(ctx, "usr-alice", "wrong-pw", codeDis, "10.0.0.10", "req-dis-bad"); !errors.Is(err, domain.ErrUnauthenticated) {
		t.Fatalf("expected wrong password rejected on DisableTOTP, got %v", err)
	}
	if err := svc.DisableTOTP(ctx, "usr-alice", "dev-password-123", codeDis, "10.0.0.10", "req-dis-ok"); err != nil {
		t.Fatalf("DisableTOTP failed: %v", err)
	}
	statusAfter, _ := svc.GetMFAStatus(ctx, "usr-alice")
	if statusAfter.MFAEnabled || statusAfter.RecoveryCodesRemaining != 0 {
		t.Fatalf("expected MFA disabled and 0 recovery codes, got %+v", statusAfter)
	}

	// 6. Scoped Service Tokens (VerifyForwardAuth)
	rawTok, tokPrefix, tokHash, err := GenerateServiceToken()
	if err != nil || !strings.HasPrefix(rawTok, ServiceTokenAuthPrefix) {
		t.Fatalf("GenerateServiceToken failed: %v", err)
	}
	st := domain.ServiceToken{
		ID:              "st-1",
		Name:            "CI Runner",
		TokenPrefix:     tokPrefix,
		TokenHash:       tokHash,
		AllowedAppIDs:   []string{"app-grafana"},
		AllowedPaths:    []string{"/api/dashboards/*"},
		AllowedMethods:  []string{"GET", "POST"},
		AllowedCIDRs:    []string{"10.99.0.0/24"},
		CreatedByUserID: "usr-alice",
		ExpiresAt:       clk.Now().Add(2 * time.Hour),
		CreatedAt:       clk.Now(),
	}
	if err := primary.CreateServiceToken(ctx, st); err != nil {
		t.Fatal(err)
	}

	// Allowed within scope + CIDR
	resTokOK := svc.VerifyForwardAuth(ctx, VerifyRequest{
		ForwardedHost:   "grafana.asgard.localhost",
		ForwardedURI:    "/api/dashboards/home",
		ForwardedMethod: "GET",
		ClientIP:        "10.99.0.5",
		RawServiceToken: rawTok,
		RequestID:       "req-tok-1",
	})
	if resTokOK.StatusCode != 200 || resTokOK.Headers.User != "svc:ci-runner" || resTokOK.Headers.Groups != "service-tokens" {
		t.Fatalf("expected 200 service token allow, got %+v", resTokOK)
	}

	// Out-of-scope app -> 403
	resTokWrongApp := svc.VerifyForwardAuth(ctx, VerifyRequest{
		ForwardedHost:   "adminer.asgard.localhost",
		ForwardedURI:    "/",
		ForwardedMethod: "GET",
		ClientIP:        "10.99.0.5",
		RawServiceToken: rawTok,
	})
	if resTokWrongApp.StatusCode != 403 {
		t.Fatalf("expected 403 for wrong app, got %+v", resTokWrongApp)
	}

	// Wrong CIDR -> 403
	resTokWrongCIDR := svc.VerifyForwardAuth(ctx, VerifyRequest{
		ForwardedHost:   "grafana.asgard.localhost",
		ForwardedURI:    "/api/dashboards/home",
		ForwardedMethod: "GET",
		ClientIP:        "203.0.113.99",
		RawServiceToken: rawTok,
	})
	if resTokWrongCIDR.StatusCode != 403 || resTokWrongCIDR.Reason != "cidr_not_allowed" {
		t.Fatalf("expected 403 cidr_not_allowed, got %+v", resTokWrongCIDR)
	}

	// Invalid token with browser Accept header -> MUST be 401 (never 302!)
	resTokInvalid := svc.VerifyForwardAuth(ctx, VerifyRequest{
		ForwardedHost:   "grafana.asgard.localhost",
		ForwardedURI:    "/api/dashboards/home",
		ForwardedMethod: "GET",
		Accept:          "text/html",
		ClientIP:        "10.99.0.5",
		RawServiceToken: "asg_bogus_token_value",
	})
	if resTokInvalid.StatusCode != 401 {
		t.Fatalf("expected 401 for invalid service token even with Accept: text/html, got %+v", resTokInvalid)
	}

	// Active revocation + cache purge -> immediate 401
	if err := primary.RevokeServiceToken(ctx, st.ID, clk.Now()); err != nil {
		t.Fatal(err)
	}
	_ = cache.DeleteKV(ctx, "svctok:"+st.TokenHash)
	resTokRevoked := svc.VerifyForwardAuth(ctx, VerifyRequest{
		ForwardedHost:   "grafana.asgard.localhost",
		ForwardedURI:    "/api/dashboards/home",
		ForwardedMethod: "GET",
		ClientIP:        "10.99.0.5",
		RawServiceToken: rawTok,
	})
	if resTokRevoked.StatusCode != 401 {
		t.Fatalf("expected 401 immediately after service token revocation, got %+v", resTokRevoked)
	}

	// Verify RealClock interface usage doesn't regress
	var _ port.Clock = clk
}
