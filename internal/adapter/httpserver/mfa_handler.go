package httpserver

import (
	"encoding/json"
	"errors"
	"net/http"

	"github.com/arifkurniawan200/asgard/internal/auth"
	"github.com/arifkurniawan200/asgard/internal/domain"
)

type mfaVerifyLoginPayload struct {
	ChallengeToken string `json:"challenge_token"`
	Code           string `json:"code"`
}

type mfaStepUpPayload struct {
	Code        string `json:"code"`
	RedirectURL string `json:"redirect_url"`
}

type mfaCodePayload struct {
	Code string `json:"code"`
}

type mfaDisablePayload struct {
	CurrentPassword string `json:"current_password"`
	Code            string `json:"code"`
}

func handleMFAVerifyLogin(deps PublicDeps) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if deps.AuthService == nil {
			writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "service_unavailable"})
			return
		}
		var body mfaVerifyLoginPayload
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16*1024)).Decode(&body); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid_json"})
			return
		}

		res, err := deps.AuthService.VerifyMFALogin(r.Context(), auth.MFALoginRequest{
			ChallengeToken: body.ChallengeToken,
			Code:           body.Code,
			ClientIP:       extractClientIP(r),
			UserAgent:      r.Header.Get("User-Agent"),
			RequestID:      RequestIDFromContext(r.Context()),
		})
		if err != nil {
			switch {
			case errors.Is(err, domain.ErrRateLimited):
				writeJSON(w, http.StatusTooManyRequests, map[string]string{
					"error":   "rate_limited",
					"message": "too many verification attempts, please try again later",
				})
			case errors.Is(err, domain.ErrInvalidInput):
				writeJSON(w, http.StatusBadRequest, map[string]string{
					"error":   "invalid_input",
					"message": "challenge_token and verification code are required",
				})
			case errors.Is(err, domain.ErrUnavailable):
				writeJSON(w, http.StatusServiceUnavailable, map[string]string{
					"error":   "service_unavailable",
					"message": "authentication service temporarily unavailable",
				})
			default:
				writeJSON(w, http.StatusUnauthorized, map[string]string{
					"error":   "invalid_mfa_code",
					"message": "invalid or expired MFA code",
				})
			}
			return
		}

		csrfToken, err := auth.GenerateCSRFToken()
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "internal_error"})
			return
		}
		SetSessionCookie(w, deps.Config, res.RawSessionToken)
		SetCSRFCookie(w, deps.Config, csrfToken)

		writeJSON(w, http.StatusOK, map[string]any{
			"user": map[string]any{
				"id":              res.User.ID,
				"email":           res.User.Email,
				"username":        res.User.Username,
				"display_name":    res.User.DisplayName,
				"is_superadmin":   res.User.IsSuperadmin,
				"mfa_enabled":     res.User.MFAEnabled,
				"mfa_verified_at": res.Session.MFAVerifiedAt,
				"groups":          res.Groups,
			},
			"redirect_to": res.RedirectTo,
			"csrf_token":  csrfToken,
		})
	}
}

func handleMFAStepUp(deps PublicDeps) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		var body mfaStepUpPayload
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16*1024)).Decode(&body); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid_json"})
			return
		}
		res, err := deps.AuthService.VerifyStepUpMFA(
			r.Context(),
			readCookie(r, SessionCookieName),
			body.Code,
			body.RedirectURL,
			extractClientIP(r),
			r.Header.Get("User-Agent"),
			RequestIDFromContext(r.Context()),
		)
		if err != nil {
			writeDomainError(w, err)
			return
		}
		writeJSON(w, http.StatusOK, res)
	}
}

func handlePortalMFAStatus(deps PublicDeps) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		cs, _ := SessionFromContext(r.Context())
		st, err := deps.AuthService.GetMFAStatus(r.Context(), cs.UserID)
		if err != nil {
			writeDomainError(w, err)
			return
		}
		writeJSON(w, http.StatusOK, st)
	}
}

func handlePortalBeginTOTP(deps PublicDeps) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		cs, _ := SessionFromContext(r.Context())
		enr, err := deps.AuthService.BeginTOTPEnrollment(r.Context(), cs.UserID)
		if err != nil {
			writeDomainError(w, err)
			return
		}
		writeJSON(w, http.StatusOK, enr)
	}
}

func handlePortalConfirmTOTP(deps PublicDeps) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		var body mfaCodePayload
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16*1024)).Decode(&body); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid_json"})
			return
		}
		cs, _ := SessionFromContext(r.Context())
		codes, err := deps.AuthService.ConfirmTOTPEnrollment(
			r.Context(),
			cs.UserID,
			readCookie(r, SessionCookieName),
			body.Code,
			extractClientIP(r),
			RequestIDFromContext(r.Context()),
		)
		if err != nil {
			writeDomainError(w, err)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"mfa_enabled":    true,
			"recovery_codes": codes,
		})
	}
}

func handlePortalDisableTOTP(deps PublicDeps) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		var body mfaDisablePayload
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16*1024)).Decode(&body); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid_json"})
			return
		}
		cs, _ := SessionFromContext(r.Context())
		err := deps.AuthService.DisableTOTP(
			r.Context(),
			cs.UserID,
			body.CurrentPassword,
			body.Code,
			extractClientIP(r),
			RequestIDFromContext(r.Context()),
		)
		if err != nil {
			writeDomainError(w, err)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"mfa_enabled": false})
	}
}

func handlePortalRegenRecoveryCodes(deps PublicDeps) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		var body mfaCodePayload
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16*1024)).Decode(&body); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid_json"})
			return
		}
		cs, _ := SessionFromContext(r.Context())
		codes, err := deps.AuthService.RegenerateRecoveryCodes(
			r.Context(),
			cs.UserID,
			body.Code,
			extractClientIP(r),
			RequestIDFromContext(r.Context()),
		)
		if err != nil {
			writeDomainError(w, err)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"recovery_codes": codes})
	}
}
