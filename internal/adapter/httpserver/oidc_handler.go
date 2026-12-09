package httpserver

import (
	"net/http"
	"net/url"

	"github.com/go-chi/chi/v5"

	"github.com/arifkurniawan200/asgard/internal/auth"
)

func handleOIDCPublicProviders(deps PublicDeps) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if deps.AuthService == nil {
			writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "service_unavailable"})
			return
		}
		providers, err := deps.AuthService.ListPublicOIDCProviders(r.Context())
		if err != nil {
			writeDomainError(w, err)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"providers": providers})
	}
}

func handleOIDCStart(deps PublicDeps) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if deps.AuthService == nil {
			writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "service_unavailable"})
			return
		}
		slug := chi.URLParam(r, "slug")
		rd := r.URL.Query().Get("rd")

		res, err := deps.AuthService.StartOIDCLogin(
			r.Context(),
			slug,
			rd,
			extractClientIP(r),
			RequestIDFromContext(r.Context()),
		)
		if err != nil {
			if auth.IsBrowserRequest(r.Header.Get("Accept"), r.Header.Get("X-Requested-With")) {
				http.Redirect(w, r, "/login?oidc_error=oidc_provider_unavailable", http.StatusFound)
				return
			}
			writeDomainError(w, err)
			return
		}

		SetOIDCBindCookie(w, deps.Config, res.BindToken)
		http.Redirect(w, r, res.AuthURL, http.StatusFound)
	}
}

func handleOIDCCallback(deps PublicDeps) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if deps.AuthService == nil {
			http.Redirect(w, r, "/login?oidc_error=service_unavailable", http.StatusFound)
			return
		}

		ClearOIDCBindCookie(w, deps.Config)
		if idpErr := r.URL.Query().Get("error"); idpErr != "" {
			http.Redirect(w, r, "/login?oidc_error="+url.QueryEscape(idpErr), http.StatusFound)
			return
		}

		res, err := deps.AuthService.CompleteOIDCCallback(r.Context(), auth.OIDCCallbackRequest{
			Slug:      chi.URLParam(r, "slug"),
			Code:      r.URL.Query().Get("code"),
			State:     r.URL.Query().Get("state"),
			BindToken: readCookie(r, OIDCBindCookieName),
			ClientIP:  extractClientIP(r),
			UserAgent: r.Header.Get("User-Agent"),
			RequestID: RequestIDFromContext(r.Context()),
		})
		if err != nil {
			http.Redirect(w, r, "/login?oidc_error=oidc_authentication_failed", http.StatusFound)
			return
		}

		if res.MFARequired {
			q := url.Values{}
			q.Set("mfa_challenge", res.MFAChallengeToken)
			if res.RedirectTo != "" {
				q.Set("rd", res.RedirectTo)
			}
			http.Redirect(w, r, "/login?"+q.Encode(), http.StatusFound)
			return
		}

		csrfToken, err := auth.GenerateCSRFToken()
		if err != nil {
			http.Redirect(w, r, "/login?oidc_error=session_issue_failed", http.StatusFound)
			return
		}
		SetSessionCookie(w, deps.Config, res.RawSessionToken)
		SetCSRFCookie(w, deps.Config, csrfToken)
		http.Redirect(w, r, res.RedirectTo, http.StatusFound)
	}
}
