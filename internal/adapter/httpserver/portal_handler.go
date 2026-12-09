package httpserver

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"time"

	"github.com/go-chi/chi/v5"

	"github.com/arifkurniawan200/asgard/internal/admin"
	"github.com/arifkurniawan200/asgard/internal/auth"
	"github.com/arifkurniawan200/asgard/internal/domain"
)

type portalAppDTO struct {
	ID             string   `json:"id"`
	Slug           string   `json:"slug"`
	Name           string   `json:"name"`
	Host           string   `json:"host"`
	LaunchURL      string   `json:"launch_url"`
	Description    string   `json:"description"`
	Category       string   `json:"category"`
	IconURL        string   `json:"icon_url,omitempty"`
	BypassPaths    []string `json:"bypass_paths"`
	IsEnabled      bool     `json:"is_enabled"`
	RequiresStepUp bool     `json:"requires_step_up"`
}

type portalSessionDTO struct {
	ID         string    `json:"id"`
	IPAddress  string    `json:"ip_address"`
	UserAgent  string    `json:"user_agent"`
	ExpiresAt  time.Time `json:"expires_at"`
	LastSeenAt time.Time `json:"last_seen_at"`
	CreatedAt  time.Time `json:"created_at"`
	IsCurrent  bool      `json:"is_current"`
}

type changePasswordPayload struct {
	CurrentPassword string `json:"current_password"`
	NewPassword     string `json:"new_password"`
}

func actorFromRequest(r *http.Request) admin.Actor {
	cs, _ := SessionFromContext(r.Context())
	actor := admin.Actor{
		ClientIP: extractClientIP(r),
		ReqID:    RequestIDFromContext(r.Context()),
	}
	if cs != nil {
		actor.UserID = cs.UserID
		actor.Email = cs.Email
	}
	return actor
}

func writeDomainError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, domain.ErrInvalidInput):
		writeJSON(w, http.StatusBadRequest, map[string]string{
			"error":   "invalid_input",
			"message": err.Error(),
		})
	case errors.Is(err, domain.ErrUnauthenticated):
		writeJSON(w, http.StatusUnauthorized, map[string]string{
			"error":   "unauthenticated",
			"message": err.Error(),
		})
	case errors.Is(err, domain.ErrForbidden):
		writeJSON(w, http.StatusForbidden, map[string]string{
			"error":   "forbidden",
			"message": err.Error(),
		})
	case errors.Is(err, domain.ErrNotFound):
		writeJSON(w, http.StatusNotFound, map[string]string{
			"error":   "not_found",
			"message": err.Error(),
		})
	case errors.Is(err, domain.ErrConflict):
		writeJSON(w, http.StatusConflict, map[string]string{
			"error":   "conflict",
			"message": err.Error(),
		})
	case errors.Is(err, domain.ErrRateLimited):
		writeJSON(w, http.StatusTooManyRequests, map[string]string{
			"error":   "rate_limited",
			"message": err.Error(),
		})
	case errors.Is(err, domain.ErrUnavailable):
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{
			"error":   "service_unavailable",
			"message": err.Error(),
		})
	default:
		writeJSON(w, http.StatusInternalServerError, map[string]string{
			"error":   "internal_error",
			"message": "unexpected internal error",
		})
	}
}

func handlePortalApps(deps PublicDeps) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if deps.AdminService == nil {
			writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "service_unavailable"})
			return
		}
		cs, _ := SessionFromContext(r.Context())
		apps, err := deps.AdminService.ListPortalAppsWithContext(r.Context(), cs, extractClientIP(r))
		if err != nil {
			writeDomainError(w, err)
			return
		}
		scheme := "https"
		if deps.Config.Env == "development" && !deps.Config.CookieSecure {
			scheme = "http"
		}
		out := make([]portalAppDTO, 0, len(apps))
		for _, a := range apps {
			iconURL := ""
			if a.IconKey != "" {
				iconURL = fmt.Sprintf("/api/portal/apps/%s/icon", a.ID)
			}
			out = append(out, portalAppDTO{
				ID:             a.ID,
				Slug:           a.Slug,
				Name:           a.Name,
				Host:           a.Host,
				LaunchURL:      fmt.Sprintf("%s://%s", scheme, a.Host),
				Description:    a.Description,
				Category:       a.Category,
				IconURL:        iconURL,
				BypassPaths:    a.BypassPaths,
				IsEnabled:      a.IsEnabled,
				RequiresStepUp: a.RequiresStepUp,
			})
		}
		writeJSON(w, http.StatusOK, map[string]any{"apps": out})
	}
}

func handlePortalAppIcon(deps PublicDeps) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if deps.AdminService == nil {
			writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "service_unavailable"})
			return
		}
		appID := chi.URLParam(r, "id")
		rc, contentType, err := deps.AdminService.GetAppIcon(r.Context(), appID)
		if err != nil {
			writeDomainError(w, err)
			return
		}
		defer rc.Close()

		w.Header().Set("Content-Type", contentType)
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Cache-Control", "private, max-age=300")
		w.WriteHeader(http.StatusOK)
		_, _ = io.Copy(w, rc)
	}
}

func handlePortalSessions(deps PublicDeps) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if deps.AdminService == nil {
			writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "service_unavailable"})
			return
		}
		cs, _ := SessionFromContext(r.Context())
		sessions, err := deps.AdminService.ListOwnSessions(r.Context(), cs.UserID)
		if err != nil {
			writeDomainError(w, err)
			return
		}
		currentHash := auth.HashToken(readCookie(r, SessionCookieName))
		out := make([]portalSessionDTO, 0, len(sessions))
		for _, s := range sessions {
			out = append(out, portalSessionDTO{
				ID:         s.ID,
				IPAddress:  s.IPAddress,
				UserAgent:  s.UserAgent,
				ExpiresAt:  s.ExpiresAt,
				LastSeenAt: s.LastSeenAt,
				CreatedAt:  s.CreatedAt,
				IsCurrent:  s.TokenHash == currentHash,
			})
		}
		writeJSON(w, http.StatusOK, map[string]any{"sessions": out})
	}
}

func handlePortalRevokeSession(deps PublicDeps) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if deps.AdminService == nil {
			writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "service_unavailable"})
			return
		}
		cs, _ := SessionFromContext(r.Context())
		sessionID := chi.URLParam(r, "id")
		if err := deps.AdminService.RevokeOwnSession(r.Context(), cs.UserID, sessionID, actorFromRequest(r)); err != nil {
			writeDomainError(w, err)
			return
		}
		writeJSON(w, http.StatusOK, map[string]string{"status": "revoked"})
	}
}

func handlePortalChangePassword(deps PublicDeps) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if deps.AdminService == nil {
			writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "service_unavailable"})
			return
		}
		var body changePasswordPayload
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16*1024)).Decode(&body); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid_json"})
			return
		}
		cs, _ := SessionFromContext(r.Context())
		if err := deps.AdminService.ChangeOwnPassword(
			r.Context(), cs.UserID, body.CurrentPassword, body.NewPassword, actorFromRequest(r),
		); err != nil {
			writeDomainError(w, err)
			return
		}
		ClearAuthCookies(w, deps.Config)
		writeJSON(w, http.StatusOK, map[string]string{"status": "password_updated"})
	}
}
