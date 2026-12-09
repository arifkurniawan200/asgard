package httpserver

import (
	"encoding/json"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"

	"github.com/arifkurniawan200/asgard/internal/admin"
	"github.com/arifkurniawan200/asgard/internal/domain"
)

type exportAuditPayload struct {
	Format     domain.ExportFormat   `json:"format"`
	TargetHost string                `json:"target_host,omitempty"`
	Decision   *domain.AuditDecision `json:"decision,omitempty"`
	EventType  string                `json:"event_type,omitempty"`
}

func handleAdminListUsers(deps PublicDeps) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		users, err := deps.AdminService.ListUsers(r.Context())
		if err != nil {
			writeDomainError(w, err)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"users": users})
	}
}

func handleAdminCreateUser(deps PublicDeps) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		var in admin.CreateUserInput
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 32*1024)).Decode(&in); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid_json"})
			return
		}
		u, err := deps.AdminService.CreateUser(r.Context(), in, actorFromRequest(r))
		if err != nil {
			writeDomainError(w, err)
			return
		}
		writeJSON(w, http.StatusCreated, map[string]any{"user": u})
	}
}

func handleAdminUpdateUser(deps PublicDeps) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		var in admin.UpdateUserInput
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 32*1024)).Decode(&in); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid_json"})
			return
		}
		u, err := deps.AdminService.UpdateUser(r.Context(), chi.URLParam(r, "id"), in, actorFromRequest(r))
		if err != nil {
			writeDomainError(w, err)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"user": u})
	}
}

func handleAdminRevokeUserSessions(deps PublicDeps) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if err := deps.AdminService.RevokeUserSessions(r.Context(), chi.URLParam(r, "id"), actorFromRequest(r)); err != nil {
			writeDomainError(w, err)
			return
		}
		writeJSON(w, http.StatusOK, map[string]string{"status": "all_sessions_revoked"})
	}
}

func handleAdminListGroups(deps PublicDeps) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		groups, err := deps.AdminService.ListGroups(r.Context())
		if err != nil {
			writeDomainError(w, err)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"groups": groups})
	}
}

func handleAdminCreateGroup(deps PublicDeps) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		var in admin.GroupInput
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16*1024)).Decode(&in); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid_json"})
			return
		}
		g, err := deps.AdminService.CreateGroup(r.Context(), in, actorFromRequest(r))
		if err != nil {
			writeDomainError(w, err)
			return
		}
		writeJSON(w, http.StatusCreated, map[string]any{"group": g})
	}
}

func handleAdminUpdateGroup(deps PublicDeps) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		var in admin.GroupInput
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16*1024)).Decode(&in); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid_json"})
			return
		}
		g, err := deps.AdminService.UpdateGroup(r.Context(), chi.URLParam(r, "id"), in, actorFromRequest(r))
		if err != nil {
			writeDomainError(w, err)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"group": g})
	}
}

func handleAdminDeleteGroup(deps PublicDeps) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if err := deps.AdminService.DeleteGroup(r.Context(), chi.URLParam(r, "id"), actorFromRequest(r)); err != nil {
			writeDomainError(w, err)
			return
		}
		writeJSON(w, http.StatusOK, map[string]string{"status": "deleted"})
	}
}

func handleAdminListApps(deps PublicDeps) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		apps, err := deps.AdminService.ListApps(r.Context())
		if err != nil {
			writeDomainError(w, err)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"apps": apps})
	}
}

func handleAdminCreateApp(deps PublicDeps) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		var in admin.AppInput
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 32*1024)).Decode(&in); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid_json"})
			return
		}
		app, err := deps.AdminService.CreateApp(r.Context(), in, actorFromRequest(r))
		if err != nil {
			writeDomainError(w, err)
			return
		}
		writeJSON(w, http.StatusCreated, map[string]any{"app": app})
	}
}

func handleAdminUpdateApp(deps PublicDeps) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		var in admin.AppInput
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 32*1024)).Decode(&in); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid_json"})
			return
		}
		app, err := deps.AdminService.UpdateApp(r.Context(), chi.URLParam(r, "id"), in, actorFromRequest(r))
		if err != nil {
			writeDomainError(w, err)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"app": app})
	}
}

func handleAdminDeleteApp(deps PublicDeps) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if err := deps.AdminService.DeleteApp(r.Context(), chi.URLParam(r, "id"), actorFromRequest(r)); err != nil {
			writeDomainError(w, err)
			return
		}
		writeJSON(w, http.StatusOK, map[string]string{"status": "deleted"})
	}
}

func handleAdminUploadAppIcon(deps PublicDeps) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		r.Body = http.MaxBytesReader(w, r.Body, admin.MaxIconBytes+64*1024)
		if err := r.ParseMultipartForm(admin.MaxIconBytes + 64*1024); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{
				"error":   "invalid_upload",
				"message": "multipart upload too large or malformed (max 512 KB)",
			})
			return
		}
		file, _, err := r.FormFile("icon")
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{
				"error":   "missing_file",
				"message": "form field 'icon' is required",
			})
			return
		}
		defer file.Close()

		raw, err := io.ReadAll(io.LimitReader(file, admin.MaxIconBytes+1))
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "read_failed"})
			return
		}
		app, err := deps.AdminService.UploadAppIcon(r.Context(), chi.URLParam(r, "id"), raw, actorFromRequest(r))
		if err != nil {
			writeDomainError(w, err)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"app": app})
	}
}

func handleAdminDeleteAppIcon(deps PublicDeps) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		app, err := deps.AdminService.DeleteAppIcon(r.Context(), chi.URLParam(r, "id"), actorFromRequest(r))
		if err != nil {
			writeDomainError(w, err)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"app": app})
	}
}

func handleAdminListPolicies(deps PublicDeps) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		policies, err := deps.AdminService.ListPolicies(r.Context())
		if err != nil {
			writeDomainError(w, err)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"policies": policies})
	}
}

func handleAdminCreatePolicy(deps PublicDeps) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		var in admin.PolicyInput
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 32*1024)).Decode(&in); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid_json"})
			return
		}
		p, err := deps.AdminService.CreatePolicy(r.Context(), in, actorFromRequest(r))
		if err != nil {
			writeDomainError(w, err)
			return
		}
		writeJSON(w, http.StatusCreated, map[string]any{"policy": p})
	}
}

func handleAdminUpdatePolicy(deps PublicDeps) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		var in admin.PolicyInput
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 32*1024)).Decode(&in); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid_json"})
			return
		}
		p, err := deps.AdminService.UpdatePolicy(r.Context(), chi.URLParam(r, "id"), in, actorFromRequest(r))
		if err != nil {
			writeDomainError(w, err)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"policy": p})
	}
}

func handleAdminDeletePolicy(deps PublicDeps) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if err := deps.AdminService.DeletePolicy(r.Context(), chi.URLParam(r, "id"), actorFromRequest(r)); err != nil {
			writeDomainError(w, err)
			return
		}
		writeJSON(w, http.StatusOK, map[string]string{"status": "deleted"})
	}
}

func handleAdminSimulatePolicy(deps PublicDeps) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		var req admin.SimulateRequest
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16*1024)).Decode(&req); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid_json"})
			return
		}
		res, err := deps.AdminService.SimulatePolicy(r.Context(), req)
		if err != nil {
			writeDomainError(w, err)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"result": res})
	}
}

func handleAdminListSessions(deps PublicDeps) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		sessions, err := deps.AdminService.ListAllActiveSessions(r.Context())
		if err != nil {
			writeDomainError(w, err)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"sessions": sessions})
	}
}

func handleAdminRevokeSession(deps PublicDeps) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if err := deps.AdminService.RevokeSessionByID(r.Context(), chi.URLParam(r, "id"), actorFromRequest(r)); err != nil {
			writeDomainError(w, err)
			return
		}
		writeJSON(w, http.StatusOK, map[string]string{"status": "revoked"})
	}
}

func handleAdminQueryAuditLogs(deps PublicDeps) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		filter := domain.AuditFilter{
			TargetHost: strings.TrimSpace(q.Get("target_host")),
			EventType:  strings.TrimSpace(q.Get("event_type")),
		}
		if actorID := strings.TrimSpace(q.Get("actor_user_id")); actorID != "" {
			filter.ActorUserID = &actorID
		}
		if decStr := strings.TrimSpace(q.Get("decision")); decStr != "" {
			d := domain.AuditDecision(decStr)
			filter.Decision = &d
		}
		if fromStr := strings.TrimSpace(q.Get("from")); fromStr != "" {
			if t, err := time.Parse(time.RFC3339, fromStr); err == nil {
				filter.From = &t
			}
		}
		if toStr := strings.TrimSpace(q.Get("to")); toStr != "" {
			if t, err := time.Parse(time.RFC3339, toStr); err == nil {
				filter.To = &t
			}
		}
		if lim, err := strconv.Atoi(q.Get("limit")); err == nil && lim > 0 {
			filter.Limit = lim
		} else {
			filter.Limit = 100
		}
		if off, err := strconv.Atoi(q.Get("offset")); err == nil && off >= 0 {
			filter.Offset = off
		}

		events, err := deps.AdminService.QueryAuditLogs(r.Context(), filter)
		if err != nil {
			writeDomainError(w, err)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"audit_logs": events})
	}
}

func handleAdminExportAuditLogs(deps PublicDeps) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		var body exportAuditPayload
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16*1024)).Decode(&body); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid_json"})
			return
		}
		if body.Format == "" {
			body.Format = domain.ExportCSV
		}
		filter := domain.AuditFilter{
			TargetHost: body.TargetHost,
			Decision:   body.Decision,
			EventType:  body.EventType,
		}
		res, err := deps.AdminService.ExportAuditLogs(r.Context(), filter, body.Format, actorFromRequest(r))
		if err != nil {
			writeDomainError(w, err)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"export": res})
	}
}
