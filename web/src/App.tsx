import React from "react";
import { BrowserRouter, Navigate, Route, Routes } from "react-router-dom";
import { AuthProvider, useAuth } from "./lib/auth";
import { AccessDeniedPage } from "./pages/AccessDeniedPage";
import { LoginPage } from "./pages/LoginPage";
import { PortalPage } from "./pages/PortalPage";
import { StepUpPage } from "./pages/StepUpPage";
import { AdminLayout } from "./pages/admin/AdminLayout";
import { AppsPage } from "./pages/admin/AppsPage";
import { AuditLogsPage } from "./pages/admin/AuditLogsPage";
import { GroupsPage } from "./pages/admin/GroupsPage";
import { OIDCProvidersPage } from "./pages/admin/OIDCProvidersPage";
import { PoliciesPage } from "./pages/admin/PoliciesPage";
import { ServiceTokensPage } from "./pages/admin/ServiceTokensPage";
import { SessionsPage } from "./pages/admin/SessionsPage";
import { SimulatorPage } from "./pages/admin/SimulatorPage";
import { UsersPage } from "./pages/admin/UsersPage";

function RequireAuth({ children }: { children: React.ReactElement }) {
  const { user, loading } = useAuth();
  if (loading) {
    return (
      <div className="min-h-screen bg-canvas flex items-center justify-center text-sm text-muted">
        Verifying session...
      </div>
    );
  }
  if (!user) {
    return <Navigate to="/login" replace />;
  }
  return children;
}

function RequireAdmin({ children }: { children: React.ReactElement }) {
  const { user, loading } = useAuth();
  if (loading) {
    return (
      <div className="min-h-screen bg-canvas flex items-center justify-center text-sm text-muted">
        Verifying privileges...
      </div>
    );
  }
  if (!user) {
    return <Navigate to="/login" replace />;
  }
  if (!user.is_superadmin) {
    return <Navigate to="/access-denied?reason=superadmin_required" replace />;
  }
  return children;
}

export function App() {
  return (
    <AuthProvider>
      <BrowserRouter>
        <Routes>
          <Route path="/login" element={<LoginPage />} />
          <Route path="/access-denied" element={<AccessDeniedPage />} />
          <Route
            path="/mfa-step-up"
            element={
              <RequireAuth>
                <StepUpPage />
              </RequireAuth>
            }
          />
          <Route
            path="/portal"
            element={
              <RequireAuth>
                <PortalPage />
              </RequireAuth>
            }
          />
          <Route
            path="/admin"
            element={
              <RequireAdmin>
                <AdminLayout />
              </RequireAdmin>
            }
          >
            <Route index element={<Navigate to="/admin/users" replace />} />
            <Route path="users" element={<UsersPage />} />
            <Route path="groups" element={<GroupsPage />} />
            <Route path="apps" element={<AppsPage />} />
            <Route path="policies" element={<PoliciesPage />} />
            <Route path="simulator" element={<SimulatorPage />} />
            <Route path="service-tokens" element={<ServiceTokensPage />} />
            <Route path="oidc" element={<OIDCProvidersPage />} />
            <Route path="sessions" element={<SessionsPage />} />
            <Route path="audit-logs" element={<AuditLogsPage />} />
          </Route>
          <Route path="*" element={<Navigate to="/portal" replace />} />
        </Routes>
      </BrowserRouter>
    </AuthProvider>
  );
}
