export interface AuthUser {
  id: string;
  email: string;
  username: string;
  display_name: string;
  is_superadmin: boolean;
  mfa_enabled?: boolean;
  mfa_verified_at?: string | null;
  groups: string[];
}

export interface LoginResponse {
  user?: AuthUser;
  redirect_to: string;
  csrf_token?: string;
  mfa_required?: boolean;
  challenge_token?: string;
}

export interface PublicOIDCProvider {
  id: string;
  slug: string;
  name: string;
}

export interface MFAStatus {
  mfa_enabled: boolean;
  mfa_enrolled_at?: string;
  recovery_codes_remaining: number;
}

export interface TOTPEnrollment {
  secret: string;
  otpauth_uri: string;
  issuer: string;
  account: string;
}

export interface PortalApp {
  id: string;
  slug: string;
  name: string;
  host: string;
  launch_url: string;
  description: string;
  category: string;
  icon_url?: string;
  bypass_paths: string[];
  is_enabled: boolean;
  requires_step_up?: boolean;
}

export interface PortalSession {
  id: string;
  ip_address: string;
  user_agent: string;
  expires_at: string;
  last_seen_at: string;
  created_at: string;
  is_current: boolean;
}

export interface Group {
  id: string;
  name: string;
  description: string;
  created_at: string;
}

export interface AdminUser extends AuthUser {
  is_active: boolean;
  group_ids: string[];
  last_login_at?: string;
  created_at: string;
  updated_at: string;
}

export interface ProtectedApp {
  id: string;
  slug: string;
  name: string;
  host: string;
  description: string;
  category: string;
  icon_key: string;
  bypass_paths: string[];
  is_enabled: boolean;
  created_at: string;
  updated_at: string;
}

export interface TimeWindow {
  days: string[];
  start: string;
  end: string;
  timezone: string;
}

export interface Policy {
  id: string;
  name: string;
  app_id?: string | null;
  subject_type: "group" | "user";
  subject_id: string;
  path_pattern: string;
  methods: string[];
  effect: "allow" | "deny";
  priority: number;
  is_enabled: boolean;
  allowed_cidrs?: string[];
  time_window?: TimeWindow | null;
  expires_at?: string | null;
  require_recent_mfa_seconds?: number;
  created_at: string;
  updated_at: string;
}

export interface SimulationResult {
  user_id: string;
  host: string;
  path: string;
  method: string;
  client_ip?: string;
  evaluated_at?: string;
  decision: "allow" | "deny" | "step_up_required";
  reason: string;
  matched_policy_id?: string | null;
  matched_policy?: Policy | null;
  required_mfa_max_age_seconds?: number;
}

export interface OIDCProvider {
  id: string;
  slug: string;
  name: string;
  issuer_url: string;
  client_id: string;
  has_client_secret: boolean;
  scopes: string[];
  group_claim: string;
  group_mapping: Record<string, string>;
  auto_provision: boolean;
  is_enabled: boolean;
  created_at: string;
  updated_at: string;
}

export interface ServiceToken {
  id: string;
  name: string;
  description: string;
  token_prefix: string;
  allowed_app_ids: string[];
  allowed_paths: string[];
  allowed_methods: string[];
  allowed_cidrs?: string[];
  created_by_user_id: string;
  expires_at: string;
  revoked_at?: string | null;
  last_used_at?: string | null;
  created_at: string;
}

export interface AdminSession {
  id: string;
  user_id: string;
  user_email: string;
  username: string;
  user_display_name: string;
  ip_address: string;
  user_agent: string;
  expires_at: string;
  last_seen_at: string;
  created_at: string;
}

export interface AuditEvent {
  id: string;
  event_type: string;
  actor_user_id?: string | null;
  actor_email: string;
  client_ip: string;
  user_agent: string;
  target_host: string;
  target_path: string;
  http_method: string;
  decision: "allow" | "deny" | "info";
  reason: string;
  matched_policy_id?: string | null;
  request_id: string;
  latency_ms: number;
  created_at: string;
}

export interface AuditExportResult {
  object_key: string;
  download_url: string;
  format: "csv" | "jsonl";
  row_count: number;
  expires_in_seconds: number;
}

export class ApiError extends Error {
  status: number;
  code: string;

  constructor(status: number, code: string, message: string) {
    super(message);
    this.status = status;
    this.code = code;
  }
}

function readCookie(name: string): string {
  const prefix = name + "=";
  for (const rawPart of document.cookie.split(";")) {
    const part = rawPart.trim();
    if (part.startsWith(prefix)) {
      return decodeURIComponent(part.slice(prefix.length));
    }
  }
  return "";
}

async function request<T>(path: string, init: RequestInit = {}): Promise<T> {
  const method = (init.method ?? "GET").toUpperCase();
  const headers = new Headers(init.headers);

  if (method !== "GET" && method !== "HEAD" && method !== "OPTIONS") {
    const csrf = readCookie("asgard_csrf");
    if (csrf) {
      headers.set("X-CSRF-Token", csrf);
    }
    if (!(init.body instanceof FormData) && init.body && !headers.has("Content-Type")) {
      headers.set("Content-Type", "application/json");
    }
  }

  const resp = await fetch(path, {
    ...init,
    credentials: "same-origin",
    headers,
  });

  const text = await resp.text();
  let data: Record<string, unknown> = {};
  if (text) {
    try {
      data = JSON.parse(text) as Record<string, unknown>;
    } catch {
      data = {};
    }
  }

  if (!resp.ok) {
    throw new ApiError(
      resp.status,
      typeof data.error === "string" ? data.error : "request_failed",
      typeof data.message === "string" ? data.message : `Request failed (${resp.status})`,
    );
  }

  return data as T;
}

export const api = {
  login: (identifier: string, password: string, redirect_url: string) =>
    request<LoginResponse>("/api/auth/login", {
      method: "POST",
      body: JSON.stringify({ identifier, password, redirect_url }),
    }),

  verifyMFALogin: (challenge_token: string, code: string) =>
    request<LoginResponse>("/api/auth/mfa/verify", {
      method: "POST",
      body: JSON.stringify({ challenge_token, code }),
    }),

  verifyStepUpMFA: (code: string, redirect_url: string) =>
    request<{ redirect_to: string; mfa_verified_at: string }>("/api/auth/mfa/step-up", {
      method: "POST",
      body: JSON.stringify({ code, redirect_url }),
    }),

  listPublicOIDCProviders: async () => {
    const res = await request<{ providers: PublicOIDCProvider[] | null }>("/api/auth/oidc/providers");
    return res.providers ?? [];
  },

  logout: () => request<{ status: string }>("/api/auth/logout", { method: "POST" }),

  me: () => request<AuthUser>("/api/auth/me"),

  listPortalApps: async () => {
    const res = await request<{ apps: PortalApp[] | null }>("/api/portal/apps");
    return res.apps ?? [];
  },

  listOwnSessions: async () => {
    const res = await request<{ sessions: PortalSession[] | null }>("/api/portal/sessions");
    return res.sessions ?? [];
  },

  revokeOwnSession: (id: string) =>
    request<{ status: string }>(`/api/portal/sessions/${encodeURIComponent(id)}`, { method: "DELETE" }),

  changeOwnPassword: (current_password: string, new_password: string) =>
    request<{ status: string }>("/api/portal/password", {
      method: "POST",
      body: JSON.stringify({ current_password, new_password }),
    }),

  getMFAStatus: () => request<MFAStatus>("/api/portal/mfa/status"),

  beginTOTPEnrollment: () =>
    request<TOTPEnrollment>("/api/portal/mfa/totp/begin", { method: "POST" }),

  confirmTOTPEnrollment: (code: string) =>
    request<{ mfa_enabled: boolean; recovery_codes: string[] }>("/api/portal/mfa/totp/confirm", {
      method: "POST",
      body: JSON.stringify({ code }),
    }),

  disableTOTP: (current_password: string, code: string) =>
    request<{ mfa_enabled: boolean }>("/api/portal/mfa/totp/disable", {
      method: "POST",
      body: JSON.stringify({ current_password, code }),
    }),

  regenerateRecoveryCodes: (code: string) =>
    request<{ recovery_codes: string[] }>("/api/portal/mfa/recovery-codes/regenerate", {
      method: "POST",
      body: JSON.stringify({ code }),
    }),

  // Admin Console
  listUsers: async () => {
    const res = await request<{ users: AdminUser[] | null }>("/api/admin/users");
    return res.users ?? [];
  },

  createUser: (payload: {
    email: string;
    username: string;
    display_name: string;
    password: string;
    is_active: boolean;
    is_superadmin: boolean;
    group_ids: string[];
  }) =>
    request<{ user: AdminUser }>("/api/admin/users", {
      method: "POST",
      body: JSON.stringify(payload),
    }).then((r) => r.user),

  updateUser: (
    id: string,
    payload: Partial<{
      email: string;
      username: string;
      display_name: string;
      password: string;
      is_active: boolean;
      is_superadmin: boolean;
      group_ids: string[];
    }>,
  ) =>
    request<{ user: AdminUser }>(`/api/admin/users/${encodeURIComponent(id)}`, {
      method: "PATCH",
      body: JSON.stringify(payload),
    }).then((r) => r.user),

  revokeUserSessions: (id: string) =>
    request<{ status: string }>(`/api/admin/users/${encodeURIComponent(id)}/revoke-sessions`, {
      method: "POST",
    }),

  adminResetUserMFA: (id: string) =>
    request<{ status: string }>(`/api/admin/users/${encodeURIComponent(id)}/reset-mfa`, {
      method: "POST",
    }),

  listGroups: async () => {
    const res = await request<{ groups: Group[] | null }>("/api/admin/groups");
    return res.groups ?? [];
  },

  createGroup: (payload: { name: string; description: string }) =>
    request<{ group: Group }>("/api/admin/groups", {
      method: "POST",
      body: JSON.stringify(payload),
    }).then((r) => r.group),

  updateGroup: (id: string, payload: { name: string; description: string }) =>
    request<{ group: Group }>(`/api/admin/groups/${encodeURIComponent(id)}`, {
      method: "PATCH",
      body: JSON.stringify(payload),
    }).then((r) => r.group),

  deleteGroup: (id: string) =>
    request<{ status: string }>(`/api/admin/groups/${encodeURIComponent(id)}`, { method: "DELETE" }),

  listApps: async () => {
    const res = await request<{ apps: ProtectedApp[] | null }>("/api/admin/apps");
    return res.apps ?? [];
  },

  createApp: (payload: {
    slug: string;
    name: string;
    host: string;
    description: string;
    category: string;
    bypass_paths: string[];
    is_enabled: boolean;
  }) =>
    request<{ app: ProtectedApp }>("/api/admin/apps", {
      method: "POST",
      body: JSON.stringify(payload),
    }).then((r) => r.app),

  updateApp: (
    id: string,
    payload: {
      slug: string;
      name: string;
      host: string;
      description: string;
      category: string;
      bypass_paths: string[];
      is_enabled: boolean;
    },
  ) =>
    request<{ app: ProtectedApp }>(`/api/admin/apps/${encodeURIComponent(id)}`, {
      method: "PATCH",
      body: JSON.stringify(payload),
    }).then((r) => r.app),

  deleteApp: (id: string) =>
    request<{ status: string }>(`/api/admin/apps/${encodeURIComponent(id)}`, { method: "DELETE" }),

  uploadAppIcon: (id: string, file: File) => {
    const form = new FormData();
    form.append("icon", file);
    return request<{ app: ProtectedApp }>(`/api/admin/apps/${encodeURIComponent(id)}/icon`, {
      method: "POST",
      body: form,
    }).then((r) => r.app);
  },

  deleteAppIcon: (id: string) =>
    request<{ app: ProtectedApp }>(`/api/admin/apps/${encodeURIComponent(id)}/icon`, {
      method: "DELETE",
    }).then((r) => r.app),

  listPolicies: async () => {
    const res = await request<{ policies: Policy[] | null }>("/api/admin/policies");
    return res.policies ?? [];
  },

  createPolicy: (payload: {
    name: string;
    app_id: string | null;
    subject_type: "group" | "user";
    subject_id: string;
    path_pattern: string;
    methods: string[];
    effect: "allow" | "deny";
    priority: number;
    is_enabled: boolean;
    allowed_cidrs?: string[];
    time_window?: TimeWindow | null;
    expires_at?: string | null;
    require_recent_mfa_seconds?: number;
  }) =>
    request<{ policy: Policy }>("/api/admin/policies", {
      method: "POST",
      body: JSON.stringify(payload),
    }).then((r) => r.policy),

  updatePolicy: (
    id: string,
    payload: {
      name: string;
      app_id: string | null;
      subject_type: "group" | "user";
      subject_id: string;
      path_pattern: string;
      methods: string[];
      effect: "allow" | "deny";
      priority: number;
      is_enabled: boolean;
      allowed_cidrs?: string[];
      time_window?: TimeWindow | null;
      expires_at?: string | null;
      require_recent_mfa_seconds?: number;
    },
  ) =>
    request<{ policy: Policy }>(`/api/admin/policies/${encodeURIComponent(id)}`, {
      method: "PATCH",
      body: JSON.stringify(payload),
    }).then((r) => r.policy),

  deletePolicy: (id: string) =>
    request<{ status: string }>(`/api/admin/policies/${encodeURIComponent(id)}`, { method: "DELETE" }),

  simulatePolicy: (payload: {
    user_id: string;
    host: string;
    path: string;
    method: string;
    client_ip?: string;
    at_time?: string;
    mfa_verified_ago_seconds?: number;
  }) =>
    request<{ result: SimulationResult }>("/api/admin/policies/simulate", {
      method: "POST",
      body: JSON.stringify(payload),
    }).then((r) => r.result),

  listOIDCProviders: async () => {
    const res = await request<{ providers: OIDCProvider[] | null }>("/api/admin/oidc-providers");
    return res.providers ?? [];
  },

  createOIDCProvider: (payload: {
    slug: string;
    name: string;
    issuer_url: string;
    client_id: string;
    client_secret?: string;
    scopes: string[];
    group_claim: string;
    group_mapping: Record<string, string>;
    auto_provision: boolean;
    is_enabled: boolean;
  }) =>
    request<{ provider: OIDCProvider }>("/api/admin/oidc-providers", {
      method: "POST",
      body: JSON.stringify(payload),
    }).then((r) => r.provider),

  updateOIDCProvider: (
    id: string,
    payload: {
      slug: string;
      name: string;
      issuer_url: string;
      client_id: string;
      client_secret?: string;
      scopes: string[];
      group_claim: string;
      group_mapping: Record<string, string>;
      auto_provision: boolean;
      is_enabled: boolean;
    },
  ) =>
    request<{ provider: OIDCProvider }>(`/api/admin/oidc-providers/${encodeURIComponent(id)}`, {
      method: "PATCH",
      body: JSON.stringify(payload),
    }).then((r) => r.provider),

  deleteOIDCProvider: (id: string) =>
    request<{ status: string }>(`/api/admin/oidc-providers/${encodeURIComponent(id)}`, { method: "DELETE" }),

  listServiceTokens: async () => {
    const res = await request<{ service_tokens: ServiceToken[] | null }>("/api/admin/service-tokens");
    return res.service_tokens ?? [];
  },

  createServiceToken: (payload: {
    name: string;
    description: string;
    allowed_app_ids: string[];
    allowed_paths: string[];
    allowed_methods: string[];
    allowed_cidrs?: string[];
    expires_at: string;
  }) =>
    request<{ service_token: ServiceToken; raw_token: string }>("/api/admin/service-tokens", {
      method: "POST",
      body: JSON.stringify(payload),
    }),

  revokeServiceToken: (id: string) =>
    request<{ status: string }>(`/api/admin/service-tokens/${encodeURIComponent(id)}`, { method: "DELETE" }),

  listAdminSessions: async () => {
    const res = await request<{ sessions: AdminSession[] | null }>("/api/admin/sessions");
    return res.sessions ?? [];
  },

  revokeAdminSession: (id: string) =>
    request<{ status: string }>(`/api/admin/sessions/${encodeURIComponent(id)}`, { method: "DELETE" }),

  queryAuditLogs: async (params: {
    target_host?: string;
    decision?: string;
    event_type?: string;
    limit?: number;
  }) => {
    const sp = new URLSearchParams();
    if (params.target_host) sp.set("target_host", params.target_host);
    if (params.decision) sp.set("decision", params.decision);
    if (params.event_type) sp.set("event_type", params.event_type);
    if (params.limit) sp.set("limit", String(params.limit));
    const qs = sp.toString();
    const res = await request<{ audit_logs: AuditEvent[] | null }>(
      `/api/admin/audit-logs${qs ? `?${qs}` : ""}`,
    );
    return res.audit_logs ?? [];
  },

  exportAuditLogs: (payload: {
    format: "csv" | "jsonl";
    target_host?: string;
    decision?: "allow" | "deny" | "info";
    event_type?: string;
  }) =>
    request<{ export: AuditExportResult }>("/api/admin/audit-logs/export", {
      method: "POST",
      body: JSON.stringify(payload),
    }).then((r) => r.export),
};
