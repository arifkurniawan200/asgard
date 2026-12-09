# Arsitektur Sistem & Rancangan Kode — Asgard

Dokumen ini menjadi cetak biru teknis (*blueprint*) untuk implementasi **Asgard** (Zero-Trust SSO Gateway & Identity-Aware Access Portal) berbasis **Go 1.24**, **React + Vite + Tailwind CSS**, **Traefik v3**, **PostgreSQL**, **Pluggable Cache (SQLite WAL / Redis)**, dan **S3-Compatible Object Storage (Altare U3)**.

> Bahasa domain kanonik mengacu pada [GLOSSARY.md](../GLOSSARY.md), dan alasan di balik keputusan arsitektur besar tercatat pada [docs/adr/](adr/).

---

## 1. Arsitektur Infrastruktur & Topologi Docker Compose

Asgard memisahkan jaringan menjadi empat zona isolasi di Docker Compose agar layanan internal tidak dapat diakses langsung tanpa melewati **Traefik v3** dan **ForwardAuth Gate**, `docker-socket-proxy` terisolasi dari aplikasi lain, dan hanya container Asgard yang memiliki jalur *outbound* (`egress`) menuju PostgreSQL & S3 eksternal:

```text
                            [ Client / Browser / CLI ]
                                         │
                             HTTPS (:443) / HTTP (:80)
                                         ▼
┌─────────────────────────────────────────────────────────────────────────────────┐
│                     TRAEFIK v3 (Edge Router, `edge` network)                    │
│                                                                                 │
│  • :80  ──▶ RedirectScheme permanent ke :443                                    │
│  • :443 ──▶ Router Publik:                                                      │
│     1. auth.<domain>   ──▶ asgard:8080 (Login, Portal, Admin UI & APIs)         │
│     2. <app>.<domain>  ──▶ Middleware Chain [internal-zero-trust]               │
│                             ├─ security-headers                                 │
│                             ├─ strip-asgard-headers (hapus X-Asgard-* client)   │
│                             ├─ edge-ratelimit                                   │
│                             └─ asgard-forwardauth ──▶ http://asgard:8081        │
└───────────┬──────────────────────────────┬──────────────────────────┬───────────┘
            │ (`socket_proxy`: internal)   │ (`internal`: internal:true)
            ▼                              ▼                          ▼
┌───────────────────────┐   ┌────────────────────────────┐   ┌────────────────────┐
│  docker-socket-proxy  │   │      ASGARD CONTAINER      │   │  PROTECTED APPS    │
│  (Read-Only Proxy)    │   │ (`internal` + `egress`)    │   │  (`internal: true`)│
│  • CONTAINERS=1       │   │  • :8080 (Public Listener) │   │                    │
│  • NETWORKS=1         │   │    UI SPA, Login, Portal,  │   │  • whoami          │
│  • SERVICES=1         │   │    Admin Console & APIs    │   │  • grafana         │
│  • POST=0 (No Write)  │   │  • :8081 (Internal-Only)   │   │    (Auth Proxy)    │
└───────────────────────┘   │    GET /api/auth/verify    │   │  • adminer         │
                            │    GET /healthz, /readyz   │   │  • traefik-dash    │
                            └──────┬──────────┬──────┬───┘   │    (Dogfooded)     │
                                   │ (`egress`)      │       └────────────────────┘
          ┌────────────────────────┘          │      └────────────────────────┐
          ▼                                   ▼                               ▼
┌───────────────────────┐       ┌──────────────────────────┐     ┌────────────────────┐
│ External PostgreSQL   │       │ Pluggable EphemeralStore │     │ External S3 (U3)   │
│ (TLS sslmode=require) │       │                          │     │ (Altare U3 / S3)   │
│                       │       │ • Default: SQLite WAL    │     │ • Path-Style=true  │
│ • Source of Truth:    │       │   (/data/asgard_cache.db)│     │ • Bucket: prod     │
│   users, groups,      │       │ • Optional HA: Redis     │     │ • App Icons (PNG/  │
│   apps, policies,     │       │   (CACHE_DRIVER=redis)   │     │   WebP/JPG/ICO)    │
│   sessions, audit_logs│       └──────────────────────────┘     │ • Audit Exports    │
└───────────────────────┘                                        │   (CSV / JSONL)    │
                                                                 └────────────────────┘
```

### Prinsip Pemisahan Listener & Jaringan
- **Public Listener (`:8080`)**: Hanya melayani halaman SPA (`/login`, `/portal`, `/admin`), autentikasi (`/api/auth/login`, `/api/auth/logout`, `/api/auth/me`), Portal API (`/api/portal/*`), dan Admin API (`/api/admin/*`). **Tidak pernah mendaftarkan `/api/auth/verify`.**
- **Internal-Only Listener (`:8081`)**: Hanya terhubung ke jaringan Docker `internal` (`internal: true`), tidak diekspos ke host port dan tidak memiliki router Traefik publik. Melayani `GET /api/auth/verify`, `GET /healthz`, dan `GET /readyz`.
- **Jaringan `egress` Khusus Asgard**: Network bridge standar tanpa *published ports* yang hanya ditempelkan ke container `asgard` agar dapat menghubungi External PostgreSQL dan External S3, sementara container *Protected App* tetap murni pada jaringan `internal: true` dan `docker-socket-proxy` tetap terisolasi di jaringan `socket_proxy` (`internal: true`).

---

## 2. Arsitektur Kode & Struktur Direktori Lengkap

```text
asgard/
├── cmd/
│   └── asgard/
│       └── main.go                  # Entrypoint: load config, wire adapters & modules, start dual HTTP servers & graceful shutdown
├── internal/
│   ├── config/
│   │   └── config.go                # Parse & validasi ketat env vars (.env), fail-fast jika URL/secret wajib kosong
│   ├── domain/
│   │   ├── errors.go                # Sentinel errors (ErrUnauthenticated, ErrForbidden, ErrNotFound, ErrConflict, ErrRateLimited)
│   │   ├── identity.go              # User, Group, Session, TrustedHeaders
│   │   ├── access.go                # ProtectedApp, Policy, PolicyEffect, AccessDecision, SimulationResult
│   │   └── audit.go                 # AuditEvent, AuditFilter, ExportFormat
│   ├── port/
│   │   ├── primary_store.go         # Seam: PrimaryStore (PostgreSQL & test fake)
│   │   ├── ephemeral_store.go       # Seam: EphemeralStore (SessionCache, PolicyCache, RateLimiter: SQLite/Redis/Memory)
│   │   ├── object_store.go          # Seam: ObjectStore (S3 Altare U3 & Local/Memory)
│   │   └── runtime.go               # Clock & IDGenerator seams untuk pengujian deterministik
│   ├── policy/                      # DEEP MODULE: Evaluasi otorisasi & simulasi
│   │   ├── evaluator.go             # Engine evaluasi default-deny & explicit-deny-wins
│   │   ├── matcher.go               # Glob/prefix path matching, method matching, bypass path matching
│   │   └── evaluator_test.go
│   ├── auth/                        # DEEP MODULE: Autentikasi, Session & ForwardAuth Gate
│   │   ├── service.go               # Login, Logout, VerifyForwardAuth, Redirect (rd) validator, Session cache orchestration
│   │   ├── password.go              # Argon2id hash & constant-time verify
│   │   ├── token.go                 # 256-bit crypto token generator & SHA-256 hashing
│   │   └── redirect.go              # Validasi ketat Redirect Destination (?rd=) anti-open-redirect
│   ├── admin/                       # DEEP MODULE: Orkestrasi admin, invalidasi cache, icon & export S3
│   │   ├── service.go               # CRUD Users/Groups/Apps/Policies, RevokeSession, SimulatePolicy, BootstrapSuperadmin
│   │   ├── icon.go                  # Validasi ukuran & magic-byte ikon (PNG/WebP/JPG/ICO) -> ObjectStore
│   │   └── export.go                # Generator CSV/JSONL Audit Event -> upload S3 & short-lived presigned URL
│   ├── observability/
│   │   └── logger.go                # JSON slog logger + request_id context helper
│   └── adapter/
│       ├── postgres/
│       │   ├── store.go             # Implementasi port.PrimaryStore via pgxpool
│       │   ├── migrations/          # Embedded SQL migrations (golang-migrate / goose / custom ordered runner)
│       │   └── queries.go           # Query terstruktur & transaksi SQL
│       ├── cache/
│       │   ├── factory.go           # Pilih SQLite atau Redis berdasarkan CACHE_DRIVER
│       │   ├── sqlite/              # Pure-Go modernc.org/sqlite (WAL mode + sweeper TTL)
│       │   ├── redis/               # go-redis/v9 adapter (implementasi penuh di seam yang sama)
│       │   └── memory/              # In-memory deterministic adapter untuk unit/module test
│       ├── s3store/
│       │   ├── s3.go                # aws-sdk-go-v2 adapter (UsePathStyle=true, Region="auto")
│       │   └── memory.go            # In-memory ObjectStore adapter untuk pengujian
│       └── httpserver/
│           ├── public.go            # chi/v5 router :8080 (Auth, Portal, Admin, Assets, Embedded SPA)
│           ├── internal.go          # chi/v5 router :8081 (/api/auth/verify, /healthz, /readyz)
│           ├── middleware.go        # CSRF guard, Admin auth guard, Security headers, Request ID
│           └── dto.go               # Request/Response JSON DTOs
├── web/
│   ├── embed.go                     # //go:embed dist/*
│   ├── package.json
│   ├── vite.config.ts               # Proxy /api ke localhost:8080 saat dev
│   ├── tailwind.config.ts
│   └── src/
│       ├── api/                     # Typed fetch client + CSRF header handling
│       ├── components/              # UI primitives & layout shell
│       └── pages/                   # LoginPage, PortalPage, AccessDeniedPage, Admin/*
├── deploy/
│   ├── docker-compose.yml           # Full turnkey stack (Traefik v3, socket-proxy, Asgard, demo apps)
│   ├── Dockerfile                   # Multi-stage: Node 22 build web -> Go 1.24 static binary -> distroless/alpine
│   ├── traefik/
│   │   ├── traefik.yml              # Static config Traefik v3
│   │   └── dynamic/
│   │       └── middlewares.yml      # security-headers, strip-asgard-headers, asgard-forwardauth, chain
│   └── grafana/
│       └── grafana.ini              # GF_AUTH_PROXY configuration
├── docs/
│   ├── adr/                         # Architecture Decision Records
│   ├── ARCHITECTURE.md
│   ├── DEVELOPMENT_PLAN.md
│   ├── PRD.md
│   └── SKILLS_AND_WORKFLOW.md
├── GLOSSARY.md
├── .env.example
├── .gitignore
├── go.mod
└── README.md
```

---

## 3. Desain Deep Modules, Seams & Adapters

Mengacu pada prinsip `codebase-design`, Asgard menempatkan kompleksitas aturan bisnis di dalam **deep modules** (`policy`, `auth`, `admin`) yang hanya bergantung pada interface sempit di package `internal/port/`. Setiap seam hanya dibuat jika memang memiliki minimal dua adapter nyata (produksi vs alternatif/test).

### 3.1 Kontrak Interface di `internal/port`

```go
package port

import (
	"context"
	"io"
	"time"

	"github.com/arifkurniawan200/asgard/internal/domain"
)

// PrimaryStore adalah sumber kebenaran persisten (PostgreSQL di produksi).
type PrimaryStore interface {
	Ping(ctx context.Context) error

	// Users & Groups
	GetUserByID(ctx context.Context, id string) (domain.User, error)
	GetUserByEmailOrUsername(ctx context.Context, identifier string) (domain.User, error)
	ListUsers(ctx context.Context) ([]domain.User, error)
	CreateUser(ctx context.Context, u domain.User) error
	UpdateUser(ctx context.Context, u domain.User) error
	SetUserGroups(ctx context.Context, userID string, groupIDs []string) error
	ListUserGroups(ctx context.Context, userID string) ([]domain.Group, error)

	ListGroups(ctx context.Context) ([]domain.Group, error)
	CreateGroup(ctx context.Context, g domain.Group) error
	UpdateGroup(ctx context.Context, g domain.Group) error
	DeleteGroup(ctx context.Context, id string) error

	// Protected Apps & Policies
	GetAppByHost(ctx context.Context, host string) (domain.ProtectedApp, error)
	GetAppByID(ctx context.Context, id string) (domain.ProtectedApp, error)
	ListApps(ctx context.Context) ([]domain.ProtectedApp, error)
	CreateApp(ctx context.Context, app domain.ProtectedApp) error
	UpdateApp(ctx context.Context, app domain.ProtectedApp) error
	DeleteApp(ctx context.Context, id string) error

	ListPolicies(ctx context.Context) ([]domain.Policy, error)
	ListActivePoliciesForHost(ctx context.Context, host string) ([]domain.Policy, error)
	CreatePolicy(ctx context.Context, p domain.Policy) error
	UpdatePolicy(ctx context.Context, p domain.Policy) error
	DeletePolicy(ctx context.Context, id string) error

	// Sessions
	CreateSession(ctx context.Context, s domain.Session) error
	GetSessionByTokenHash(ctx context.Context, tokenHash string) (domain.SessionWithUser, error)
	ListActiveSessions(ctx context.Context, userID string) ([]domain.Session, error)
	RevokeSession(ctx context.Context, sessionID string, revokedAt time.Time) error
	RevokeAllUserSessions(ctx context.Context, userID string, revokedAt time.Time) ([]string, error)

	// Audit Logs
	InsertAuditEvent(ctx context.Context, ev domain.AuditEvent) error
	QueryAuditEvents(ctx context.Context, filter domain.AuditFilter) ([]domain.AuditEvent, error)
}

// EphemeralStore menyatukan hot-path cache & rate limiter agar ForwardAuth tidak
// melakukan round-trip WAN ke PostgreSQL di setiap sub-request.
// Adapter nyata: SQLite (WAL mode, default) & Redis (multi-replica HA).
type EphemeralStore interface {
	Ping(ctx context.Context) error
	Close() error

	// Session fast-path cache
	GetCachedSession(ctx context.Context, tokenHash string) (*domain.CachedSession, bool, error)
	SetCachedSession(ctx context.Context, tokenHash string, cs domain.CachedSession, ttl time.Duration) error
	DeleteCachedSession(ctx context.Context, tokenHash string) error
	DeleteCachedSessionsByUser(ctx context.Context, userID string) error

	// App + Policy snapshot cache per host
	GetCachedHostBundle(ctx context.Context, host string) (*domain.HostPolicyBundle, bool, error)
	SetCachedHostBundle(ctx context.Context, host string, bundle domain.HostPolicyBundle, ttl time.Duration) error
	InvalidateHostBundle(ctx context.Context, host string) error
	InvalidateAllHostBundles(ctx context.Context) error

	// Sliding/Fixed window rate limit (login brute-force protection)
	AllowRate(ctx context.Context, key string, limit int, window time.Duration) (allowed bool, remaining int, resetAt time.Time, err error)
}

// ObjectStore menyimpan aset ikon Protected App & arsip ekspor audit log.
// Adapter nyata: S3 Altare U3 & Local/Memory test adapter.
type ObjectStore interface {
	PutObject(ctx context.Context, key, contentType string, body io.Reader, size int64) error
	GetObject(ctx context.Context, key string) (io.ReadCloser, string, error)
	PresignGet(ctx context.Context, key string, expiry time.Duration) (string, error)
	DeleteObject(ctx context.Context, key string) error
}
```

---

## 4. Strategi Caching, Invalidasi & Latensi `ForwardAuth`

Karena PostgreSQL berjalan secara remote melalui TLS (`sslmode=require`), setiap permintaan gambar, CSS, XHR, atau HTML yang melewati Traefik akan memicu pemanggilan `/api/auth/verify`. Tanpa lapisan cache lokal, 20 aset halaman dapat memicu 20× round-trip WAN ke database.

### 4.1 Alur Eksekusi `VerifyForwardAuth` (Hot Path)

```text
GET http://asgard:8081/api/auth/verify
  │
  ├── 1. Ekstrak X-Forwarded-{Host,Uri,Method,Proto,For} & cookie `asgard_session`
  ├── 2. Ambil HostPolicyBundle dari EphemeralStore (SQLite WAL / Redis)
  │       └─ Cache Miss? ──▶ Query PostgreSQL ──▶ Cache selama CACHE_POLICY_TTL (30s)
  │          (Jika App tidak ada atau !is_enabled ──▶ 403 Default-Deny)
  ├── 3. Cek Bypass Path di HostPolicyBundle (mis. `/healthz`)
  │       └─ Cocok? ──▶ 200 OK (tanpa header user, audit info)
  ├── 4. Validasi Session:
  │       ├─ Tidak ada cookie? ──▶ Browser: 302 auth.<domain>/login?rd=... | API: 401
  │       ├─ tokenHash := sha256(rawToken)
  │       └─ Lookup CachedSession di EphemeralStore
  │           └─ Cache Miss? ──▶ Query PostgreSQL ──▶ Jika valid, cache (CACHE_SESSION_TTL=120s)
  │           └─ Tidak valid / expired / revoked / !user.is_active ──▶ 302 atau 401
  ├── 5. Jalankan `policy.Evaluate(user, groups, bundle, path, method)` secara in-memory
  │       ├─ Explicit Deny atau No Allow Match (Default-Deny) ──▶ 403 Forbidden
  │       └─ Allow Match ──▶ 200 OK + X-Asgard-{User,Email,Name,Groups,Request-Id}
  └── 6. Catat AuditEvent (buffered worker ke PostgreSQL + slog JSON ke stdout)
```

### 4.2 Jaminan Konsistensi (Active Cache Invalidation)
Untuk menjaga keamanan **Instant Session Revocation** agar tidak menunggu TTL habis:
- **Logout / Revoke Session / Nonaktifkan User**: `auth.Service` / `admin.Service` menulis status pencabutan ke PostgreSQL terlebih dahulu, lalu **seketika** memanggil `DeleteCachedSession` atau `DeleteCachedSessionsByUser` pada `EphemeralStore`.
- **Perubahan User Group, Protected App, atau Policy**: Commit ke PostgreSQL, lalu langsung memanggil `InvalidateHostBundle(host)` atau `InvalidateAllHostBundles()`.
- **Fail-Closed Policy**: Jika `EphemeralStore` mengalami *miss* (atau error) **dan** `PrimaryStore` gagal dihubungi/timeout, Asgard mengembalikan `503 Service Unavailable`—**tidak pernah meloloskan request tanpa verifikasi**.

### 4.3 Peralihan SQLite ↔ Redis (`CACHE_DRIVER`)
- **Mode Default (`CACHE_DRIVER=sqlite`)**: Menggunakan `modernc.org/sqlite` (pure-Go, tanpa CGO) pada path lokal `./data/asgard_cache.db` dengan `PRAGMA journal_mode=WAL`, `PRAGMA synchronous=NORMAL`, dan *background sweeper* setiap 60 detik untuk menghapus baris TTL kedaluwarsa. Cocok untuk single-instance Docker Compose dengan latensi baca ~0.2–1 ms.
- **Mode Multi-Replica (`CACHE_DRIVER=redis`)**: Mengganti `EphemeralStore` via env var ke Redis (`REDIS_URL`) sehingga 2+ replika Asgard berbagi status sesi, invalidasi, dan rate-limit yang identik.

---

## 5. Skema Database Lengkap

### 5.1 Skema PostgreSQL (Source of Truth)

```sql
-- 1. Users
CREATE TABLE users (
    id            UUID PRIMARY KEY,
    email         TEXT NOT NULL UNIQUE,
    username      TEXT NOT NULL UNIQUE,
    display_name  TEXT NOT NULL,
    password_hash TEXT NOT NULL,
    is_active     BOOLEAN NOT NULL DEFAULT TRUE,
    is_superadmin BOOLEAN NOT NULL DEFAULT FALSE,
    last_login_at TIMESTAMPTZ,
    created_at    TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at    TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- 2. Groups
CREATE TABLE groups (
    id          UUID PRIMARY KEY,
    name        TEXT NOT NULL UNIQUE,
    description TEXT NOT NULL DEFAULT '',
    created_at  TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- 3. User <-> Group Membership
CREATE TABLE user_groups (
    user_id     UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    group_id    UUID NOT NULL REFERENCES groups(id) ON DELETE CASCADE,
    assigned_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (user_id, group_id)
);
CREATE INDEX idx_user_groups_group_id ON user_groups (group_id);

-- 4. Protected Apps
CREATE TABLE apps (
    id           UUID PRIMARY KEY,
    slug         TEXT NOT NULL UNIQUE,
    name         TEXT NOT NULL,
    host         TEXT NOT NULL UNIQUE, -- lowercase hostname, misal: grafana.asgard.localhost
    description  TEXT NOT NULL DEFAULT '',
    category     TEXT NOT NULL DEFAULT 'General',
    icon_key     TEXT NOT NULL DEFAULT '', -- S3 object key, misal: icons/<app_id>/<uuid>.png
    bypass_paths JSONB NOT NULL DEFAULT '[]'::jsonb,
    is_enabled   BOOLEAN NOT NULL DEFAULT TRUE,
    created_at   TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at   TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- 5. Policies
CREATE TABLE policies (
    id           UUID PRIMARY KEY,
    name         TEXT NOT NULL,
    app_id       UUID REFERENCES apps(id) ON DELETE CASCADE, -- NULL = berlaku untuk semua app
    subject_type TEXT NOT NULL CHECK (subject_type IN ('group', 'user')),
    subject_id   UUID NOT NULL,
    path_pattern TEXT NOT NULL DEFAULT '/**',
    methods      JSONB NOT NULL DEFAULT '["*"]'::jsonb,
    effect       TEXT NOT NULL CHECK (effect IN ('allow', 'deny')),
    priority     INTEGER NOT NULL DEFAULT 100,
    is_enabled   BOOLEAN NOT NULL DEFAULT TRUE,
    created_at   TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at   TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX idx_policies_eval ON policies (app_id, is_enabled, priority);
CREATE INDEX idx_policies_subject ON policies (subject_type, subject_id);

-- 6. Server-Side Sessions
CREATE TABLE sessions (
    id           UUID PRIMARY KEY,
    user_id      UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    token_hash   TEXT NOT NULL UNIQUE, -- hex(SHA-256(opaque_token))
    ip_address   TEXT NOT NULL DEFAULT '',
    user_agent   TEXT NOT NULL DEFAULT '',
    expires_at   TIMESTAMPTZ NOT NULL,
    revoked_at   TIMESTAMPTZ,
    last_seen_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    created_at   TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX idx_sessions_user_active ON sessions (user_id) WHERE revoked_at IS NULL;
CREATE INDEX idx_sessions_expires_at ON sessions (expires_at);

-- 7. Audit Events (Append-Only)
CREATE TABLE audit_logs (
    id                TEXT PRIMARY KEY, -- ULID kronologis
    event_type        TEXT NOT NULL,
    actor_user_id     UUID,
    actor_email       TEXT NOT NULL DEFAULT '',
    client_ip         TEXT NOT NULL DEFAULT '',
    user_agent        TEXT NOT NULL DEFAULT '',
    target_host       TEXT NOT NULL DEFAULT '',
    target_path       TEXT NOT NULL DEFAULT '',
    http_method       TEXT NOT NULL DEFAULT '',
    decision          TEXT NOT NULL CHECK (decision IN ('allow', 'deny', 'info')),
    reason            TEXT NOT NULL DEFAULT '',
    matched_policy_id UUID,
    request_id        TEXT NOT NULL DEFAULT '',
    latency_ms        INTEGER NOT NULL DEFAULT 0,
    created_at        TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX idx_audit_logs_created_at ON audit_logs (created_at DESC);
CREATE INDEX idx_audit_logs_host_time ON audit_logs (target_host, created_at DESC);
CREATE INDEX idx_audit_logs_actor_time ON audit_logs (actor_user_id, created_at DESC);
```

### 5.2 Skema SQLite Ephemeral Cache (`asgard_cache.db`)

Diinisialisasi otomatis saat startup apabila `CACHE_DRIVER=sqlite`:

```sql
PRAGMA journal_mode = WAL;
PRAGMA synchronous = NORMAL;
PRAGMA busy_timeout = 5000;
PRAGMA temp_store = MEMORY;

CREATE TABLE IF NOT EXISTS session_cache (
    token_hash TEXT PRIMARY KEY,
    user_id    TEXT NOT NULL,
    payload    BLOB NOT NULL,     -- JSON/msgpack CachedSession
    expires_at INTEGER NOT NULL   -- Unix epoch seconds
);
CREATE INDEX IF NOT EXISTS idx_sc_user ON session_cache (user_id);
CREATE INDEX IF NOT EXISTS idx_sc_exp ON session_cache (expires_at);

CREATE TABLE IF NOT EXISTS policy_cache (
    host       TEXT PRIMARY KEY,
    payload    BLOB NOT NULL,     -- JSON HostPolicyBundle (App + Active Policies)
    expires_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_pc_exp ON policy_cache (expires_at);

CREATE TABLE IF NOT EXISTS rate_limits (
    bucket_key TEXT PRIMARY KEY,
    count      INTEGER NOT NULL,
    reset_at   INTEGER NOT NULL   -- Unix epoch nanoseconds
);
CREATE INDEX IF NOT EXISTS idx_rl_reset ON rate_limits (reset_at);
```

---

## 6. Integrasi Object Storage (S3 / Altare U3)

- **SDK & Konfigurasi**: Menggunakan `aws-sdk-go-v2` (`service/s3`) dengan `BaseEndpoint = S3_ENDPOINT`, `Region = "auto"`, serta `UsePathStyle = true` agar kompatibel dengan endpoint Altare U3 / Garage.
- **Konvensi Object Key**:
  - **Ikon Aplikasi**: `icons/{app_id}/{uuid}.{ext}`
  - **Ekspor Audit Log**: `exports/audit/{yyyy}/{mm}/{export_id}.{csv|jsonl}`
- **Keamanan Upload Ikon (`F1.5`)**:
  - Batas ukuran maksimum **512 KB**.
  - Validasi konten riil menggunakan deteksi *magic bytes* (bukan hanya ekstensi file). Hanya mengizinkan format raster aman: `image/png`, `image/webp`, `image/jpeg`, `image/x-icon`. **SVG ditolak** untuk mencegah risiko *stored XSS*.
  - File lama otomatis dihapus dari S3 saat ikon app diperbarui atau app dihapus.
- **Unduhan Aman**:
  - Ikon disajikan melalui proxy cache terkontrol `/api/portal/apps/{id}/icon` (hanya bagi user yang terautentikasi) atau presigned URL.
  - Ekspor audit log (`POST /api/admin/audit-logs/export`) menghasilkan file CSV/JSONL di S3 lalu mengembalikan **presigned GET URL** berdurasi singkat (5 menit) khusus bagi Superadmin pemohon.

---

## 7. Desain Frontend SPA (Embedded React + Vite + Tailwind CSS)

Frontend dibangun di direktori `web/` dan dikompilasi menjadi aset statis di `web/dist/`, lalu di-embed ke binary Go melalui `//go:embed dist/*`.

### 7.1 Peta Rute Frontend
- `/login`: Form login SSO, error state (termasuk pesan lockout/rate limit), membaca query `?rd=` dan meneruskannya ke `POST /api/auth/login` yang memvalidasi ulang `rd` di server.
- `/portal`: *Unified App Launcher* — grid kartu **Protected App** yang sudah difilter server sesuai policy user, fitur pencarian, profil singkat, ganti password mandiri, dan manajemen sesi perangkat pribadi.
- `/access-denied`: Halaman informatif ketika `ForwardAuth` mengembalikan `403`, menampilkan `target_host` dan `Request ID` untuk memudahkan eskalasi ke admin.
- `/admin/*` (hanya untuk **Superadmin**):
  - `/admin/users`: CRUD user, status aktif/nonaktif, assign group, tombol *Revoke All Sessions*.
  - `/admin/groups`: CRUD group & manajemen anggota.
  - `/admin/apps`: CRUD aplikasi, konfigurasi `bypass_paths`, upload ikon ke S3.
  - `/admin/policies`: Pembuat policy (`app`, `subject`, `path_pattern`, `methods`, `effect`, `priority`).
  - `/admin/simulator`: **Policy Simulator** interaktif untuk menguji kombinasi `(user, host, path, method)`.
  - `/admin/sessions`: Monitor sesi aktif global + tombol cabut per sesi.
  - `/admin/audit-logs`: Filter & inspeksi *Audit Event* + tombol ekspor CSV/JSONL via S3.

### 7.2 Integrasi Keamanan Frontend ↔ Backend
- **No Token in Web Storage**: Tidak ada token atau password yang disimpan di `localStorage`/`sessionStorage`; seluruh autentikasi memakai cookie `HttpOnly`.
- **Proteksi CSRF**: Setiap cookie sesi disertai mekanisme CSRF token (*double-submit cookie* atau endpoint `/api/auth/csrf`) yang wajib dikirim SPA pada header `X-CSRF-Token` untuk seluruh request mutasi (`POST`, `PATCH`, `PUT`, `DELETE`), ditambah verifikasi header `Origin`/`Referer` di backend.

---

## 8. Threat Model & Matriks Mitigasi Keamanan

| Ancaman / Risiko | Vektor Serangan | Mitigasi Arsitektural di Asgard |
| :--- | :--- | :--- |
| **Header Spoofing** | Client eksternal menyisipkan `X-Asgard-User: admin` pada request. | 1) Traefik menjalankan `strip-asgard-headers` menghapus semua `X-Asgard-*` sebelum `ForwardAuth`; 2) `authResponseHeaders` menimpa ulang dari Asgard; 3) Backend apps berada di jaringan `internal: true`. |
| **Direct Access Bypass** | Penyerang mengakses port backend (Grafana/Adminer) langsung melewati Traefik. | Seluruh container Protected App tidak mem-publish `ports:` ke host dan hanya tergabung ke jaringan Docker `internal: true`. |
| **Open Redirect (`rd`)** | Penyerang mengarahkan `?rd=https://evil.com` saat mengarahkan ke `/login`. | Parser URL di `internal/auth/redirect.go` menolak skema non-HTTPS (kecuali dev flag), menolak userinfo/backslash trick, dan mewajibkan host cocok persis dengan `ASGARD_AUTH_HOST` atau host `apps` terdaftar yang aktif. |
| **Bypass ke `/api/auth/verify`** | Client memanggil endpoint verifikasi langsung dengan header `X-Forwarded-*` palsu. | `/api/auth/verify` hanya didaftarkan pada internal listener `:8081` dan tidak memiliki router publik di Traefik. |
| **Session Hijacking & Fixation** | Pencurian token di JS (XSS) atau prediksi token / reuse ID lama. | Token acak 256-bit, hanya hash SHA-256 disimpan di DB/cache, cookie `HttpOnly` + `Secure` + `SameSite=Lax`, rotasi token baru setiap login. |
| **Stale Cache Saat Offboarding** | User dinonaktifkan/sesi dicabut namun cache lokal masih mengizinkan akses. | Every revocation/deactivation wajib melakukan penghapusan aktif di `EphemeralStore` segera setelah transaksi PostgreSQL selesai. |
| **Docker Socket Privilege Escalation** | Kompromi Traefik dimanfaatkan untuk membuat container root via `docker.sock`. | Traefik berbicara ke `docker-socket-proxy` berizin *read-only* (`POST=0`), bukan langsung ke `/var/run/docker.sock`. |
| **Stored XSS via App Icon** | Upload file `.svg` berisi `<script>` sebagai ikon app. | Upload ikon divalidasi *magic bytes* dan dibatasi ke PNG/WebP/JPG/ICO maksimal 512 KB. |

---

## 9. Konfigurasi Traefik v3 & Integrasi Demo Apps

### 9.1 Static Config (`deploy/traefik/traefik.yml`)
- `providers.docker`: diarahkan ke `endpoint: "tcp://socket-proxy:2375"`, `exposedByDefault: false`, `network: internal`.
- `providers.file`: membaca `/etc/traefik/dynamic/middlewares.yml` dengan `watch: true`.
- `api.dashboard: true` (tanpa `insecure: true` — dirutekan via label Traefik sendiri ke `traefik.<domain>` memakai middleware `internal-zero-trust`).
- EntryPoints: `web` (`:80`, redirect ke `websecure`) dan `websecure` (`:443`).

### 9.2 Integrasi Demo Internal Tools
1. **Whoami (`whoami.<domain>`)**: Mencetak seluruh request headers ke layar untuk memverifikasi secara visual bahwa `X-Asgard-User`, `X-Asgard-Email`, `X-Asgard-Groups`, dan `X-Asgard-Request-Id` hadir serta header palsu dari client terhapus.
2. **Grafana (`grafana.<domain>`)**: Diaktifkan dengan:
   - `GF_AUTH_PROXY_ENABLED=true`
   - `GF_AUTH_PROXY_HEADER_NAME=X-Asgard-Email`
   - `GF_AUTH_PROXY_HEADER_PROPERTY=email`
   - `GF_AUTH_PROXY_HEADERS=Name:X-Asgard-Name Username:X-Asgard-User`
   - `GF_AUTH_PROXY_AUTO_SIGN_UP=true`
3. **Adminer (`adminer.<domain>`)**: Berjalan di jaringan `internal: true`, hanya bisa dibuka oleh group `admins` / `dba` sesuai policy RBAC Asgard.
4. **Traefik Dashboard (`traefik.<domain>`)**: Menggunakan service internal `api@internal` dengan middleware `internal-zero-trust` dan policy RBAC khusus group `admins` (*dogfooding*).
