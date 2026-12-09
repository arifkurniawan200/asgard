# Rencana Implementasi & Strategi TDD — Asgard

Dokumen ini merinci pembagian **Milestone Fase 1 (MVP)** dan **Fase 2 (Hardening & Federation)** dalam bentuk irisan vertikal (*vertical slices*), daftar **TDD Seams** yang disepakati sebelum menulis kode, serta perintah verifikasi untuk setiap milestone.

---

## 1. Pre-Agreed TDD Seams (Wajib Disepakati Sebelum Coding)

Mengacu pada skill `tdd` dan `codebase-design`, seluruh pengujian otomatis difokuskan pada batas publik (*seams*) berikut:

| No | Nama Seam | Lokasi / Interface | Apa yang Ditangkap (*What it Catches*) | Apa yang Terlewat (*What it Misses*) |
| :-: | :--- | :--- | :--- | :--- |
| **1** | **Policy Evaluator Seam** | `policy.Evaluate(subject, appBundle, path, method)` (`internal/policy`) | Logika **default-deny**, *explicit-deny-wins*, prioritas policy, pencocokan glob/prefix path, filter HTTP method, status app disabled, dan bypass paths. | Parsing HTTP header dari Traefik atau query SQL dari database. |
| **2** | **Redirect Validator Seam** | `auth.ValidateRedirectURL(rawRD, authHost, allowedApps)` (`internal/auth`) | Serangan *open-redirect* (`https://evil.com`, `//evil.com`, `@` userinfo, backslash, skema `javascript:`/`data:`, host app nonaktif). | Perilaku browser saat mengikuti header `Location`. |
| **3** | **Auth & ForwardAuth Service Seam** | `auth.Service.{Login,Logout,Verify}` dengan in-memory `PrimaryStore` & `EphemeralStore` (`internal/auth`) | Alur `302` vs `401` vs `403` vs `200`, hashing Argon2id, brute-force rate limit, rotasi token, injeksi `X-Asgard-*`, active cache invalidation saat revoke, dan perilaku *fail-closed* saat store error. | Kueri SQL asli PostgreSQL/SQLite, TLS networking, dan routing Traefik. |
| **4** | **EphemeralStore Contract Seam** | Shared contract test suite dijalankan terhadap adapter **SQLite WAL**, **Redis**, dan **Memory** (`internal/adapter/cache`) | Parity penuh antar driver (`CACHE_DRIVER=sqlite` vs `redis`): TTL kedaluwarsa, `DeleteCachedSessionsByUser`, invalidasi bundle host, dan akurasi `AllowRate` di bawah konkurensi (`-race`). | Kegagalan jaringan Redis jarak jauh atau disk penuh di OS produksi. |
| **5** | **PostgreSQL PrimaryStore Seam** | Integration tests terhadap Postgres schema (`internal/adapter/postgres`, opsional build tag `integration`) | Kebenaran DDL migrasi, constraint unik/FK, paginasi audit logs, serta konsistensi query `GetSessionByTokenHash` dan `RevokeAllUserSessions`. | Latensi jaringan WAN di luar test container/instance. |
| **6** | **ObjectStore & Icon/Export Seam** | `admin.Service.{UploadAppIcon,ExportAuditLogs}` + S3 memory fake & S3 integration check (`internal/admin`) | Penolakan file > 512 KB, penolakan SVG/executable berdasarkan *magic bytes*, pembersihan ikon lama, serta format CSV/JSONL dan presigned URL ekspor. | Kebijakan bucket/CORS di sisi server S3 Altare U3. |
| **7** | **HTTP Server Security Seam** | `httptest` terhadap router publik (`:8080`) dan internal (`:8081`) (`internal/adapter/httpserver`) | Keterisolasian `/api/auth/verify` (tidak pernah ada di `:8080`), penegakan CSRF & `Origin` check pada mutasi, RBAC Superadmin pada `/api/admin/*`, serta atribut cookie aman. | Konfigurasi middleware Traefik v3 dan isolasi jaringan Docker. |
| **8** | **Docker Compose + Traefik E2E Seam** | Skrip verifikasi `curl` terhadap stack Docker hidup (`deploy/docker-compose.yml`) | Integrasi nyata Traefik v3 (`strip-asgard-headers` + `ForwardAuth` + `internal: true`), auto-login Grafana, proteksi Adminer & Traefik Dashboard. | Beban trafik ribuan request/detik jangka panjang. |
| **9** | **Crypto & TOTP/MFA Seam** | `auth.SecretBox` & `auth.Service` MFA (`internal/auth/crypto.go`, `totp.go`, `mfa.go`) | Enkripsi AES-256-GCM secret TOTP/OIDC, validasi RFC 6238, blokir replay per time-step via `ConsumeKV`, 8 recovery codes sekali pakai, dan Step-Up MFA. | Kesiapan jam NTP pada perangkat authenticator pengguna. |
| **10** | **Context-Aware Policy Seam** | `policy.EvaluateWithContext` & `policy.SimulateWithContext` (`internal/policy/context.go`) | Validasi & pencocokan CIDR IPv4/IPv6 (`X-Forwarded-For`), *time-window* lintas hari/zona waktu IANA, kedaluwarsa grant JIT (`expires_at`), serta simulasi kontekstual. | Pemalsuan header IP jika reverse proxy tidak mengonfigurasi trusted proxy. |
| **11** | **OIDC Federation & JWKS Seam** | `auth.FetchOIDCDiscovery`, `VerifyIDToken`, `CompleteOIDCCallback` (`internal/auth/oidc_jwt.go`, `oidc.go`) | PKCE `S256`, binding cookie `HttpOnly` + validasi `state`/`nonce`, verifikasi tanda tangan RSA/ECDSA JWKS murni Go (menolak `alg:none`/`HS256`), JIT provisioning, dan pemetaan grup. | Ketersediaan upstream IdP eksternal di jaringan publik. |
| **12** | **Service Token & Phase 2 E2E Seam** | `auth.verifyServiceToken` + `phase2_acceptance_test.go` (`internal/adapter/httpserver`) | Ekstraksi `Authorization: Bearer asg_...` & `X-Asgard-Token`, pembatasan app/path/method/CIDR, respons `401` (bukan `302`), invalidasi cache instan saat revoke, dan alur UI Fase 2. | Rotasi token otomatis oleh konsumen CI/CD eksternal. |

---

## 2. Roadmap Fase 1 — MVP (Core Zero-Trust Gateway)

### Milestone 1 (M1): Fondasi Proyek, Migrasi DB, Config & Traefik Starter — **SELESAI**
- **Target Slices**:
  1. Inisialisasi `go.mod`, paket `internal/config` (validasi ketat env `.env`), `internal/domain`, `internal/port`, dan `internal/observability` (`slog` JSON).
  2. Implementasi runner migrasi PostgreSQL + `adapter/postgres` dasar (`Ping`, `Healthcheck`) dan verifikasi koneksi ke PostgreSQL + S3 bucket.
  3. Implementasi `adapter/cache/sqlite` (WAL mode) + `adapter/cache/redis` + `cache/factory.go` dan **EphemeralStore Contract Test Suite**.
  4. Setup awal `deploy/docker-compose.yml`, `deploy/Dockerfile`, konfigurasi Traefik v3 (`traefik.yml`, `middlewares.yml`), `docker-socket-proxy`, jaringan `internal: true`, dan container `whoami` + stub internal listener `:8081`.
- **Verifikasi M1**:
  - `go test -race ./internal/config/... ./internal/adapter/cache/...` lulus.
  - `docker compose config` valid dan binary statis terbangun bersih.

### Milestone 2 (M2): Auth Engine, Session Cache, RBAC Policy & Audit Logs — **SELESAI**
- **Target Slices**:
  1. **Policy Evaluator** (`internal/policy`): *default-deny*, *explicit-deny-wins*, wildcard path/method matching, bypass paths, dan `Simulate`.
  2. **Redirect Validator & Token/Password Utils** (`internal/auth`): Argon2id, SHA-256 opaque session token, strict `?rd=` validation.
  3. **Auth Service & ForwardAuth Gate**: `Login`, `Logout`, `VerifyForwardAuth` (browser `302` vs API `401` vs policy `403` vs `200` + `X-Asgard-*`), rate limiter login, active cache invalidation, *fail-closed*, dan `audit_logs`.
  4. **Dual HTTP Listeners** (`:8080` public auth endpoints + CSRF guard; `:8081` internal `/api/auth/verify`).
  5. Bootstrap Superadmin otomatis saat startup jika tabel `users` masih kosong.
- **Verifikasi M2**:
  - Seluruh test pada Seam 1, 2, 3, 4, dan 7 lulus (`go test -race ./...`).

### Milestone 3 (M3): Embedded SPA — Login, App Portal & Admin Console — **SELESAI**
- **Target Slices**:
  1. Setup `web/` (React + TypeScript + Vite + Tailwind CSS v4 + `web/embed.go`).
  2. Implementasi `admin.Service` (`Users`, `Groups`, `Apps`, `Policies`, `Policy Simulator`, `Sessions + Revoke`, `Audit Log Query`, `S3 Icon Upload`, `S3 Audit Export`).
  3. Halaman Frontend:
     - `/login` & `/access-denied`
     - `/portal` (App Launcher terfilter policy + ganti password + sesi pribadi)
     - `/admin/*` (Users, Groups, Apps + upload ikon S3, Policies, Simulator, Active Sessions, Audit Logs + Export CSV/JSONL S3).
- **Verifikasi M3**:
  - `npm run typecheck && npm run build` sukses dan aset ter-embed ke binary Go.
  - `go test -race ./...` dan `go vet ./...` lulus.

### Milestone 4 (M4): Integrasi Internal Tools, Dogfooding & Hardening Verification — **SELESAI**
- **Target Slices**:
  1. Tambahkan layanan **Grafana** (`deploy/grafana/grafana.ini` + `GF_AUTH_PROXY_*`), **Adminer**, dan profil opsional **Redis** (`--profile redis`) ke `deploy/docker-compose.yml` di jaringan `internal: true`.
  2. Aktifkan routing **Traefik Dashboard (`traefik.<domain>`)** di belakang middleware `internal-zero-trust` (*dogfooding*, khusus group `admins`).
  3. Seed demo idempoten opt-in (`ASGARD_SEED_DEMO=true` di `internal/admin/seed.go`), suite uji penuh ke-9 *Acceptance Criteria* MVP (`internal/adapter/httpserver/acceptance_test.go`), dan skrip uji live `scripts/verify-e2e.sh`.
  4. Finalisasi dokumentasi pengguna di `README.md`.
- **Verifikasi M4**:
  - Semua 9 Acceptance Criteria MVP di [PRD.md](PRD.md) lulus 100% pada `go test -race ./...` dengan SQLite WAL nyata.

---

## 3. Roadmap Fase 2 — Hardening & Enterprise Federation

### Milestone 5 (M5): Zero-Trust Hardening & Enterprise Federation — **SELESAI**
- **Target Slices**:
  1. **TOTP MFA + Recovery Codes & Step-Up Auth (`F2.1`)**: Enkripsi AES-256-GCM (`SecretBox` / `ASGARD_ENCRYPTION_KEY`), TOTP RFC 6238 + replay guard, 8 *recovery codes* sekali pakai, login 2-tahap, penanda `mfa_verified_at` pada `sessions`, dan atribut `require_recent_mfa_seconds` pada `policies` (`302 /mfa-step-up` / `403 step_up_mfa_required`).
  2. **Upstream OIDC / OAuth2 Federation (`F2.2`)**: Migrasi `0002_phase2.sql` (`oidc_providers`, `oidc_identities`), PKCE `S256`, `state` + `HttpOnly` bind cookie + `nonce`, verifikasi JWT RSA/ECDSA JWKS murni Go (menolak `alg:none`/`HS256`), *JIT provisioning*, dan pemetaan klaim grup.
  3. **Context-Aware Policies & JIT Access (`F2.3`)**: Evaluasi CIDR client (`allowed_cidrs`), *time-window* (`time_window` dengan hari, jam `HH:MM`, zona waktu IANA, termasuk rentang lintas tengah malam), *expiring policy grants* (`expires_at`), filter app portal kontekstual, serta Simulator Fase 2.
  4. **Scoped Service Tokens (`F2.4`)**: Token API non-interaktif (`Authorization: Bearer asg_...` & `X-Asgard-Token`) dengan hash SHA-256 terpisah, scope app/path/method/CIDR ketat, serta invalidasi cache instan saat pencabutan.
  5. **Embedded React UI Fase 2**: Halaman `/mfa-step-up`, kontrol MFA + QR TOTP + recovery codes di `/portal`, manajemen MFA user, OIDC Providers (`/admin/oidc-providers`), Service Tokens (`/admin/service-tokens`), serta form policy & simulator kontekstual.
- **Verifikasi M5**:
  - Seluruh unit, contract (Memory/SQLite/Redis), dan 5 Acceptance Criteria Fase 2 (`TestPhase2AcceptanceCriteria_P2AC1_To_P2AC5`) lulus 100% di bawah `go test -race -v ./...`.

---

## 4. Referensi Perintah Verifikasi Standar

```bash
# Backend unit, contract & security seam tests (tanpa bergantung Postgres/S3 remote)
go test -race -v ./...

# Static analysis Go
go vet ./...

# Build frontend & verify TypeScript
cd web && npm ci && npm run typecheck && npm run build

# Build single static binary dengan SPA ter-embed
CGO_ENABLED=0 go build -o bin/asgard ./cmd/asgard

# Build & jalankan stack Docker Compose lengkap
docker compose -f deploy/docker-compose.yml up -d --build
```
