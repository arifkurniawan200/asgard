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

---

## 2. Roadmap Fase 1 — MVP (Core Zero-Trust Gateway)

### Milestone 1 (M1): Fondasi Proyek, Migrasi DB, Config & Traefik Starter
- **Target Slices**:
  1. Inisialisasi `go.mod`, paket `internal/config` (validasi ketat env `.env`), `internal/domain`, `internal/port`, dan `internal/observability` (`slog` JSON).
  2. Implementasi runner migrasi PostgreSQL + `adapter/postgres` dasar (`Ping`, `Healthcheck`) dan verifikasi koneksi ke PostgreSQL + S3 bucket.
  3. Implementasi `adapter/cache/sqlite` (WAL mode) + `adapter/cache/redis` + `cache/factory.go` dan **EphemeralStore Contract Test Suite**.
  4. Setup awal `deploy/docker-compose.yml`, `deploy/Dockerfile`, konfigurasi Traefik v3 (`traefik.yml`, `middlewares.yml`), `docker-socket-proxy`, jaringan `internal: true`, dan container `whoami` + stub internal listener `:8081`.
- **Verifikasi M1**:
  - `go test -race ./internal/config/... ./internal/adapter/cache/...` lulus.
  - `docker compose up` menyalakan Traefik v3 + Asgard (`/healthz`, `/readyz` hijau) + `whoami` di jaringan terisolasi.

### Milestone 2 (M2): Auth Engine, Session Cache, RBAC Policy & Audit Logs
- **Target Slices**:
  1. **Policy Evaluator** (`internal/policy`): *default-deny*, *explicit-deny-wins*, wildcard path/method matching, bypass paths, dan `Simulate`.
  2. **Redirect Validator & Token/Password Utils** (`internal/auth`): Argon2id, SHA-256 opaque session token, strict `?rd=` validation.
  3. **Auth Service & ForwardAuth Gate**: `Login`, `Logout`, `VerifyForwardAuth` (browser `302` vs API `401` vs policy `403` vs `200` + `X-Asgard-*`), rate limiter login, active cache invalidation, *fail-closed*, dan `audit_logs`.
  4. **Dual HTTP Listeners** (`:8080` public auth endpoints + CSRF guard; `:8081` internal `/api/auth/verify`).
  5. Bootstrap Superadmin otomatis saat startup jika tabel `users` masih kosong.
- **Verifikasi M2**:
  - Seluruh test pada Seam 1, 2, 3, 4, dan 7 lulus (`go test -race ./...`).
  - Uji `curl` ke Traefik membuktikan redirect `302`, `401` JSON, `403` default-deny, `200` dengan header `X-Asgard-*` di `whoami`, dan header palsu client terhapus.

### Milestone 3 (M3): Embedded SPA — Login, App Portal & Admin Console
- **Target Slices**:
  1. Setup `web/` (React + TypeScript + Vite + Tailwind CSS + `web/embed.go`).
  2. Implementasi `admin.Service` (`Users`, `Groups`, `Apps`, `Policies`, `Policy Simulator`, `Sessions + Revoke`, `Audit Log Query`, `S3 Icon Upload`, `S3 Audit Export`).
  3. Halaman Frontend:
     - `/login` & `/access-denied`
     - `/portal` (App Launcher terfilter policy + ganti password + sesi pribadi)
     - `/admin/*` (Users, Groups, Apps + upload ikon, Policies, Simulator, Active Sessions, Audit Logs + Export CSV/JSONL).
- **Verifikasi M3**:
  - `cd web && npm run build` sukses dan aset ter-embed ke binary Go.
  - `go test -race ./...` dan `go vet ./...` lulus.
  - Seluruh alur CRUD, upload ikon S3, ekspor audit S3, simulasi policy, dan *instant session revocation* terverifikasi end-to-end.

### Milestone 4 (M4): Integrasi Internal Tools, Dogfooding & Hardening Verification
- **Target Slices**:
  1. Tambahkan layanan **Grafana** (dikonfigurasi dengan `GF_AUTH_PROXY_*` + provisioning) dan **Adminer** ke `deploy/docker-compose.yml` di jaringan `internal: true`.
  2. Aktifkan routing **Traefik Dashboard (`traefik.<domain>`)** di belakang middleware `internal-zero-trust` (*dogfooding*, khusus group `admins`).
  3. Seed demo default non-destruktif (opsional mode dev) + skrip uji keamanan otomatis memvalidasi ke-9 *Acceptance Criteria* MVP pada [PRD.md](PRD.md).
  4. Dual-axis Code Review (`Standards` & `Spec`) dan finalisasi dokumentasi pengguna di `README.md`.
- **Verifikasi M4**:
  - Semua 9 Acceptance Criteria MVP di [PRD.md](PRD.md) lulus 100%.

---

## 3. Roadmap Fase 2 — Hardening & Enterprise Federation (Terpisah Setelah MVP)

Milestone **M5** baru dikerjakan setelah seluruh M1–M4 stabil dan diverifikasi:
1. **TOTP MFA + Recovery Codes & Step-Up Auth**: Enkripsi secret TOTP di DB, penanda `mfa_verified_at` pada `sessions`, dan atribut `require_recent_mfa_seconds` pada `policies`.
2. **Upstream OIDC / OAuth2 Federation**: PKCE `S256`, validasi `state` & `nonce`, pemetaan klaim grup ke `groups` Asgard.
3. **Context-Aware Policies & JIT Access**: Evaluasi CIDR client (`X-Forwarded-For` terpercaya), *time-window*, dan *expiring policy grants*.
4. **Scoped Service Tokens**: Token API non-interaktif (`Authorization: Bearer asg_...`) dengan hash terpisah dan scope app/path/method ketat.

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
