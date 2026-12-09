# Asgard — Zero-Trust SSO Gateway untuk Internal Tools

**Asgard** adalah *Identity-Aware Access Gateway* dan *Unified App Portal* yang dibangun di atas **Go 1.26**, **React + TypeScript + Tailwind CSS v4** (ter-embed ke satu binary statis), dan **Traefik v3 (`ForwardAuth`)** untuk mengamankan seluruh *internal tools* (Grafana, Adminer, Whoami, dan Traefik Dashboard sendiri) dengan prinsip **Default-Deny**.

> **Status**: **Fase 1 (MVP, M1–M4) & Fase 2 (Zero-Trust Hardening & Enterprise Federation, M5) Selesai & Terverifikasi**. Seluruh 9 *Acceptance Criteria* MVP dan 5 *Acceptance Criteria* Fase 2 teruji otomatis.

---

## Ringkasan Arsitektur

![Ilustrasi Arsitektur Sistem Asgard](docs/assets/asgard-architecture.jpg)

- **Edge Proxy**: **Traefik v3** melakukan terminasi HTTPS, penghapusan header spoofing (`X-Asgard-*`), *rate-limiting*, dan memanggil `ForwardAuth` ke listener internal Asgard (`:8081/api/auth/verify`).
- **Backend & Embedded UI**: Single static binary **Go (`chi/v5`)** yang menyematkan **React + TypeScript + Vite + Tailwind CSS v4** via `embed.FS`.
- **Database Sumber Kebenaran**: **PostgreSQL** (`pgx/v5`, `sslmode=require`, migrasi `0001_init.sql` & `0002_phase2.sql`) untuk `users`, `groups`, `apps`, `policies`, `sessions`, `audit_logs`, `user_recovery_codes`, `oidc_providers`, `oidc_identities`, dan `service_tokens`.
- **Keamanan Lanjutan Fase 2**: Enkripsi AES-256-GCM (`ASGARD_ENCRYPTION_KEY`) untuk secret TOTP & client secret OIDC, MFA TOTP RFC 6238 + 8 recovery codes + Step-Up Auth, federasi OIDC/OAuth2 (PKCE `S256` & verifikasi JWKS RSA/ECDSA murni Go), policy berbasis CIDR/jadwal IANA/JIT expiry, serta scoped Service Tokens (`asg_...`).
- **Pluggable Fast-Path Cache & Rate Limiter**: **SQLite** (pure-Go `modernc.org/sqlite`, mode WAL) sebagai default di balik antarmuka `port.EphemeralStore`, dan dapat dialihkan ke **Redis** (`CACHE_DRIVER=redis`) untuk multi-replica HA.
- **Object Storage**: **S3-Compatible Storage** (Altare U3 / path-style) untuk ikon aplikasi raster tervalidasi *magic bytes* dan arsip ekspor audit log (CSV/JSONL) via *short-lived presigned URL*.
- **Isolasi Container**: Layanan downstream (`whoami`, `grafana`, `adminer`) ditempatkan murni pada jaringan `internal: true` tanpa port host, sementara Traefik memakai `docker-socket-proxy` *read-only*.

---

## Quickstart Menjalankan Stack Docker Compose

### 1. Prasyarat
- **Docker Engine + Docker Compose v2+**
- *(Opsional untuk pengembangan lokal tanpa Docker)*: **Go 1.26+**, **Node.js 22+**

### 2. Konfigurasi `.env`
1. Salin template konfigurasi:
   ```bash
   cp .env.example .env
   ```
2. Isi `DATABASE_URL`, kredensial `S3_*`, `ASGARD_ENCRYPTION_KEY` (wajib 32 byte dalam 64 karakter hex / base64 pada mode produksi untuk mengenkripsi secret TOTP MFA dan client secret OIDC), serta `ASGARD_BOOTSTRAP_ADMIN_PASSWORD` di `.env`.
3. Untuk mencoba demo lengkap secara instan (*whoami*, *grafana*, *adminer*, *traefik dashboard*, plus user QA non-admin `qauser` / `qa-demo-password`), aktifkan di `.env`:
   ```env
   ASGARD_SEED_DEMO=true
   ```
   > **Keamanan**: Jangan pernah melakukan commit terhadap `.env` atau menyalakan `ASGARD_SEED_DEMO=true` di lingkungan produksi.

### 3. Jalankan Stack
- **Mode Default (`SQLite WAL` cache)**:
  ```bash
  make up
  ```
- **Mode Multi-Replica / Redis (`CACHE_DRIVER=redis` di `.env`)**:
  ```bash
  docker compose -f deploy/docker-compose.yml --profile redis up -d --build
  ```

### 4. URL Layanan Demo (`*.asgard.localhost`)
| Layanan | URL | Akses Demo Default |
| :--- | :--- | :--- |
| **Asgard Login & App Portal** | `https://auth.asgard.localhost` | Semua user aktif |
| **Asgard Admin Console** | `https://auth.asgard.localhost/admin` | Superadmin (`admins`) |
| **Whoami Header Inspector** | `https://whoami.asgard.localhost` | `admins` & `qa` (GET allowed, DELETE denied) |
| **Grafana (Auth Proxy SSO)** | `https://grafana.asgard.localhost` | `admins` & `qa` (auto-login tanpa form Grafana) |
| **Adminer DB Console** | `https://adminer.asgard.localhost` | Hanya `admins` (`qa` ditolak `403`) |
| **Traefik Dashboard (Dogfooded)** | `https://traefik.asgard.localhost` | Hanya `admins` (`qa` ditolak `403`) |

---

## Fitur Keamanan Fase 2 (M5)

- **TOTP MFA, Recovery Codes & Step-Up Auth**: Aktivasi authenticator app via QR Code di `/portal`, 8 *recovery codes* sekali pakai, proteksi anti-replay per window 30 detik, serta kebijakan `require_recent_mfa_seconds` dengan prompt `/mfa-step-up` (browser `302`) dan `step_up_mfa_required` (API `403`).
- **Upstream OIDC / OAuth2 Federation**: Konfigurasi IdP di `/admin/oidc-providers`, PKCE `S256`, binding cookie `HttpOnly`, validasi JWKS asimetris murni Go (`RS256`–`ES384`), *JIT user provisioning*, dan pemetaan grup.
- **Context-Aware Policies & JIT Access**: Pembatasan rule per `allowed_cidrs`, `time_window` (hari, jam `HH:MM`, zona waktu IANA), masa kedaluwarsa grant JIT (`expires_at`), serta simulasi kontekstual di `/admin/simulator`.
- **Scoped Service Tokens**: Token non-interaktif berprefiks `asg_...` via `Authorization: Bearer` atau `X-Asgard-Token` pada `/admin/service-tokens` dengan scope app/path/method/CIDR ketat dan pencabutan instan.

---

## Pengujian & Verifikasi

```bash
# Jalankan seluruh unit, contract (Memory/SQLite/Redis), dan Acceptance Criteria Fase 1 + Fase 2
make test

# Static analysis & validasi Docker Compose (mode SQLite + Redis profile)
make vet && make compose-config

# Build frontend React + single static Go binary (`bin/asgard`)
make build

# Uji E2E terhadap stack Docker Compose yang sedang berjalan
make verify-e2e
```

---

## Indeks Dokumentasi Proyek

| Dokumen | Isi & Kegunaan |
| :--- | :--- |
| [docs/PRD.md](docs/PRD.md) | Product Requirements Document: visi, persona, daftar fitur Fase 1–3, kontrak API/header, NFR, dan Acceptance Criteria MVP. |
| [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) | Cetak biru sistem & kode: topologi Docker Compose, struktur direktori Go + React, interface `port.*`, strategi cache/invalidasi, skema DDL Postgres & SQLite, dan threat model. |
| [docs/DEPLOY.md](docs/DEPLOY.md) | Panduan deploy gratis 1-perintah (Oracle Cloud Always Free / GCP `e2-micro` + Let's Encrypt, Cloudflare Tunnel, Render/Koyeb) memakai [`scripts/deploy.sh`](scripts/deploy.sh). |
| [docs/DEVELOPMENT_PLAN.md](docs/DEVELOPMENT_PLAN.md) | Pembagian milestone implementasi (M1–M5), tabel **TDD Seams**, serta status verifikasi. |
| [docs/SKILLS_AND_WORKFLOW.md](docs/SKILLS_AND_WORKFLOW.md) | Daftar *engineering skills* yang dipakai, konvensi proyek, alur kerja Red-Green TDD, dan aturan higiene secret. |
| [GLOSSARY.md](GLOSSARY.md) | Bahasa domain kanonik (*ubiquitous language*) untuk Asgard. |
| [docs/adr/](docs/adr/) | Catatan keputusan arsitektur (*Architecture Decision Records*): [0001](docs/adr/0001-golang-backend-and-embedded-spa.md), [0002](docs/adr/0002-postgres-primary-and-pluggable-sqlite-redis-ephemeral-store.md), [0003](docs/adr/0003-s3-object-storage-for-assets-and-audit-archives.md), [0004](docs/adr/0004-traefik-v3-forwardauth-and-isolated-internal-network.md). |
