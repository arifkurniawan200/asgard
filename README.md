# Asgard — Zero-Trust SSO Gateway untuk Internal Tools

**Asgard** adalah *Identity-Aware Access Gateway* dan *Unified App Portal* yang dibangun di atas **Go 1.24**, **React + Tailwind CSS**, dan **Traefik v3 (`ForwardAuth`)** untuk mengamankan seluruh *internal tools* (Grafana, Adminer, Prometheus, Staging Apps, dan Traefik Dashboard) dengan prinsip **Default-Deny**.

---

## Ringkasan Arsitektur

- **Edge Proxy**: **Traefik v3** melakukan terminasi HTTPS, penghapusan header spoofing (`X-Asgard-*`), *rate-limiting*, dan memanggil `ForwardAuth` ke listener internal Asgard (`:8081/api/auth/verify`).
- **Backend & Embedded UI**: Single static binary **Go 1.24 (`chi/v5`)** yang juga menyematkan frontend **React + TypeScript + Vite + Tailwind CSS** via `embed.FS`.
- **Database Sumber Kebenaran**: **PostgreSQL** (`pgx/v5`) untuk `users`, `groups`, `apps`, `policies`, `sessions`, dan `audit_logs`.
- **Pluggable Fast-Path Cache & Rate Limiter**: **SQLite** (pure-Go `modernc.org/sqlite`, mode WAL) sebagai default Fase 1 di balik antarmuka `EphemeralStore`, dan siap dialihkan ke **Redis** (`CACHE_DRIVER=redis`) untuk multi-replica HA.
- **Object Storage**: **S3-Compatible Storage** (Altare U3 / path-style) untuk menyimpan ikon aplikasi raster dan arsip ekspor audit log (CSV/JSONL) via presigned URL.
- **Isolasi Container**: Jaringan backend `internal: true` tanpa port publik dan `docker-socket-proxy` *read-only* untuk Traefik.

---

## Indeks Dokumentasi Proyek

| Dokumen | Isi & Kegunaan |
| :--- | :--- |
| [docs/PRD.md](docs/PRD.md) | Product Requirements Document: visi, persona, daftar fitur Fase 1–3, kontrak API/header, NFR, dan Acceptance Criteria MVP. |
| [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) | Cetak biru sistem & kode: topologi Docker Compose, struktur direktori Go + React, interface `port.*`, strategi cache/invalidasi, skema DDL Postgres & SQLite, dan threat model. |
| [docs/DEVELOPMENT_PLAN.md](docs/DEVELOPMENT_PLAN.md) | Pembagian milestone implementasi (M1–M5), tabel **TDD Seams**, serta perintah verifikasi standar. |
| [docs/SKILLS_AND_WORKFLOW.md](docs/SKILLS_AND_WORKFLOW.md) | Daftar *engineering skills* yang dipakai, konvensi proyek, alur kerja Red-Green TDD, dan aturan higiene secret. |
| [GLOSSARY.md](GLOSSARY.md) | Bahasa domain kanonik (*ubiquitous language*) untuk Asgard. |
| [docs/adr/](docs/adr/) | Catatan keputusan arsitektur (*Architecture Decision Records*): [0001](docs/adr/0001-golang-backend-and-embedded-spa.md), [0002](docs/adr/0002-postgres-primary-and-pluggable-sqlite-redis-ephemeral-store.md), [0003](docs/adr/0003-s3-object-storage-for-assets-and-audit-archives.md), [0004](docs/adr/0004-traefik-v3-forwardauth-and-isolated-internal-network.md). |

---

## Prasyarat & Keamanan Konfigurasi

- **Toolchain**: Go `1.24+`, Node.js `22+`, Docker Engine + Docker Compose v2+.
- **Konfigurasi Environment**:
  1. Salin template konfigurasi:
     ```bash
     cp .env.example .env
     ```
  2. Isi kredensial `DATABASE_URL`, `S3_*`, dan `ASGARD_BOOTSTRAP_ADMIN_PASSWORD` di `.env`.
  3. **Jangan pernah melakukan commit terhadap `.env`** atau menuliskan kredensial asli ke dalam kode maupun dokumentasi. File `.env` sudah masuk dalam [.gitignore](.gitignore).

---

## Status Proyek

Saat ini berada pada tahap **Perancangan & Dokumentasi Arsitektur Selesai**, siap memasuki implementasi **Milestone 1 (M1)** sesuai [docs/DEVELOPMENT_PLAN.md](docs/DEVELOPMENT_PLAN.md).
