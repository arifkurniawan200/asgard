# Product Requirements Document (PRD): Asgard — Zero-Trust SSO Gateway untuk Internal Tools

---

## 1. Metadata Dokumen & Ringkasan Eksekutif

| Atribut | Detail |
| :--- | :--- |
| **Nama Produk** | **Asgard** (Zero-Trust SSO Gateway & Identity-Aware Access Portal) |
| **Versi Dokumen** | `v1.1.0` |
| **Status** | Terkunci untuk Implementasi Fase 1 (MVP) |
| **Tanggal** | 2026-12-08 |
| **Use Case Utama** | Centralize Authentication, RBAC Authorization & Auditing untuk Internal Tools di belakang **Traefik v3** (`ForwardAuth`) |

### 1.1 Visi Produk
Menyediakan **satu gerbang identitas (Identity-Aware Proxy)** yang ringan, *self-hosted*, dan aman secara *default* (*secure-by-default*) untuk melindungi seluruh aplikasi internal perusahaan maupun infrastruktur *homelab* (seperti Grafana, Prometheus, Adminer/pgAdmin, MinIO, Portainer, Traefik Dashboard, dan Staging Apps) tanpa perlu memodifikasi kode sumber masing-masing aplikasi target.

### 1.2 Latar Belakang & Masalah yang Diselesaikan
Dalam ekosistem infrastruktur modern, tim engineering mengoperasikan puluhan *internal tools* dengan karakter keamanan yang sangat beragam:
1. **Credential Sprawl & Kelelahan Login**: Developer harus mengingat atau menyimpan banyak akun lokal berbeda untuk Grafana, DB Admin, Queue Dashboard, CI runner, dan Staging URL.
2. **Aplikasi Tanpa Autentikasi atau Proteksi Lemah**: Banyak *internal tool* (misalnya Prometheus UI, Redis Insight, Traefik Dashboard, atau *debug endpoints*) tidak memiliki sistem login bawaan yang memadai atau hanya mengandalkan `BasicAuth` statis.
3. **Proses Offboarding yang Lambat & Berisiko**: Ketika ada anggota tim yang keluar atau berpindah divisi, admin harus mencabut akses satu per satu di berbagai aplikasi—rentan ada akses yang tertinggal (*orphaned accounts*).
4. **Ketidakadaan Audit Trail Terpusat**: Sulit melacak siapa mengakses aplikasi apa, dari IP mana, kapan waktunya, dan apakah akses tersebut diizinkan atau ditolak.
5. **Risiko Keterbukaan Jaringan Internal**: Mengandalkan VPN semata (*perimeter security*) tidak lagi cukup; jika satu layanan atau sesi kompromi, akses lateral menjadi mudah tanpa *Zero-Trust enforcement* per-request.

### 1.3 Tujuan Produk (Product Goals)
- **Zero-Trust Edge Enforcement**: Setiap request HTTP/HTTPS menuju aplikasi internal wajib diverifikasi identitas dan otorisasinya oleh Asgard melalui middleware `ForwardAuth` Traefik v3 sebelum diteruskan ke backend.
- **Single Sign-On & Unified Portal**: Satu kali login di `auth.<domain>` membuka seluruh aplikasi yang diizinkan, lengkap dengan halaman *App Launcher* yang hanya menampilkan layanan sesuai hak akses user.
- **Instant Revocation & RBAC Granular**: Kontrol akses berbasis Group/Role hingga level host, path prefix, dan HTTP method (`GET`, `POST`, `DELETE`, dll.), serta pencabutan sesi seketika.
- **Turnkey & Dogfooding**: Siap dijalankan melalui `docker-compose` dengan isolasi jaringan internal, `docker-socket-proxy` *read-only*, dan Traefik Dashboard sendiri dilindungi di belakang Asgard.

---

## 2. Target Pengguna & Persona

### 2.1 Platform / DevOps Engineer (Admin)
- **Profil**: Pengelola infrastruktur container/Kubernetes, Traefik reverse proxy, dan akses operasional tim.
- **Jobs-to-be-Done**:
  - Mengamankan aplikasi internal baru hanya dengan menambahkan label/middleware Traefik tanpa menulis auth di backend aplikasi.
  - Mengatur kebijakan akses per tim (misalnya tim QA hanya boleh ke Staging, tim SRE boleh ke Prometheus/Grafana, DBA ke Adminer).
  - Menguji aturan policy terlebih dahulu melalui simulator sebelum berdampak ke tim.
  - Mencabut seluruh sesi aktif seorang user dalam satu klik saat proses *offboarding* atau insiden keamanan.

### 2.2 Developer / QA / Engineer (End User)
- **Profil**: Pengguna harian *internal tools* (monitoring, log viewer, database admin, staging web).
- **Jobs-to-be-Done**:
  - Login sekali saja melalui halaman SSO Asgard yang cepat dan bersih.
  - Melihat daftar seluruh tools internal yang berhak diakses dari satu halaman portal tanpa perlu menghafal banyak URL atau subdomain.
  - Langsung masuk ke aplikasi target (misalnya Grafana otomatis mengenali identitas user via header proxy) tanpa login ulang.

### 2.3 Security Engineer / Auditor
- **Profil**: Penanggung jawab kepatuhan keamanan (*compliance*), audit akses, dan investigasi insiden.
- **Jobs-to-be-Done**:
  - Mengaudit log akses terpusat (siapa mengakses endpoint sensitif, kapan, dan dari IP mana).
  - Memastikan prinsip **default-deny**, pencegahan *header spoofing*, dan isolasi jaringan berjalan konsisten di seluruh layanan internal.

---

## 3. Arsitektur Sistem & Alur Traefik `ForwardAuth`

### 3.1 Diagram Arsitektur High-Level

```text
                             [ Client / Browser / CLI ]
                                         │
                             HTTPS (:443) / HTTP (:80)
                                         ▼
┌────────────────────────────────────────────────────────────────────────────────┐
│                      TRAEFIK v3 (Edge Router & Proxy)                          │
│                                                                                │
│  EntryPoints:                                                                  │
│   • web (:80) ──▶ RedirectScheme permanent to websecure (:443)                 │
│   • websecure (:443, TLS / ACME)                                               │
│                                                                                │
│  Middleware Chain (Protected Internal Apps):                                   │
│   1. security-headers   (HSTS, X-Frame-Options, X-Content-Type-Options)        │
│   2. strip-asgard-hdrs  (Hapus paksa header X-Asgard-* dari client luar)       │
│   3. rate-limit         (Proteksi brute-force & abuse di edge)                 │
│   4. ip-allowlist       (Opsional: filter CIDR VPN / IP kantor)                │
│   5. asgard-forwardauth ──▶ http://asgard:8081/api/auth/verify                 │
└──────────┬────────────────────────────────────────────────────────┬────────────┘
           │ (1) Cek AuthN + AuthZ                                  │ (2) Jika 200 OK,
           ▼                                                        │     teruskan request +
┌──────────────────────────────┐                                    │     trusted headers
│      ASGARD AUTH ENGINE      │                                    ▼
│  • :8081 /api/auth/verify    │                  ┌──────────────────────────────────┐
│  • :8080 Auth UI & Portal    │                  │    ISOLATED INTERNAL NETWORK     │
│  • :8080 Admin & Simulator   │                  │    (internal: true, no public)   │
│  • Policy Evaluator (RBAC)   │                  │                                  │
└───────┬──────────────┬───────┘                  │  • Grafana (Auth Proxy SSO)      │
        │              │                          │  • Adminer (DB Web Admin)        │
        ▼              ▼                          │  • Prometheus / Whoami Inspector │
┌──────────────┐ ┌──────────────┐ ┌─────────────┐ │  • Traefik Dashboard (Dogfooded) │
│ External PG  │ │ Ephemeral    │ │ S3 Storage  │ │  • Staging Applications          │
│ (Source of   │ │ Store        │ │ (Altare U3) │ └──────────────────────────────────┘
│  Truth:      │ │ (Default:    │ │             │
│  Users,Apps, │ │  SQLite WAL; │ │ • App Icons │ ┌──────────────────────────────────┐
│  Policies,   │ │  Pluggable   │ │ • Audit     │ │ docker-socket-proxy (Read-Only)  │
│  Sessions,   │ │  to Redis)   │ │   Exports   │ │ Akses aman metadata Docker       │
│  Audit Logs) │ └──────────────┘ └─────────────┘ └──────────────────────────────────┘
└──────────────┘
```

### 3.2 Alur Request `ForwardAuth` Step-by-Step

Ketika user mengakses URL internal terproteksi, misalnya `https://grafana.internal.company.com/dashboards?orgId=1`:

1. **Sanitasi Edge & Pre-Checks (Traefik)**:
   - Trafik `:80` dialihkan permanen ke `:443`.
   - Traefik menghapus seluruh header `X-Asgard-*` yang mungkin disisipkan oleh client eksternal (*anti-spoofing*) sebelum memanggil Asgard.
   - Rate limiter dan (opsional) `IPAllowList` Traefik dievaluasi.
2. **Permintaan Verifikasi ke Asgard**:
   - Traefik mengirim sub-request `GET http://asgard:8081/api/auth/verify` pada listener internal Asgard dengan meneruskan header konteks request asli:
     - `X-Forwarded-Method` (`GET`, `POST`, dll.)
     - `X-Forwarded-Proto` (`https`)
     - `X-Forwarded-Host` (`grafana.internal.company.com`)
     - `X-Forwarded-Uri` (`/dashboards?orgId=1`)
     - `X-Forwarded-For` (IP client asli)
     - `Cookie` (berisi session cookie domain `.internal.company.com`)
     - `Authorization` (jika ada token API/service pada Fase 2)
3. **Evaluasi di Asgard Auth Engine**:
   - **Kasus A — Tidak Terautentikasi (Tidak ada cookie / sesi kedaluwarsa / sesi dicabut)**:
     - Jika request berasal dari **Browser** (terdeteksi dari header `Accept` mengandung `text/html` dan bukan `X-Requested-With: XMLHttpRequest`):
       Asgard membalas `302 Found` dengan header `Location: https://auth.internal.company.com/login?rd=<encoded_target_url>`. Parameter `rd` (*redirect destination*) divalidasi ketat agar hanya menerima skema HTTPS dan host yang terdaftar di whitelist domain internal (*anti-open-redirect*).
     - Jika request berupa **API / AJAX / Non-Browser** (`Accept: application/json`, `fetch`, `curl`):
       Asgard membalas `401 Unauthorized` dengan payload JSON terstruktur agar SPA/API client tidak menerima HTML halaman login.
     - Event dicatat ke audit log sebagai `AUTH_DENIED_UNAUTHENTICATED`.
   - **Kasus B — Terautentikasi, namun Policy Menolak (`403 Forbidden`)**:
     - Sesi valid, tetapi user/group tidak memiliki aturan `allow` yang cocok untuk kombinasi `(host, path, method)`, atau terkena aturan `deny` eksplisit, atau tidak ada aturan yang cocok (**default-deny**).
     - Asgard membalas `403 Forbidden`: untuk browser ditampilkan halaman *Access Denied* yang informatif (lengkap dengan `Request ID` untuk eskalasi ke admin); untuk API client dikembalikan JSON error `403`.
     - Event dicatat ke audit log sebagai `ACCESS_DENIED_POLICY`.
   - **Kasus C — Terautentikasi & Policy Mengizinkan (`200 OK`)**:
     - Asgard membalas `200 OK` disertai header identitas tepercaya (`X-Asgard-User`, `X-Asgard-Email`, `X-Asgard-Name`, `X-Asgard-Groups`, `X-Asgard-Request-Id`).
     - Traefik menyalin daftar header yang dikonfigurasi pada `authResponseHeaders` ke request asli, menimpa nilai lama jika ada, lalu meneruskan request ke aplikasi downstream (misalnya Grafana).
     - Event dicatat ke audit log sebagai `ACCESS_ALLOWED`.
4. **Auto-Login di Aplikasi Downstream**:
   - Aplikasi yang mendukung *Reverse Proxy Authentication* (seperti Grafana `auth.proxy`) membaca `X-Asgard-User` / `X-Asgard-Email` dan otomatis masuk ke akun user yang sesuai tanpa prompt login tambahan.

---

## 4. Daftar Fitur Lengkap (Feature Breakdown)

### Fase 1 — MVP (Core Zero-Trust Gateway)

#### `F1.1` Traefik ForwardAuth Engine (`/api/auth/verify`)
- Endpoint verifikasi berlatensi rendah yang memproses header `X-Forwarded-*` dari Traefik v3.
- Deteksi cerdas tipe client (*Browser navigation* vs *API/XHR/Fetch*) untuk membedakan respons `302 Redirect` vs `401 Unauthorized`.
- Penyuntikan header identitas standar (`authResponseHeaders`) hanya saat status `200 OK`.
- Dukungan *Request ID* unik per verifikasi untuk korelasi antara log Traefik, log Asgard, dan log aplikasi backend.

#### `F1.2` Centralized Authentication & Server-Side Session Management
- Halaman login terpusat (`https://auth.<domain>/login`) yang bersih, responsif, dan mendukung redirect kembali ke URL asal (`rd`) pasca-login.
- Hashing password menggunakan **Argon2id** dengan parameter memori dan iterasi sesuai standar OWASP.
- Manajemen sesi berbasis **server-side opaque token** (>= 256-bit cryptographically random) yang hanya disimpan dalam bentuk **hash (SHA-256)** di PostgreSQL dan cache lokal (`SQLite WAL` default, dapat diganti ke `Redis` via konfigurasi), serta dikirim ke browser dalam cookie `HttpOnly`, `Secure`, `SameSite=Lax` pada parent domain (misal `.asgard.localhost`).
- **Session Rotation**: ID sesi dirotasi otomatis saat login untuk mencegah *session fixation*.
- **Instant Revocation**: Admin dapat memutus satu sesi atau seluruh sesi milik seorang user kapan saja (commit ke PostgreSQL + invalidasi aktif ke cache seketika).
- **Brute-Force Protection**: Pembatasan percobaan login gagal per IP dan per email/username melalui rate limiter terintegrasi pada *Ephemeral Store*.

#### `F1.3` RBAC & Policy-Based Access Control (Default-Deny)
- Pengelolaan entitas **Users**, **Groups/Roles** (misal: `admins`, `sre`, `backend`, `qa`, `readonly`), **Protected Apps**, dan **Access Policies**.
- Setiap **Policy** mengevaluasi:
  - Target App / Host (`grafana.internal.local`)
  - Pola Path (`/**`, `/api/admin/*`, `/metrics`, dll.)
  - HTTP Methods (`GET`, `HEAD`, `POST`, `PUT`, `PATCH`, `DELETE`, atau `*`)
  - Subjek (`Group ID` atau `User ID`)
  - Efek (`allow` atau `deny`) + Prioritas evaluasi
- **Prinsip Evaluasi**:
  1. Jika cocok dengan policy `deny` eksplisit → **TOLAK (`403`)** (explicit deny selalu menang).
  2. Jika cocok dengan minimal satu policy `allow` → **IZINKAN (`200`)**.
  3. Jika tidak ada policy yang cocok → **TOLAK (`403`)** (**Default-Deny**).
- Dukungan path publik/bypass yang didefinisikan secara eksplisit dan ketat per aplikasi (misal `/healthz` atau `/ping` untuk *liveness probe* tanpa cookie, dengan opsi menonaktifkan bypass per app).

#### `F1.4` Asgard App Portal (Unified Launcher)
- Halaman dashboard utama bagi end user (`https://auth.<domain>/portal`) setelah login.
- Hanya menampilkan aplikasi yang boleh diakses user berdasarkan evaluasi policy RBAC miliknya (*zero leakage* aplikasi yang tidak berhak diakses).
- Menampilkan nama app, deskripsi singkat, kategori/tag (Monitoring, Database, Infra, Staging), URL target, ikon, serta indikator status kesehatan/akses.
- Pencarian cepat (*quick filter*) dan fitur ubah password profil sendiri serta daftar sesi perangkat aktif milik user tersebut.

#### `F1.5` Admin Console & Policy Simulator
- UI Administrasi khusus user dengan role admin Asgard (diproteksi juga oleh policy internal Asgard):
  - **User Management**: Buat, edit, nonaktifkan (`suspended`), reset password, atur keanggotaan group.
  - **Group Management**: CRUD group dan lihat daftar anggota serta policy terkait.
  - **App Registry & S3 Icon Upload**: Daftarkan aplikasi internal (`name`, `slug`, `host`, `category`, `description`, `bypass_paths`, status aktif/nonaktif) beserta unggah ikon kustom (PNG/WebP/JPG/ICO maks 512 KB tervalidasi *magic bytes*, disimpan di S3).
  - **Policy Builder**: Buat dan kelola aturan akses dengan urutan prioritas yang jelas.
  - **Active Session Viewer & Revocation**: Lihat sesi aktif seluruh user (IP, User-Agent, waktu login, *last active*) dengan tombol **Revoke Session** / **Revoke All User Sessions**.
  - **Policy Simulator**: Alat uji interaktif bagi admin untuk mensimulasikan pertanyaan: *"Jika User X mengirim request METHOD ke Host + Path ini, apa keputusannya (`ALLOW` / `DENY`) dan policy mana yang memicu keputusan tersebut?"*

#### `F1.6` Audit Logging, Telemetry & S3 Export
- Mencatat seluruh kejadian autentikasi (`LOGIN_SUCCESS`, `LOGIN_FAILED`, `LOGOUT`, `SESSION_REVOKED`, `USER_UPDATED`, `POLICY_UPDATED`) dan seluruh keputusan akses `/api/auth/verify` (`ACCESS_ALLOWED`, `ACCESS_DENIED_POLICY`, `AUTH_DENIED_UNAUTHENTICATED`).
- Atribut log mencakup: timestamp UTC, `request_id`, `actor_user_id`/`email`, `client_ip`, `user_agent`, `target_host`, `target_path`, `http_method`, `decision`, `matched_policy_id`, dan `latency_ms`.
- Tersedia sebagai **JSON Structured Logs** di `stdout` (siap diserap Loki/ELK) sekaligus tersimpan di tabel `audit_logs` dengan antarmuka pencarian dan filter di Admin Console.
- **Ekspor Audit Log ke S3**: Admin dapat mengekspor hasil filter audit log ke format **CSV** atau **JSONL**; file diunggah ke S3 dan diunduh aman melalui *short-lived presigned URL*.

#### `F1.7` Turnkey Traefik v3 Starter & Demo Stack
- Paket `docker-compose.yml` dan konfigurasi Traefik v3 siap jalan yang mencakup:
  - **Traefik v3** dengan konfigurasi statis & dinamis aman.
  - **`docker-socket-proxy`** (konfigurasi *read-only* hanya mengizinkan endpoint `/containers`, `/services`, `/networks`, `/version`) sehingga Traefik tidak memegang akses root penuh ke `/var/run/docker.sock`.
  - **Isolasi Jaringan**: Jaringan publik (`edge`) dan jaringan backend terisolasi (`internal` dengan `internal: true`) sehingga aplikasi internal tidak bisa dihubungi langsung tanpa melewati Traefik.
  - **Demo Internal Services**:
    1. **Whoami / Header Inspector**: Menampilkan seluruh header hasil injeksi `X-Asgard-*` untuk verifikasi integrasi.
    2. **Grafana**: Dikonfigurasi dengan `GF_AUTH_PROXY_ENABLED=true` yang langsung login otomatis menggunakan `X-Asgard-User` & `X-Asgard-Email`.
    3. **Adminer**: Web DB Client yang dilindungi policy khusus role `admins`/`dba`.
    4. **Traefik Dashboard (`traefik.<domain>`)**: Berjalan di belakang middleware `asgard-forwardauth` (*dogfooding*), tanpa memakai `--api.insecure=true`.

---

### Fase 2 — Zero-Trust Hardening & Enterprise SSO

#### `F2.1` Multi-Factor Authentication (MFA) & Step-Up Auth
- Dukungan **TOTP** (Google Authenticator / 1Password / Authy) lengkap dengan *encrypted secret storage* dan **Recovery Codes** sekali pakai.
- Dukungan **WebAuthn / Passkeys** untuk login cepat berbasis biometrik/hardware key.
- **Step-Up Authentication (Re-Verification)**: Policy dapat mewajibkan `require_recent_mfa` (misalnya verifikasi MFA dalam 15 menit terakhir) untuk aplikasi sensitif seperti DB Admin atau Production Console. Jika masa valid MFA sudah lewat, user diminta verifikasi ulang sebelum diteruskan.

#### `F2.2` Upstream OIDC / OAuth2 Federation
- Integrasi dengan Identity Provider eksternal (Google Workspace, GitHub Organization, Microsoft Entra ID, Okta, atau Generic OIDC).
- Implementasi standar keamanan ketat: **Authorization Code Flow + PKCE (S256)**, validasi parameter `state` (anti-CSRF) dan `nonce` (anti-replay ID Token).
- **Group Claim Mapping**: Pemetaan otomatis klaim grup/org dari IdP eksternal ke Group RBAC di Asgard beserta opsi *Just-In-Time (JIT) User Provisioning*.

#### `F2.3` Context-Aware Policies & Just-In-Time (JIT) Access
- Aturan policy lanjutan berbasis konteks:
  - **IP / CIDR Constraints**: Mengizinkan akses ke aplikasi tertentu hanya jika berasal dari subnet VPN atau IP kantor tertentu.
  - **Time-Window Access**: Membatasi akses ke environment tertentu hanya pada jam kerja atau jendela *maintenance*.
  - **Temporary / JIT Access Grants**: Akses sementara dengan waktu kedaluwarsa otomatis (misal akses DB Admin selama 2 jam untuk penanganan insiden).

#### `F2.4` Non-Interactive Service Tokens / Scoped API Keys
- Pembuatan **Service Account & Scoped API Tokens** untuk kebutuhan skrip otomasi, CI/CD runner, atau CLI internal yang mengakses endpoint di belakang Traefik tanpa browser cookie.
- Token dikirim melalui header `Authorization: Bearer asg_...` atau `X-Asgard-Token`, dengan scope terikat ke app/path/method tertentu serta tanggal kedaluwarsa wajib.

---

### Fase 3 — Scale, GitOps & Advanced DX

#### `F3.1` Declarative GitOps Policy Sync
- Dukungan sinkronisasi konfigurasi Apps, Groups, dan Policies dari file deklaratif YAML/JSON di repositori Git (CLI/webhook sync dengan *dry-run diff*).

#### `F3.2` Native Prometheus `/metrics` & OpenTelemetry Tracing
- Ekspos metrik `/metrics` (jumlah verifikasi `allow`/`deny`, latensi `ForwardAuth`, login gagal, sesi aktif) dan *distributed tracing* konteks W3C (`traceparent`) yang terhubung mulus dengan tracing Traefik v3.

#### `F3.3` Traefik HTTP Provider Endpoint (Optional Auto-Routing)
- Asgard dapat mengekspos endpoint JSON/YAML kompatibel **Traefik HTTP Provider** (`/api/traefik/provider`). Saat admin mendaftarkan app beserta `upstream_url` di Asgard UI, Traefik otomatis membuatkan router, TLS, dan middleware `ForwardAuth` tanpa perlu menulis label manual di setiap container.

#### `F3.4` Kubernetes Deployment Ready
- Menyediakan **Helm Chart**, contoh manifest **Traefik `IngressRoute` CRD** + **`Middleware` (`forwardAuth`)**, integrasi `cert-manager`, dan *NetworkPolicy* Kubernetes.

---

## 5. Model Data & Entitas Domain

Berikut skema konseptual entitas inti pada Fase 1 (MVP):

| Entitas | Kolom Kunci & Tipe | Deskripsi & Aturan Domain |
| :--- | :--- | :--- |
| **`users`** | `id` (UUID PK), `email` (unique), `username` (unique), `display_name`, `password_hash`, `is_active` (bool), `is_superadmin` (bool), `last_login_at`, `created_at`, `updated_at` | Menyimpan identitas pengguna. Jika `is_active = false`, seluruh sesi aktif langsung dianggap tidak valid. |
| **`groups`** | `id` (UUID PK), `name` (unique slug), `description`, `created_at` | Mengelompokkan user berdasarkan peran/tim (`admins`, `sre`, `developers`, `qa`). |
| **`user_groups`** | `user_id` (FK), `group_id` (FK), `assigned_at` | Relasi *many-to-many* antara `users` dan `groups` (composite PK). |
| **`apps`** | `id` (UUID PK), `slug` (unique), `name`, `host` (unique, lowercase), `description`, `category`, `icon_key`, `bypass_paths` (JSON array), `is_enabled` (bool), `created_at`, `updated_at` | Representasi aplikasi internal yang dilindungi. `host` menjadi kunci pencocokan `X-Forwarded-Host`, `icon_key` menunjuk objek S3. |
| **`policies`** | `id` (UUID PK), `name`, `app_id` (FK nullable, null = global/wildcard), `subject_type` (`group` \| `user`), `subject_id` (UUID), `path_pattern` (glob/prefix, misal `/**`, `/api/*`), `methods` (JSON array, misal `["GET","HEAD"]` atau `["*"]`), `effect` (`allow` \| `deny`), `priority` (int), `is_enabled` (bool), `created_at` | Aturan otorisasi RBAC. Dievaluasi dengan prinsip *explicit deny wins* dan *default-deny*. |
| **`sessions`** | `id` (UUID PK), `user_id` (FK), `token_hash` (unique SHA-256), `ip_address`, `user_agent`, `expires_at`, `revoked_at` (nullable), `last_seen_at`, `created_at` | Sesi server-side. Token mentah hanya dikirim sekali via cookie; DB hanya menyimpan hash. |
| **`audit_logs`** | `id` (UUID/ULID PK), `event_type`, `actor_user_id` (nullable), `actor_email`, `client_ip`, `user_agent`, `target_host`, `target_path`, `http_method`, `decision` (`allow` \| `deny` \| `info`), `reason`, `policy_id` (nullable), `request_id`, `latency_ms`, `created_at` | Catatan audit *append-only* untuk seluruh aktivitas auth dan keputusan akses. |

---

## 6. Kontrak API & Header Traefik

### 6.1 Endpoint Utama Asgard

| Kelompok | Method & Path | Fungsi |
| :--- | :--- | :--- |
| **Traefik Auth Gate** (`:8081`) | `GET /api/auth/verify` | Endpoint `ForwardAuth` pada listener internal-only. Menerima `X-Forwarded-*` & `Cookie`, mengembalikan `200`, `302`, `401`, atau `403`. |
| **Autentikasi** (`:8080`) | `GET /login` / `POST /api/auth/login` | Halaman login SSO & proses autentikasi kredensial + penerbitan cookie sesi. |
| | `POST /api/auth/logout` | Mencabut sesi aktif di server dan menghapus cookie sesi (dilindungi CSRF). |
| | `GET /api/auth/me` | Mengambil profil singkat user yang sedang login beserta daftar group-nya. |
| **Portal User** (`:8080`) | `GET /api/portal/apps` | Daftar aplikasi yang boleh diakses user berdasarkan evaluasi policy saat ini. |
| | `GET /api/portal/apps/:id/icon` | Menyajikan ikon app tervalidasi dari S3 (hanya untuk user terautentikasi). |
| | `GET /api/portal/sessions` | Daftar sesi aktif milik user sendiri + opsi mencabut sesi perangkat lain. |
| | `POST /api/portal/password` | Ganti password mandiri (memvalidasi password lama & merotasi sesi). |
| **Admin Console** (`:8080`) | `GET/POST/PATCH/DELETE /api/admin/users` | CRUD user, aktivasi/deaktivasi, assign group, dan revoke semua sesi user. |
| | `GET/POST/PATCH/DELETE /api/admin/groups` | CRUD group dan manajemen keanggotaan. |
| | `GET/POST/PATCH/DELETE /api/admin/apps` | CRUD aplikasi terproteksi dan konfigurasi `bypass_paths`. |
| | `POST/DELETE /api/admin/apps/:id/icon` | Upload / hapus ikon aplikasi raster (PNG/WebP/JPG/ICO maks 512 KB) ke S3. |
| | `GET/POST/PATCH/DELETE /api/admin/policies` | CRUD policy akses RBAC. |
| | `POST /api/admin/policies/simulate` | Policy Simulator: menguji hasil keputusan untuk `(user_id, host, path, method)`. |
| | `GET /api/admin/sessions` | Daftar sesi aktif global & endpoint `DELETE /api/admin/sessions/:id`. |
| | `GET /api/admin/audit-logs` | Pencarian & paginasi audit log berdasarkan user, host, decision, atau rentang waktu. |
| | `POST /api/admin/audit-logs/export` | Ekspor audit log terfilter ke CSV/JSONL di S3 dan kembalikan presigned download URL. |
| **Operasional** (`:8081`) | `GET /healthz` / `GET /readyz` | Liveness & readiness probe (cek koneksi PostgreSQL, Ephemeral Store & S3) pada port internal. |

### 6.2 Kontrak Header Identitas (`authResponseHeaders`)

Saat `/api/auth/verify` mengembalikan `200 OK`, Asgard menyertakan header berikut agar diteruskan oleh Traefik ke layanan backend:

| Header | Contoh Nilai | Kegunaan di Aplikasi Downstream |
| :--- | :--- | :--- |
| `X-Asgard-User` | `budi.santoso` | Username unik untuk pemetaan akun lokal (*Auth Proxy* seperti Grafana). |
| `X-Asgard-Email` | `budi@company.internal` | Email terverifikasi user sebagai identitas utama. |
| `X-Asgard-Name` | `Budi Santoso` | Nama tampilan user. |
| `X-Asgard-Groups` | `admins,sre` | Daftar group/role user (dipisahkan koma) untuk pemetaan hak akses di downstream. |
| `X-Asgard-Request-Id` | `01JEG...` | ID korelasi unik untuk menelusuri log dari edge hingga backend. |

### 6.3 Contoh Konfigurasi Middleware Traefik v3 (Dynamic File Provider)

```yaml
http:
  middlewares:
    # 1. Proteksi Header Keamanan Standar
    security-headers:
      headers:
        stsSeconds: 31536000
        stsIncludeSubdomains: true
        contentTypeNosniff: true
        frameDeny: true
        referrerPolicy: "strict-origin-when-cross-origin"

    # 2. Anti-Spoofing: Hapus paksa header X-Asgard-* yang dikirim client dari luar
    strip-asgard-headers:
      headers:
        customRequestHeaders:
          X-Asgard-User: ""
          X-Asgard-Email: ""
          X-Asgard-Name: ""
          X-Asgard-Groups: ""
          X-Asgard-Request-Id: ""

    # 3. Rate Limiting di Edge
    edge-ratelimit:
      rateLimit:
        average: 100
        burst: 200

    # 4. Opsional: Pembatasan IP Kantor / VPN (Traefik v3 menggunakan IPAllowList)
    vpn-only:
      ipAllowList:
        sourceRange:
          - "10.0.0.0/8"
          - "172.16.0.0/12"
          - "192.168.0.0/16"

    # 5. ForwardAuth ke listener internal Asgard (:8081)
    asgard-forwardauth:
      forwardAuth:
        address: "http://asgard:8081/api/auth/verify"
        trustForwardHeader: true
        authResponseHeaders:
          - "X-Asgard-User"
          - "X-Asgard-Email"
          - "X-Asgard-Name"
          - "X-Asgard-Groups"
          - "X-Asgard-Request-Id"

    # Chain standar untuk semua aplikasi internal
    internal-zero-trust:
      chain:
        middlewares:
          - security-headers
          - strip-asgard-headers
          - edge-ratelimit
          - asgard-forwardauth
```

---

## 7. Persyaratan Keamanan Zero-Trust (Security Requirements)

1. **Prinsip Default-Deny**:
   - Aplikasi yang belum terdaftar di tabel `apps`, berstatus `is_enabled = false`, atau tidak memiliki policy `allow` yang cocok untuk user terkait **wajib ditolak (`403 Forbidden`)** oleh `/api/auth/verify`. Tidak ada konsep *"jika belum dikonfigurasi, izinkan saja"*.
2. **Pencegahan Header Spoofing (Defense in Depth)**:
   - Aplikasi internal **tidak boleh** diekspos langsung ke host port atau jaringan publik; seluruh container internal ditempatkan di jaringan Docker `internal: true` yang hanya terhubung ke Traefik.
   - Traefik wajib mengeksekusi middleware penghapusan header `X-Asgard-*` sebelum `asgard-forwardauth` dan hanya menimpa nilai dari `authResponseHeaders` milik Asgard.
   - Endpoint `/api/auth/verify` **tidak pernah diekspos** keluar melalui router publik Traefik; hanya dapat diakses di jaringan internal oleh Traefik.
3. **Anti-Open-Redirect pada Parameter `rd`**:
   - Parameter `?rd=` saat redirect ke halaman login wajib diparsing ketat: skema harus `https` (atau `http` khusus mode dev lokal yang diaktifkan eksplisit), dan hostname harus cocok dengan domain/subdomain aplikasi yang terdaftar di konfigurasi `ALLOWED_COOKIE_DOMAINS` atau tabel `apps`. Redirect ke URL eksternal sembarang (seperti `?rd=https://evil.com`) harus ditolak dan diarahkan ke `/portal`.
4. **Higiene Cookie & Token Sesi**:
   - Cookie sesi wajib memiliki atribut: `HttpOnly`, `Secure` (wajib aktif di produksi HTTPS), `SameSite=Lax`, dan `Domain` yang dibatasi ke base domain internal.
   - Token tidak pernah disimpan di `localStorage` atau `sessionStorage` browser.
5. **Proteksi CSRF**:
   - Seluruh endpoint mutasi (`POST`, `PUT`, `PATCH`, `DELETE`) pada Portal User dan Admin Console dilindungi validasi header `Origin`/`Referer` + CSRF token (*double-submit* atau token terikat sesi).
6. **Keamanan Infrastruktur Docker (Least Privilege)**:
   - Traefik **tidak** me-mount `/var/run/docker.sock` secara langsung. Sebagai gantinya, gunakan **`docker-socket-proxy`** dengan izin *read-only* minimal (`CONTAINERS=1`, `NETWORKS=1`, `SERVICES=1`, `VERSION=1`, serta `POST=0`).
   - Traefik Dashboard & API **wajib diamankan** di belakang middleware `asgard-forwardauth` (*dogfooding*), bukan dengan `--api.insecure=true`.
7. **Proteksi Kredensial & Rate Limit**:
   - Password disimpan dengan `Argon2id`.
   - Login gagal berturut-turut memicu penundaan/lockout sementara guna mencegah *credential stuffing* dan *brute-force*.

---

## 8. Non-Functional Requirements (NFR)

| Kategori | Target & Spesifikasi |
| :--- | :--- |
| **Latensi `/api/auth/verify`** | **P95 < 10 ms**, **P99 < 25 ms** (didukung cache lokal **SQLite WAL** atau **Redis** agar tidak melakukan round-trip WAN ke PostgreSQL di setiap request). |
| **Throughput** | Mampu menangani minimal **2.000+ req/detik** verifikasi per instance ringan tanpa degradasi berarti. |
| **Footprint Resource** | Konsumsi RAM idle backend Asgard ditargetkan **< 50 MB** (single static binary Go). |
| **High Availability & Scalability** | Backend Asgard bersifat *stateless* (source of truth di PostgreSQL, aset di S3) dan dapat di-scale ke >= 2 replika dengan mengaktifkan `CACHE_DRIVER=redis`. |
| **Fail-Closed Policy** | Jika koneksi ke cache & PostgreSQL sama-sama terganggu, `/api/auth/verify` **wajib gagal secara aman (*fail-closed* / `503`)**, bukan meloloskan request tanpa verifikasi. |
| **Observability** | Logs dalam format JSON terstruktur (`stdout`), tersedia `/healthz` dan `/readyz` pada listener internal `:8081`. |

---

## 9. Tech Stack Terkunci (Locked Stack)

| Lapisan | Pilihan Terkunci | Alasan & Catatan Implementasi |
| :--- | :--- | :--- |
| **Backend Runtime & Router** | **Go 1.24** + **`chi/v5`** | Single static binary (`CGO_ENABLED=0`), footprint memori sangat kecil, dan latensi sub-milidetik di jalur `ForwardAuth`. |
| **Primary Database (Source of Truth)** | **External PostgreSQL** (`pgx/v5`, `sslmode=require`) | Menyimpan `users`, `groups`, `apps`, `policies`, `sessions`, dan `audit_logs` secara persisten. |
| **Pluggable Ephemeral Store (Cache & Rate Limit)** | **SQLite WAL** (`modernc.org/sqlite`, default Fase 1) ↔ **Redis** (`go-redis/v9`) | Dibalik antarmuka `port.EphemeralStore` (`CACHE_DRIVER=sqlite\|redis`). Default SQLite menghindari container tambahan di MVP tanpa mengorbankan jalur migrasi ke Redis HA. |
| **Object Storage** | **S3-Compatible (Altare U3)** via `aws-sdk-go-v2` (`UsePathStyle=true`, `Region="auto"`) | Menyimpan ikon aplikasi raster tervalidasi dan arsip ekspor audit log (CSV/JSONL) agar container Asgard tetap *stateless*. |
| **Frontend SPA** | **React + TypeScript + Vite + Tailwind CSS** | Dikompilasi dan di-embed ke binary Go via `//go:embed dist/*`. |
| **Edge Proxy & Orkestrasi** | **Traefik v3** + **`docker-socket-proxy`** + **Docker Compose** | Starter siap pakai dengan jaringan `internal: true`, tanpa mount langsung `/var/run/docker.sock`. |

---

## 10. Roadmap Implementasi & Acceptance Criteria MVP

*(Rincian irisan vertikal, tabel TDD Seams, dan perintah verifikasi tersedia di [DEVELOPMENT_PLAN.md](DEVELOPMENT_PLAN.md).)*

### 10.1 Milestone Implementasi

| Milestone | Fokus Pekerjaan | Deliverable Utama |
| :--- | :--- | :--- |
| **M1 — Fondasi, Skema DB & Traefik Starter** | Setup Go module, validasi config `.env`, migrasi PostgreSQL, adapter `EphemeralStore` (SQLite WAL & Redis) + contract tests, `docker-compose.yml` Traefik v3 + `docker-socket-proxy` + `internal: true` + `whoami`. | Stack Docker lokal bisa menyala; request ke `whoami` melewati Traefik -> stub `:8081/api/auth/verify`. |
| **M2 — Auth Engine, Session Cache & RBAC Core** | Implementasi Argon2id, login/logout, session token cache + active invalidation, parser `X-Forwarded-*`, anti-open-redirect `rd`, Policy Evaluator (*default-deny* & *explicit deny*), dan `audit_logs`. | Alur `302`, `401`, `403`, dan `200` + header `X-Asgard-*` berfungsi penuh dan teruji otomatis. |
| **M3 — UI Portal, Admin Console & S3 Integration** | Halaman Login SSO, App Portal (*filtered by policy*), Admin Console (CRUD Users/Groups/Apps/Policies, Revoke Session, Policy Simulator, Audit Viewer), plus upload ikon & ekspor audit CSV/JSONL via S3. | Seluruh manajemen RBAC, manajemen aset S3, dan peluncuran app berjalan penuh lewat UI. |
| **M4 — Integrasi Internal Tools & Security Verification** | Integrasi demo nyata **Grafana** (Auth Proxy SSO), **Adminer**, dan **Traefik Dashboard** di belakang Asgard; pengujian keamanan menyeluruh & dokumentasi setup. | Demo end-to-end berjalan mulus dan seluruh *Acceptance Criteria* MVP terpenuhi. |
| **M5 — Fase 2 (Hardening & Federation)** | TOTP MFA + Step-Up Auth, Upstream OIDC (Google/GitHub), Context-Aware Policy (CIDR/Time-window), dan Scoped Service Tokens. | Fitur keamanan lanjutan terpisah setelah MVP stabil. |

### 10.2 Acceptance Criteria MVP (Definition of Done)

MVP dinyatakan selesai dan terverifikasi apabila seluruh skenario berikut lulus:

1. **Unauthenticated Browser Redirect**: Mengakses `https://whoami.asgard.localhost` tanpa sesi valid mengembalikan `302` ke `https://auth.asgard.localhost/login?rd=...`, dan setelah login berhasil otomatis kembali ke halaman tujuan.
2. **Unauthenticated API Handling**: Mengakses endpoint dengan `Accept: application/json` tanpa cookie valid mengembalikan HTTP `401` JSON (bukan HTML redirect).
3. **Anti-Open-Redirect**: Mengirim `?rd=https://evil.example.com` pada `/login` ditolak dan setelah login user diarahkan ke `/portal`.
4. **Default-Deny Enforcement**: User yang sudah login tetapi belum memiliki policy `allow` untuk `adminer.asgard.localhost` mendapat `403 Forbidden`, sementara app tersebut tidak muncul di halaman `/portal` miliknya.
5. **Explicit Deny & Granular Method**: Jika user berada di group `qa` (`allow GET`) namun juga terkena rule `deny DELETE` pada path tertentu, request `GET` diizinkan (`200`) sedangkan `DELETE` ditolak (`403`).
6. **Anti-Header Spoofing**: Mengirim request langsung dengan header palsu `X-Asgard-User: admin` dari client tidak dapat menembus aplikasi downstream maupun memalsukan identitas di `whoami` atau Grafana.
7. **Instant Session Revocation**: Saat admin mencabut sesi user (atau menonaktifkan user) di Admin Console, request user berikutnya ke aplikasi internal langsung ditolak (`302`/`401`) karena invalidasi aktif ke `EphemeralStore` tanpa menunggu TTL habis.
8. **Grafana Auto-Login & Dogfooding**: Membuka Grafana langsung login otomatis sebagai user Asgard sesuai email/username-nya; Traefik Dashboard hanya bisa diakses oleh user pada group `admins`.
9. **Audit Trail & S3 Assets**: Setiap percobaan login dan keputusan `allow`/`deny` terekam di `audit_logs`, ekspor CSV/JSONL menghasilkan presigned URL S3 yang valid, dan upload ikon app tervalidasi *magic bytes* tersimpan di S3.

---

## 11. Keputusan Terkunci (Locked Decisions)

1. **Tech Stack**: **Go 1.24** (`chi/v5`) + **React/Vite/Tailwind SPA** ter-embed (`embed.FS`).
2. **Persistence & Cache**: **External PostgreSQL** sebagai *source of truth*; **SQLite WAL** sebagai *Ephemeral Store* default Fase 1 dengan antarmuka pluggable (`CACHE_DRIVER=sqlite|redis`) untuk beralih ke **Redis**.
3. **Object Storage**: **S3-Compatible (Altare U3)** menggunakan bucket `prod` (`UsePathStyle=true`, `Region="auto"`) untuk ikon aplikasi dan ekspor audit log.
4. **Domain Lokal Development**: `*.asgard.localhost` (`auth.asgard.localhost`, `whoami.asgard.localhost`, `grafana.asgard.localhost`, `adminer.asgard.localhost`, `traefik.asgard.localhost`).
5. **Pemisahan Fase**: Fase 1 fokus pada Core Zero-Trust SSO Gateway (MVP); MFA/Step-Up Auth, OIDC Federation, Context-Aware Policy, dan Service Tokens dipisahkan ke Fase 2.
6. **Orkestrasi & TDD Seams**: **Docker Compose** dengan **Traefik v3** (`docker-socket-proxy` *read-only*, jaringan backend `internal: true`) serta 8 *TDD Seams* terverifikasi di [DEVELOPMENT_PLAN.md](DEVELOPMENT_PLAN.md).

