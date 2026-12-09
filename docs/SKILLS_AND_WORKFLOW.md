# Skills, Standar Engineering & Alur Kerja Pengembangan

Dokumen ini mencatat seluruh **engineering skills**, prinsip desain, serta alur kerja yang diterapkan secara konsisten dalam pengembangan repositori **Asgard**.

---

## 1. Daftar Skill yang Digunakan di Proyek Ini

| Skill | Peran Utama di Proyek Asgard | Area Kode & Artefak Terdampak | Aturan Konkret yang Diterapkan |
| :--- | :--- | :--- | :--- |
| **`authentication-oauth`** | Penjaga standar keamanan autentikasi, sesi, cookie, proteksi CSRF, dan validasi redirect. | `internal/auth/`, `internal/adapter/httpserver/`, `deploy/traefik/`, Fase 2 OIDC & MFA | • Password di-hash dengan **Argon2id**.<br>• Sesi memakai token acak >= 256-bit dan hanya **SHA-256 hash** yang disimpan di DB/cache.<br>• Cookie wajib `HttpOnly`, `SameSite=Lax`, dan `Secure` di produksi.<br>• Tidak ada token di `localStorage`.<br>• Validasi ketat `?rd=` anti-open-redirect & proteksi CSRF pada semua endpoint mutasi.<br>• Fase 2 OIDC wajib PKCE (`S256`), `state`, dan `nonce`. |
| **`domain-modeling`** | Menjaga kejelasan dan konsistensi bahasa domain (*ubiquitous language*) serta mencatat keputusan arsitektur penting. | [GLOSSARY.md](../GLOSSARY.md), [docs/adr/](adr/) | • Istilah kode dan UI wajib mengikuti glosarium (**Protected App**, **Policy**, **Session Revocation**, **Default-Deny**, **ForwardAuth Gate**, dll.).<br>• `GLOSSARY.md` bebas dari detail teknis implementasi.<br>• ADR ditulis ringkas hanya untuk keputusan yang mahal diubah, non-obvious, dan hasil trade-off nyata. |
| **`codebase-design`** | Merancang *deep modules* dengan antarmuka kecil, *seams* yang tepat, dan *adapters* yang bersih. | `internal/port/`, `internal/policy/`, `internal/auth/`, `internal/admin/`, `internal/adapter/` | • Modul inti (`policy`, `auth`, `admin`) menyembunyikan kompleksitas di balik interface sederhana.<br>• Hanya membuat *port/seam* jika ada >= 2 adapter nyata (`PrimaryStore`, `EphemeralStore` SQLite vs Redis, `ObjectStore` S3 vs Memory).<br>• Dependensi diinjeksi lewat konstruktor, tidak dibuat secara tersembunyi di dalam modul. |
| **`tdd`** | Memandu implementasi berbasis **Red → Green** per irisan vertikal pada *seams* yang telah disepakati. | `*_test.go` di seluruh `internal/`, skrip verifikasi E2E | • Tulis test gagal di **seam publik** sebelum implementasi minimal.<br>• Kerjakan secara **vertical slice** (satu slice fungsional utuh), hindari horizontal slicing.<br>• Gunakan test kontrak bersama (*shared contract test suite*) untuk `EphemeralStore` agar perilaku SQLite dan Redis dijamin identik.<br>• Dilarang test tautologis atau menguji detail internal/private struct. |
| **`ui-design` / `frontend-design` / `tailwindcss`** | Merancang antarmuka Login SSO, App Portal, dan Admin Console yang bersih, konsisten, dan aman secara UX. | `web/src/` | • Desain minimalis berorientasi utilitas tinggi (*operational clarity*): hierarki visual tegas antara status `ALLOW` vs `DENY`, indikator sesi aktif, dan status app.<br>• Responsif desktop & mobile, kontras aksesibel, feedback error jelas tanpa membocorkan informasi sensitif saat login gagal. |
| **`code-review`** | Verifikasi kualitas kode dan kepatuhan spesifikasi sebelum milestone selesai. | Setiap milestone (M1–M4) sebelum finalisasi/merge | • Review dua sumbu paralel: **Standards** (kepatuhan terhadap arsitektur, security checklist, dan domain language) dan **Spec** (kesesuaian terhadap PRD & Acceptance Criteria). |

---

## 2. Alur Kerja Pengerjaan Per Fitur / Slice

Setiap fitur atau tugas baru di repositori Asgard mengikuti siklus 6 langkah berikut:

```text
[1. Review PRD & Plan]
         │
         ▼
[2. Update Domain / ADR] ──▶ Apakah ada istilah baru? Update GLOSSARY.md.
         │                   Apakah ada keputusan arsitektur besar? Tambah docs/adr/.
         ▼
[3. Konfirmasi Seam TDD] ──▶ Pastikan pengujian menargetkan seam di DEVELOPMENT_PLAN.md.
         │
         ▼
[4. Red → Green Vertical Slice]
         │   • Tulis unit/contract/integration test yang gagal lebih dulu (Red).
         │   • Implementasikan kode minimal sampai seluruh test lulus (Green).
         ▼
[5. Verifikasi Keamanan & Build]
         │   • `go test -race ./...` & `go vet ./...`
         │   • `npm run build` di `web/` (jika UI berubah)
         │   • Cek rule keamanan (anti-spoofing, open-redirect, fail-closed)
         ▼
[6. Dual-Axis Code Review & Dokumentasi]
             • Cocokkan dengan Standards & Spec (PRD).
             • Perbarui dokumentasi bila ada perubahan kontrak API/env.
```

---

## 3. Tata Kelola Secret & Keamanan Repositori

1. **Larangan Keras Commit Kredensial**:
   - File `.env` **wajib** selalu tercantum di `.gitignore` dan diverifikasi dengan `git check-ignore -v .env`.
   - File `.env.example` hanya boleh berisi placeholder non-sensitif.
   - Dokumentasi (`README.md`, `PRD.md`, `ARCHITECTURE.md`, `docs/adr/`) dilarang keras mencantumkan password database, Access Key / Secret Key S3, atau token produksi.
2. **Pemisahan Environment**:
   - Kredensial Postgres eksternal (`DATABASE_URL`) dan S3 Altare U3 (`S3_ACCESS_KEY_ID`, `S3_SECRET_ACCESS_KEY`) hanya dimuat via environment variable saat runtime.
   - Dalam pengujian otomatis (`go test`), seluruh test unit/kontrak berjalan menggunakan adapter lokal/in-memory atau SQLite temporary agar tidak bergantung pada kredensial produksi maupun meninggalkan data uji di database remote.
3. **Verifikasi Kebersihan Sebelum Commit**:
   - Selalu jalankan pemeriksaan status git (`git status`) dan pencarian pola kredensial sebelum melakukan commit apa pun.
