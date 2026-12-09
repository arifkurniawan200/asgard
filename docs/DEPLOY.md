# Panduan Deploy Gratis — Asgard Zero-Trust SSO Gateway

Repository ini sudah dilengkapi workflow build multi-arch (**x86_64 & ARM64** ke `ghcr.io/arifkurniawan200/asgard:latest`), konfigurasi **Traefik + Let's Encrypt**, profil **Cloudflare Tunnel**, Blueprint **Render.com** ([`render.yaml`](../render.yaml)), dan skrip otomatis [`scripts/deploy.sh`](../scripts/deploy.sh).

---

## Opsi 1 (Direkomendasikan): Full Stack Gratis di Oracle Cloud Always Free / GCP `e2-micro`

Menjalankan **semua komponen sekaligus** (`Traefik v3`, `docker-socket-proxy`, `Asgard`, `Whoami`, `Grafana`, `Adminer`) dengan **HTTPS Let's Encrypt otomatis** dan arsitektur **ForwardAuth** penuh.

### Langkah 1 — Siapkan VM & DNS
1. Buat VM Ubuntu 22.04/24.04 gratis:
   - **Oracle Cloud (OCI) Always Free**: Pilih shape **VM.Standard.A1.Flex** (ARM64, hingga 4 OCPU & 24 GB RAM gratis) atau **VM.Standard.E2.1.Micro**.
   - **Google Cloud**: Pilih `e2-micro` (region `us-west1` / `us-central1` / `us-east1`).
2. Buka port **80 (HTTP)** dan **443 (HTTPS)** pada *Security List / Firewall* Cloud Anda. *(Catatan: pada Ubuntu OCI, rule `iptables` bawaan memblokir port 80/443 — skrip `bootstrap-vps.sh` otomatis membukanya untuk Anda).*
3. Arahkan DNS record tipe `A` (atau wildcard `*.asgard.domainanda.com`) ke **IP Publik VM** (`auth.`, `traefik.`, `whoami.`, `grafana.`, `adminer.`).
   - *Belum punya domain?* Bisa langsung pakai DNS gratis seperti `<IP_VM>.sslip.io` (mis. `auth.<IP_VM>.sslip.io`) untuk Let's Encrypt HTTPS!

### Langkah 2 — Deploy Otomatis (Pilih Salah Satu Cara)
**Cara A — Jalankan Wizard Interaktif dari Laptop/Terminal Lokal:**
```bash
./scripts/wizard-vps.sh
```
Wizard ini akan memandu Anda langkah demi langkah (OCI/GCP → DNS → `.env` aman → otomatis `scp` `.env` & deploy ke VPS lewat SSH).

**Cara B — Jalankan 1 Perintah Langsung di Dalam VM Ubuntu:**
```bash
# 1. Buat /opt/asgard/.env berisi DATABASE_URL dan S3_ACCESS_KEY_ID / S3_SECRET_ACCESS_KEY Anda
# 2. Jalankan bootstrapper otomatis:
curl -fsSL https://raw.githubusercontent.com/arifkurniawan200/asgard/main/scripts/bootstrap-vps.sh | sudo bash -s -- \
  --domain asgard.domainanda.com \
  --email admin@domainanda.com
```
Selesai! Akses portal di `https://auth.asgard.domainanda.com`. Password bootstrap admin otomatis tersimpan aman di `/opt/asgard/.env` (`ASGARD_BOOTSTRAP_ADMIN_PASSWORD`).

---

## Opsi 2: Server Rumah / Laptop Lama + Cloudflare Tunnel (Rp 0, Tanpa Buka Port)

Cocok jika tidak ingin daftar kartu di cloud VPS:
1. Buat Tunnel baru di **Cloudflare Zero Trust -> Networks -> Tunnels**, salin **Tunnel Token**.
2. Di Cloudflare Tunnel **Published Application Routes**, arahkan `*.asgard.domainanda.com` ke service `https://traefik:443` *(centang **No TLS Verify** di TLS Settings)*.
3. Jalankan:
   ```bash
   ./scripts/deploy.sh --mode tunnel --domain asgard.domainanda.com --email admin@domainanda.com
   ```

---

## Opsi 3: PaaS Gratis 1-Klik (`Render.com` / `Koyeb`) — Khusus Portal & Admin UI Asgard

> **Catatan**: Mode PaaS menjalankan container Asgard tunggal tanpa Traefik ForwardAuth di depannya, sehingga cocok untuk menguji `/login`, `/portal`, `/admin`, TOTP MFA, OIDC Federation, Policy Simulator, dan Service Tokens secara instan tanpa VPS.

1. Di **Render.com**: Pilih **New -> Blueprint**, arahkan ke repo GitHub ini — Render akan otomatis membaca [`render.yaml`](../render.yaml).
2. Isi environment variables (`DATABASE_URL`, `S3_*`, `ASGARD_ENCRYPTION_KEY`, `ASGARD_BASE_DOMAIN`, `ASGARD_AUTH_HOST`, `ASGARD_BOOTSTRAP_ADMIN_*`), lalu deploy.
3. Atau di **Koyeb**: Pilih **Deploy from GitHub**, Dockerfile path `deploy/Dockerfile`, port `8080` (atau biarkan Koyeb menginjeksi `PORT`, Asgard otomatis mendeteksinya), healthcheck `/healthz`.

---

## Catatan Keamanan Produksi
- Jangan pernah mengatur `ASGARD_SEED_DEMO=true` di server publik (kecuali hanya untuk staging sementara karena password user QA demo bersifat publik).
- File `.env` sudah masuk `.gitignore` dan hanya memiliki izin `0600` saat dibuat oleh `scripts/deploy.sh`.
