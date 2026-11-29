<p align="center">
  <img src="public/logo.png" alt="SheepStock Logo" width="80" />
</p>

<h1 align="center">SheepStock — Sistem Manajemen Peternakan Aman (AAA & Kriptografi)</h1>

<p align="center">
  <strong>Proyek Akhir PBL Mata Kuliah KOM1315 Keamanan Informasi — IPB University</strong><br/>
  Aplikasi Live (HTTPS): <a href="https://sheepstock.cloud/">https://sheepstock.cloud/</a>
</p>

---

## Anggota Kelompok 2

- **Kelas:** `K1`
- **Dosen Pengampu:** Dr. Shelvie Nidya Neyman, S.Kom, M.Si

| No | Nama Lengkap | NIM | Fokus Kontribusi |
|---|---|---|---|
| 1 | Azizah Az-Zahra | `M0403241048` | Authentication (Auth Hardening, Zod, PBKDF2 Security PIN) |
| 2 | Zidhan Erlan Sunanda | `M0403241132` | Authorization (RBAC Guard, Role Whitelist, Isolasi Tenant RLS) |
| 3 | Suryani Prayudia Handayani | `M0403241063` | Cryptography & Key Management (AES-256-GCM, RSA-2048-OAEP) |
| 4 | Quina Rizky Dae Yuena Siregar | `G6401231013` | Accounting & Digital Signature (SHA-256 Hash Chain, RSA-2048-PSS) |
| 5 | Muhammad Alif Baha Badiuzzaman | `M0403241129` | Database Schema, Integration, Security Test, Benchmark, & Deployment |

---

## Deskripsi Singkat & Fitur Keamanan (AAA + Kriptografi)

**SheepStock** adalah sistem manajemen peternakan domba dan kambing berbasis web (Next.js 16 + Supabase PostgreSQL) yang diperkuat dengan protokol keamanan **AAA (Authentication, Authorization, Accounting)** berbasis kriptografi:

- **Enkripsi Data at Rest (`AES-256-GCM` + AAD):** Mengenkripsi kolom sensitif (`profiles.phone`, `harvest_records.customer_name`, `health_records.illness_description`, `health_records.treatment`) dengan 96-bit random IV dan 128-bit authentication tag (`enc:v1:<iv>:<tag>:<ciphertext>`).
- **Manajemen Kunci (`Envelope Encryption RSA-2048-OAEP`):** Kunci AES-256 (DEK) dibungkus dengan RSA-2048-OAEP-SHA256 (`CRYPTO_WRAPPED_DEK`), tidak pernah disimpan dalam bentuk plaintext di kode maupun repositori, dan hanya dibuka ke cache RAM server.
- **Authentication Hardening & Security PIN (`PBKDF2-HMAC-SHA256`):** Validasi input Zod anti SQL Injection, kebijakan password minimal 8 karakter alfanumerik, mitigasi *email enumeration*, RPC aman `find_owner_by_referral`, serta Security PIN 6 digit (100.000 iterasi + 128-bit random salt, verifikasi `timingSafeEqual`).
- **Authorization (`RBAC` + Multi-Tenant `RLS`):** Guard server terpusat (`src/lib/auth-guard.ts`), pembatasan peran (`owner`, `admin`, `staff`), *role allowlist*, serta kebijakan PostgreSQL Row Level Security pada seluruh tabel.
- **Non-Repudiation (`Digital Signature RSA-2048-PSS`):** Penandatanganan otomatis transaksi panen (`harvest_records`) beserta tombol **Verifikasi Live** di antarmuka untuk mendeteksi manipulasi data (`TAMPERED`).
- **Tamper-Evident Accounting (`SHA-256 Hash-Chained Audit Log`):** Pencatatan `CREATE`, `UPDATE`, `DELETE`, `LOGIN`, dan `LOGOUT` secara berantai (`GENESIS -> prev_hash -> current_hash`) + tanda tangan RSA-PSS pada tabel *append-only*, dilengkapi tombol **Cek Integritas Audit Log**.
- **Data in Transit (`HTTPS/TLS` + HTTP Security Headers):** HTTPS aktif pada `https://sheepstock.cloud/` dan 5 header keamanan (`HSTS`, `X-Content-Type-Options`, `X-Frame-Options`, `Referrer-Policy`, `Permissions-Policy`) di `next.config.ts`.

---

## Diagram Arsitektur Keamanan

![Arsitektur Protokol Keamanan AAA SheepStock](docs/laporan_img1_arsitektur_aaa.png)

---

## Struktur Repository

```text
.
├── README.md                  # Dokumentasi utama, instalasi, akun demo, dan pengujian
├── .gitignore                 # Mengecualikan .env, kunci privat, dan file sensitif
├── .env.example               # Template variabel environment (tanpa nilai asli)
├── next.config.ts             # Konfigurasi HTTP Security Headers (HSTS, nosniff, dll.)
├── db/
│   └── setup_sheepstock_ki.sql # Skema lengkap PostgreSQL, trigger, RLS, dan storage buckets
├── scripts/
│   └── generate-keys.mjs      # Generator kunci RSA-2048 & wrapped DEK AES-256 ke .env
├── tests/
│   ├── security-test.mts      # 10 skenario uji ketahanan keamanan otomatis (10/10 PASS)
│   └── benchmark-security.mts # Benchmark latency, ukuran data, CPU, dan RAM
├── docs/
│   ├── laporan_img1_arsitektur_aaa.png          # Diagram arsitektur keamanan AAA
│   ├── 01_authentication.md                     # Dokumentasi modul Authentication
│   ├── 03_cryptography_key_management.md        # Dokumentasi modul Kriptografi & Key Management
│   └── [Laporan Akhir PDF & Slide Presentasi]   # Placeholder (diunggah ke folder docs/)
└── src/
    ├── app/                   # Next.js App Router, Server Actions, dan halaman dashboard
    ├── components/            # Komponen UI (termasuk Verifikasi Signature & Audit Chain)
    └── lib/                   # Modul kriptografi (crypto.ts), RBAC (auth-guard.ts), audit.ts
```

---

## Prasyarat & Cara Instalasi dari Nol

### Prasyarat
- **Node.js** `>= 20` dan **npm** `>= 9`
- Akun **Supabase** (PostgreSQL + Auth)

### Langkah Instalasi
1. **Clone repository & pasang dependensi:**
   ```bash
   git clone <URL_REPOSITORY_GITHUB>
   cd <NAMA_FOLDER_REPO>
   npm install
   ```
2. **Setup database di Supabase:**
   - Buka **Supabase Dashboard → SQL Editor → New query**.
   - Salin dan jalankan seluruh isi file [`db/setup_sheepstock_ki.sql`](db/setup_sheepstock_ki.sql).
3. **Konfigurasi environment & bangkitkan kunci kriptografi:**
   ```bash
   cp .env.example .env
   ```
   Isi `NEXT_PUBLIC_SUPABASE_URL`, `NEXT_PUBLIC_SUPABASE_ANON_KEY`, dan `SUPABASE_SERVICE_ROLE_KEY` pada file `.env`, lalu bangkitkan kunci RSA-2048 dan Wrapped DEK AES-256 secara otomatis:
   ```bash
   node scripts/generate-keys.mjs
   ```
4. **Jalankan aplikasi:**
   ```bash
   # Mode pengembangan lokal
   npm run dev

   # Mode produksi
   npm run build
   npm start
   ```
   Akses aplikasi pada `http://localhost:3000`.

---

## Akun Demo (Data Dummy)

> Seluruh akun berikut menggunakan data tiruan (dummy) khusus untuk pengujian dan demonstrasi.

| Peran (Role) | Email | Kata Sandi | Hak Akses |
|---|---|---|---|
| **Owner** | `owner.demo@sheepstock.cloud` | `OwnerDemo2026` | Akses penuh peternakan, kelola staf, verifikasi signature, cek audit log, atur Security PIN (PIN: `123456`). |
| **Staff** | `staff.demo@sheepstock.cloud` | `StaffDemo2026` | Akses operasional kandang (ternak, pakan, medis, panen). Ditolak akses admin & hapus rekam medis. |

---

## Cara Menjalankan Pengujian

Pastikan file `.env` sudah memiliki kunci `CRYPTO_*` (hasil `node scripts/generate-keys.mjs`), lalu jalankan:

```bash
# 1. Jalankan 10 skenario End-to-End Security & Attack Resilience Test
npx tsx tests/security-test.mts

# 2. Jalankan Benchmark Performa (Latency, Ukuran Data, CPU, RAM)
npx tsx tests/benchmark-security.mts

# 3. Verifikasi kompilasi produksi & TypeScript
npm run build
```

---

## Laporan Akhir & Dokumentasi Modul

- **Laporan Teknis Akhir (PDF):** `docs/[nama-file-laporan-akhir].pdf` *(placeholder — sedang difinalisasi dan akan diunggah ke folder `docs/`)*
- **Slide Presentasi (13 Slide):** `docs/[nama-file-presentasi].pptx` *(placeholder — sedang difinalisasi dan akan diunggah ke folder `docs/`)*
- **Dokumentasi Modul Keamanan:**
  - [`docs/01_authentication.md`](docs/01_authentication.md)
  - [`docs/03_cryptography_key_management.md`](docs/03_cryptography_key_management.md)
