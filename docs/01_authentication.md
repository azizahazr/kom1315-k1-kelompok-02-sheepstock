# Dokumentasi Modul Authentication — SheepStock

**Penanggung Jawab:** Azizah Az-Zahra (`M0403241048`)

## Ringkasan Perubahan
- **Validasi Input & Anti-SQL Injection (`src/app/actions/auth.ts`):** Seluruh input login, registrasi, lupa sandi, dan reset sandi divalidasi dengan skema `Zod` (format email ketat, batas panjang, dan sanitasi).
- **Kebijakan Kata Sandi Kuat:** Minimal 8 karakter dengan kombinasi huruf dan angka.
- **Anti Email Enumeration:** Pesan error login dibuat generik (`Email atau kata sandi salah.`) dan registrasi tidak membocorkan apakah suatu alamat email sudah terdaftar.
- **Pendaftaran Staf Aman:** Validasi kode referral menggunakan fungsi PostgreSQL `SECURITY DEFINER` (`find_owner_by_referral`) agar tabel `profiles` tidak terbuka ke role `anon`.
- **Audit Sesi:** Aktivitas `LOGIN` dan `LOGOUT` otomatis tercatat ke `audit_logs`.
- **Security PIN (`src/app/actions/security.ts` & `src/app/(dashboard)/settings/page.tsx`):** PIN 6 digit di-hash menggunakan `PBKDF2-HMAC-SHA256` (100.000 iterasi + 128-bit random salt) dan diverifikasi secara *timing-safe* (`crypto.timingSafeEqual`).

## Pengujian
- Payload SQLi (`' OR '1'='1' --`) dan password lemah (`123456`) ditolak oleh validasi `Zod`.
- Dua input PIN identik menghasilkan salt dan hash berbeda (tahan *Rainbow Table*).
- PIN salah ditolak secara konsisten pada antarmuka `/settings`.
