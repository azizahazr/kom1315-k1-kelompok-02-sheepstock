# Dokumentasi Modul Cryptography & Key Management — SheepStock

**Penanggung Jawab:** Suryani Prayudia Handayani (`M0403241063`)

## Ringkasan Perubahan
- **Key Management / Envelope Encryption (`scripts/generate-keys.mjs`, `src/lib/crypto.ts`):**
  - Membangkitkan pasangan kunci `RSA-2048` (KEK) dan membungkus 256-bit AES DEK menggunakan `RSA-2048-OAEP-SHA256` (`CRYPTO_WRAPPED_DEK`).
  - Buffer raw DEK dibersihkan (`rawDek.fill(0)`) sehingga kunci AES mentah tidak pernah tersimpan di kode, `.env`, maupun database.
  - Saat runtime server, `getDataEncryptionKey()` membuka DEK ke cache RAM.
- **Enkripsi Data at Rest (`AES-256-GCM` + AAD):**
  - Format ciphertext: `enc:v1:<iv_base64>:<authTag_base64>:<ciphertext_base64>` (96-bit random IV per enkripsi, 128-bit auth tag, dan AAD spesifik per kolom).
  - Integrasi enkripsi/dekripsi aman (`decryptFieldSafe`) pada `health_records` (`illness_description`, `treatment`), `harvest_records` (`customer_name`), `profiles` (`phone`), dashboard, dan laporan (`livestock.ts`, `health/page.tsx`, `dashboard/page.tsx`, `reports/page.tsx`).

## Pengujian
- Dua plaintext identik menghasilkan ciphertext berbeda karena random IV.
- Modifikasi 1 karakter ciphertext ditolak Auth Tag GCM dan UI menampilkan `[INTEGRITAS GAGAL / DATA DIMODIFIKASI]`.
- Penukaran ciphertext antar kolom ditolak oleh verifikasi AAD.
