# Sertifikat HTTPS/TLS (`certs/`)

Folder ini digunakan untuk konfigurasi sertifikat HTTPS/TLS aplikasi **SheepStock**.

- **Produksi (`https://sheepstock.cloud/`):** Sertifikat TLS dikelola otomatis melalui Cloudflare HTTPS/TLS (TLS 1.3) dengan 5 HTTP Security Headers pada `next.config.ts`.
- **Lokal (Self-Signed X.509):** Bangkitkan `certs/server.key` dan `certs/server.crt` menggunakan OpenSSL:

```bash
openssl req -x509 -newkey rsa:2048 -nodes \
  -keyout certs/server.key \
  -out certs/server.crt \
  -days 365 \
  -subj "/CN=localhost/O=SheepStock-KI/C=ID"
```

> **Catatan Keamanan:** Kunci privat (`*.key`, `*.pem`) dikecualikan di `.gitignore` dan tidak pernah diunggah ke repositori.
