# Bug Bounty Report — OWASP NodeGoat (Cybersecurity Study Jam)

* **Nama Peserta:** Farhan Hidayah
* **NIM:** 240102029
* **Komunitas:** GDG on Campus Universitas Widyatama — Cybersecurity Track
* **Target Pengujian:** OWASP NodeGoat (`http://localhost:4000` — Local Environment)
* **Metodologi:** OWASP Top 10 (2021)

---

## Ringkasan Temuan Kerentanan

| No | Nama Kerentanan | Kategori OWASP Top 10 | Endpoint | Severity | Skor CVSS v3.1 |
| :--- | :--- | :--- | :--- | :--- | :--- |
| 1 | Missing Function Level Access Control | A01:2021 – Broken Access Control | `GET /benefits` | **High** | `7.5` |
| 2 | Server-Side JavaScript Injection (RCE) | A03:2021 – Injection | `POST /contributions` | **Critical** | `9.8` |
| 3 | Server-Side Request Forgery (SSRF) | A10:2021 – Server-Side Request Forgery | `GET /research` | **High** | `7.5` |
| 4 | Weak Password Policy & Missing Rate Limiting | A07:2021 – Identification and Authentication Failures | `POST /signup`, `POST /login` | **Medium** | `5.3` |

---

## Temuan 1: Missing Function Level Access Control pada Halaman Admin Benefits

### 1. Summary & Severity
* **Kategori OWASP:** A01:2021 – Broken Access Control
* **Endpoint Terdampak:** `GET /benefits`
* **Severity:** High
* **Skor CVSS v3.1:** `7.5` (`CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N`)

### 2. Steps to Reproduce
1. Masuk ke aplikasi menggunakan akun pengguna standar (`user1` / `User1_123`) yang tidak memiliki hak akses administrator (`isAdmin: false`).
2. Amati bilah navigasi samping; menu **Benefits** tidak ditampilkan bagi pengguna standar.
3. Akses langsung endpoint administrator melalui bilah alamat browser dengan permintaan HTTP berikut:
   ```http
   GET /benefits HTTP/1.1
   Host: localhost:4000
   Cookie: connect.sid=<session_cookie_user1>
