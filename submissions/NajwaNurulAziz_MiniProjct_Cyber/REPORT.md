# Laporan Bug Bounty — OWASP NodeGoat

* **Nama Lengkap:** Najwa Nurul Aziz
* **Email Terdaftar:** najwanurul1601@gmail.com
* **Tanggal Pengujian:** 13/12/2026
* **Target:** OWASP NodeGoat

---

## Ringkasan Eksekutif (Executive Summary)

| No | Judul Kerentanan | Kategori OWASP | Severity | Endpoint / Fitur Terdampak |
| :---: | :--- | :--- | :---: | :--- |
| 1 | Security Misconfiguration: Kebocoran Header X-Powered-By dan Absennya Security Headers | A05:2021 - Security Misconfiguration | Medium | `Terverivikasi dan Diperbaiki` |
| 2 | Sensitive Data Exposure | A02:2021 - Cryptographic Failures | High | `Terverivikasi dan Diperbaiki` |
| 3 | Missing Function-Level | A01:2021 - Missing Function | High | `Terverivikasi dan Diperbaiki` |

---

## Temuan #1: Security Misconfiguration

### 1. Informasi Kerentanan
* **Kategori OWASP:** A05:2021 - Security Misconfiguration
* **Severity:** Medium
* **Endpoint / Lokasi:** `Global HTTP Response (server.js)

### 2. Deskripsi
Server Express.js bawaan menyertakan header S-Powered-By:Express pada setiap respon HTTP. Header secara explicit membocorkan informasi teknologi backend yang digunakan pihak eksternal. Selain itu aplikasi tidak menyertakan HTTP Security Headers standar, hingga aplikasi rentan terhadap serangan clickjacking maupun MINE-Sniffing.

### 3. Langkah Reproduksi (Steps to Reproduce)
1. Masuk dan jalankan server OWASP NOdeGoat dengan 'http://localhost:4000'
2. Buka terminal dan jalankan `curl` untuk memeriksa header HTTP `curl -I http://localhost:4000/login`.
3. Perhatikan output:
    HTTP/1.1 200 OK
    X-Powered-By: Express
    Content-Type: text/html; charset=utf-8

4. Terlihat jelas informasi X-Powered-By: Express, tanpa adanya Header perlindungan dari browser.

### 4. Bukti Eksploitasi (Proof of Concept / PoC)
![Bukti Eksploitasi Temuan dan Sebelum Diperbaiki]
  (./assets/Explicit.png)

![Bukti perbaikan di server.js]
  (./assets/AppUseTerubah.png)
  (./assets/DisableHeader.png)

![Bukti Header tidak terlihat]
  (./assets/SetelahPerbaikanHeader.png)

### 5. Dampak (Impact)
Hacker dapat melakukan fingerprinting dengan cepat untuk mengetahui versi dan kerangka kerja server, lalu mencari ekploitasi spesifik yang menargetkan Express.js. Absennya juga memungkinkan halam aplikasi disematkan dalam iframe berbahaya untuk menipu user.

### 6. Rekomendasi Perbaikan (Remediation)
Dengan menonaktifkan header 'X-Powered-By' dan terapkan middleware keamanan header HTTP pada file server.js.

**Kode ketika belum diperbaiki:**
const express = require("express");
const app = express();

**Kode ketika sudah diperbaiki:**
const express = require("express");
const app = express();

//dengan menonaktifkan heaeder
app.disable("x-powered-by");

//menambahkan HTTP Security Headers
app.use((req, res, next) => {
    res.setHeader("X-Frame-Options", "DENY");
    res.setHeader("X-Content-Type-Options", "nosniff");
    res.setHeader("Referrer-Policy", "no-referrer);
    res.setHeader("Permissions-Policy", "geolocation=(), microphone=(), camera=()");
    next();
}):

---
## Temuan #2: Sensitive Data Exposure

### 1. Informasi Kerentanan
* **Kategori OWASP:** A02:2021 - Cryptographic Failures
* **Severity:** High
* **Endpoint / Lokasi:** Session Configuration (server.js)

### 2. Deskripsi
Cookie sesi autentikasi yang dibuat saat user berhasil login tidak dikonfigurasi dengan atribut keamanan httpOnly:true dan sameSite. Akibatnya cookie sesi tersebut dapat diakses dan dibaca langsung melalui javaScript

### 3. Langkah Reproduksi (Steps to Reproduce)
1. Login ke OWASP NodeGoat dengan akun standar yang dibuat
2. Buka Tools Browser, lalu ke aplication => cookies => connect.sid
3. Browser akan menampilkan nilai cookie secara utuh:
    "connect.sid=s%3Ayws-r6iLtxRVA6ji3f0st3Sc6ZTvmh3o.xpv%2BY6b7MaGthAyge%2FcTvM9sbo3BBfXqWslhTned%2BjQ"

### 4. Bukti Eksploitasi (Proof of Concept / PoC)
![Bukti Eksploitasi Temuan dan Sebelum Diperbaiki]
  (./assets/ConnectSidAwal.png)
  (./assets/CookieAwal.png)

![Bukti perbaikan di server.js]
  (./assets/CookieAkhir.png)

![Bukti Header tidak terlihat]
  (./assets/ConnectSidAkhir.png)

### 5. Dampak (Impact)
Jika terdapat celah cross-site scripting disalah satu halaman, penyerang dapat menyisipkan script untuk mencuri nilai connect.sid korban dan membajak sesi akun tersebut tanpa memerlukan kata sandi.

### 6. Rekomendasi Perbaikan (Remediation)
Dengan mengaktifkan flag httpOnly: true dan sameSite: "strict" pada konfigurasi express-session di server.js agar cookie tidak dapat dibaca JavaScript

**Kode sebelum perbaikan:**
app.use(session({
    secret: config.cookieSecret,
    saveUninitialized: true,
    resave: true
}));

**Kode Perbaikan:**
app.use(session({
    secret: config.cookieSecret,
    saveUninitialized: false,
    resave: false,
    cookie: {
        httpOnly: true,
        sameSite: "strict",
        secure: process.env.NODE_ENV === "production"
    }
}));

---
## Temuan #3: 

### 1. Informasi Kerentanan
* **Kategori OWASP:** A01:2021 - Missing Failures-Level
* **Severity:** High
* **Endpoint / Lokasi:** GET /benefits & POST /benefits (app/routes/index.js, app/routes/benefits.js)

### 2. Deskripsi
Di tampilan dashboard user biasa, menu Benefits memang disembunyikan dan hanya muncul kalau akun berstatus admin. Masalahnya, di app/routes/index.js, route GET /benefits dan POST /benefits hanya dipasangi middleware isLoggedIn tanpa middleware pengecekan admin (isAdmin). Ditambah lagi, handler displayBenefits di app/routes/benefits.js langsung mengirim user: { isAdmin: true } ke halaman tersebut. Jadi, user biasa yang sudah login tetap bisa membuka dan mengubah halaman admin /benefits asalkan tahu URL-nya.

### 3. Langkah Reproduksi (Steps to Reproduce)
1. 1. Login ke aplikasi OWASP NodeGoat memakai akun user standar (Najwa Najwa, Employee ID 4). Pada sidebar dashboard, hanya ada menu user biasa dan menu *Benefits* tidak muncul.
2. Lakukan pencarian endpoint tersembunyi menggunakan ffuf dengan cookie sesi akun user biasa (connect.sid):

### 4. Bukti Eksploitasi (Proof of Concept / PoC)
![Bukti Eksploitasi Temuan]
  (./assets/endpointFFUF.png)

![Bukti temuan]
  (./assets/TemuanEndpoint.png)

### 5. Dampak (Impact)
User biasa yang tidak punya akses admin bisa melihat ID karyawan, nama lengkap, serta tanggal mulai benefit milik seluruh karyawan lain, dan bahkan bisa mengubah tanggal tersebut lewat POST /benefits.

### 6. Rekomendasi Perbaikan (Remediation)
Tambahkan middleware isAdmin (sessionHandler.isAdminUserMiddleware) pada route GET /benefits dan POST /benefits di app/routes/index.js agar server menolak akses dari user yang bukan admin.

javascript
// Perbaikan pada app/routes/index.js
app.get("/benefits", isLoggedIn, isAdmin, benefitsHandler.displayBenefits);
app.post("/benefits", isLoggedIn, isAdmin, benefitsHandler.updateBenefits);
