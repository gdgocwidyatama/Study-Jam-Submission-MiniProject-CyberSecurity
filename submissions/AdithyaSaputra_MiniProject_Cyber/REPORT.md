# Laporan Bug Bounty — OWASP NodeGoat

* **Nama Lengkap:** Adithya Saputra
* **Email Terdaftar:** adithyasaputra02@gmail.com
* **Tanggal Pengujian:** 12/12/2026
* **Target:** OWASP NodeGoat

---

## Ringkasan Eksekutif (Executive Summary)

| No | Judul Kerentanan | Kategori OWASP | Severity | Endpoint / Fitur Terdampak |
| :---: | :--- | :--- | :---: | :--- |
| 1 | Server-Side Request Forgery (SSRF) pada Fitur Stock Market Research | A10:2021 - Server-Side Request Forgery | High | `GET /research` |
| 2 | Cross-Site Request Forgery (CSRF) pada Pembaruan Kontribusi Gaji | A01:2021 - Broken Access Control | Medium | `POST /contributions` |
| 3 | Penyimpanan Kata Sandi Plaintext (Cryptographic Failures) pada Database | A02:2021 - Cryptographic Failures | Critical | MongoDB (`nodegoat.users`) |

---

## Temuan #1: Server-Side Request Forgery (SSRF) pada Fitur Stock Market Research

### 1. Informasi Kerentanan
* **Kategori OWASP:** A10:2021 - Server-Side Request Forgery
* **Severity:** High
* **Endpoint / Lokasi:** `GET /research` (`app/routes/research.js`)

### 2. Deskripsi
Fitur *Stock Market Research* menerima parameter `url` dan `symbol` secara langsung dari *query string* pengguna dan meneruskannya ke pustaka HTTP client (`needle.get(url + symbol)`) di sisi server tanpa validasi domain tujuan maupun pemblokiran alamat IP internal.

### 3. Langkah Reproduksi (Steps to Reproduce)
1. Login ke aplikasi OWASP NodeGoat menggunakan akun pengguna standar (`user1`).
2. Buka menu **Research** pada endpoint `http://localhost:4000/research`.
3. Manipulasi parameter `url` dan `symbol` pada bilah alamat browser dengan payload `http://localhost:4000/research?url=http://localhost:4000/&symbol=login` lalu tekan **Enter**.
4. Amati bahwa server mengeksekusi permintaan ke jaringan lokalnya sendiri dan merender halaman login internal.

### 4. Bukti Eksploitasi (Proof of Concept / PoC)
![Bukti Eksploitasi Temuan 1](assets/poc-1.png)

### 5. Dampak (Impact)
Penyerang dapat memetakan port dan layanan internal yang tidak terekspos ke publik (*internal port scanning*), membaca data sensitif dari layanan lokal di dalam jaringan server/container, atau mengakses endpoint metadata cloud (`169.254.169.254`).

### 6. Rekomendasi Perbaikan (Remediation)
Jangan menerima URL penuh dari input pengguna. Tetapkan domain tujuan yang diizinkan (*strict allowlist*) secara hardcoded di sisi backend dan validasi input `symbol` hanya menggunakan karakter alfanumerik.

```javascript
const ALLOWED_BASE_URL = "https://finance.yahoo.com/quote/";

function handleResearch(req, res) {
    const symbol = (req.query.symbol || "").trim();
    if (!/^[A-Za-z0-9.-]{1,10}$/.test(symbol)) return res.status(400).send("Invalid symbol");
    needle.get(ALLOWED_BASE_URL + encodeURIComponent(symbol), (err, response, body) => {});
}
```

---

## Temuan #2: Cross-Site Request Forgery (CSRF) pada Pembaruan Kontribusi Gaji

### 1. Informasi Kerentanan
* **Kategori OWASP:** A01:2021 - Broken Access Control
* **Severity:** Medium
* **Endpoint / Lokasi:** `POST /contributions` (`app/routes/contributions.js`)

### 2. Deskripsi
Endpoint `POST /contributions` yang berfungsi mengubah persentase potongan gaji tidak menerapkan verifikasi *Anti-CSRF Token* maupun pengecekan header `Origin`/`Referer` serta atribut cookie `SameSite=Strict`.

### 3. Langkah Reproduksi (Steps to Reproduce)
1. Login ke aplikasi OWASP NodeGoat (`user1`) dan buka menu **Contributions** (`http://localhost:4000/contributions`).
2. Eksekusi skrip permintaan `POST` tanpa token CSRF melalui *Developer Console*: `fetch('/contributions', { method: 'POST', headers: { 'Content-Type': 'application/x-www-form-urlencoded' }, body: 'preTax=10&afterTax=5&roth=5' })`.
3. Muat ulang halaman `/contributions` dan amati bahwa persentase kontribusi gaji berubah menjadi `10%`, `5%`, dan `5%`.

### 4. Bukti Eksploitasi (Proof of Concept / PoC)
![Bukti Eksploitasi Temuan 2](assets/poc-2.png)

### 5. Dampak (Impact)
Penyerang dapat memaksa pengguna yang sedang login untuk mengubah pengaturan finansial dan potongan gaji mereka tanpa sepengetahuan korban melalui halaman web jebakan.

### 6. Rekomendasi Perbaikan (Remediation)
Terapkan validasi token anti-CSRF unik pada setiap form yang mengubah data dan konfigurasikan atribut cookie sesi menggunakan `sameSite: "strict"`.

```javascript
app.use(session({ secret: process.env.SESSION_SECRET, cookie: { httpOnly: true, sameSite: "strict", secure: true } }));
```

---

## Temuan #3: Penyimpanan Kata Sandi Plaintext (Cryptographic Failures) pada Database

### 1. Informasi Kerentanan
* **Kategori OWASP:** A02:2021 - Cryptographic Failures
* **Severity:** Critical
* **Endpoint / Lokasi:** Database MongoDB `nodegoat`, koleksi `users` (`app/data/user-dao.js`)

### 2. Deskripsi
Aplikasi menyimpan kredensial kata sandi pengguna ke dalam koleksi `users` pada database MongoDB secara langsung dalam format teks biasa (*plaintext*) tanpa menggunakan algoritma *cryptographic password hashing* maupun *salting*.

### 3. Langkah Reproduksi (Steps to Reproduce)
1. Pastikan container database OWASP NodeGoat (`nodegoat-mongo-1`) sedang berjalan.
2. Jalankan perintah `docker exec -it nodegoat-mongo-1 mongo nodegoat --eval "db.users.find({}, {userName: 1, password: 1, _id: 0})"` pada terminal.
3. Amati output terminal yang menampilkan seluruh username beserta kata sandi pengguna dalam bentuk teks biasa (`Admin_123`, `User1_123`, `User2_123`).

### 4. Bukti Eksploitasi (Proof of Concept / PoC)
![Bukti Eksploitasi Temuan 3](assets/poc-3.png)

### 5. Dampak (Impact)
Jika terjadi kebocoran basis data atau eksploitasi celah *NoSQL Injection*, penyerang dapat langsung membaca seluruh kata sandi akun administrator dan pengguna tanpa perlu melakukan *cracking*.

### 6. Rekomendasi Perbaikan (Remediation)
Gunakan algoritma *password hashing* modern seperti `bcrypt` (dengan *salt rounds* minimal 12) atau `Argon2id` sebelum menyimpan kata sandi ke dalam database.

```javascript
const bcrypt = require("bcrypt");
const hashedPassword = await bcrypt.hash(plainPassword, 12);
```
