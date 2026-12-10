# Laporan Bug Bounty — OWASP NodeGoat

- **Nama Lengkap:** Fadhil Said Abdul
- **Email Terdaftar:** fadhilsaidabdul@gmail.com
- **Tanggal Pengujian:** 10/12/2026
- **Target:** OWASP NodeGoat (`http://localhost:4000`)

---

## Ringkasan Eksekutif (Executive Summary)

| No | Judul Kerentanan | Kategori OWASP | Severity | Endpoint / Fitur Terdampak |
| :--- | :--- | :--- | :--- | :--- |
| 1 | Cross-Site Request Forgery (CSRF) pada Pembaruan Kontribusi | A01:2021 - Broken Access Control | High | `POST /contributions` (`app/routes/contributions.js`) |
| 2 | Penyimpanan Kata Sandi dalam Bentuk Teks Biasa (Cleartext Password) | A02:2021 - Cryptographic Failures | Critical | `POST /signup` & `POST /login` (`app/data/user-dao.js`) |
| 3 | Unvalidated Redirects and Forwards (Open Redirect) | A01:2021 - Broken Access Control | Medium | `GET /learn?url=` (`app/routes/index.js`) |

---

## Temuan #1: Cross-Site Request Forgery (CSRF) pada Pembaruan Kontribusi

### 1. Informasi Kerentanan
- **Kategori OWASP:** A01:2021 - Broken Access Control
- **Severity:** High
- **Endpoint / Lokasi:** `POST /contributions` (`server.js` & `app/routes/contributions.js`)

### 2. Deskripsi
Endpoint `POST /contributions` memproses perubahan persentase potongan gaji (*payroll contributions*) tanpa memvalidasi token anti-CSRF maupun memeriksa header `Origin`/`Referer` karena middleware `csrf()` pada `server.js` dalam kondisi nonaktif.

### 3. Langkah Reproduksi (Steps to Reproduce)
1. Login ke aplikasi OWASP NodeGoat menggunakan akun pengguna standar (`user1` dengan kontribusi awal `2%`).
2. Salin nilai cookie sesi `connect.sid` dari peramban yang sedang aktif.
3. Buka menu *Contributions* pada endpoint `http://localhost:4000/contributions`.
4. Kirimkan permintaan `POST` dari asal eksternal (`Origin: http://evil-attacker.com`) tanpa menyertakan token `_csrf`:
5. ```bash
   curl -i -X POST http://localhost:4000/contributions -H "Cookie: connect.sid=<SESSION_COOKIE>" -H "Origin: [http://evil-attacker.com](http://evil-attacker.com)" -d "preTax=10&afterTax=10&roth=5"
   ```
6. Server merespons `HTTP/1.1 200 OK` dan langsung mengubah persentase kontribusi menjadi `10%`, `5%`, dan `10%`.

### 4. Bukti Eksploitasi (Proof of Concept / PoC)
![Bukti Eksploitasi Temuan 1](assets/poc-1.png)

### 5. Dampak (Impact)
Penyerang dapat memaksa korban yang sedang login untuk mengubah alokasi potongan gaji pensiun secara tanpa sadar saat mengunjungi halaman web berbahaya.

### 6. Rekomendasi Perbaikan (Remediation)
Aktifkan proteksi anti-CSRF menggunakan middleware `csurf` pada Express dan sertakan token `_csrf` pada setiap formulir `POST`.

```javascript
app.use(csrf());
app.use((req, res, next) => {
  res.locals.csrftoken = req.csrfToken();
  next();
});
```

---

## Temuan #2: Penyimpanan Kata Sandi dalam Bentuk Teks Biasa (Cleartext Password)

### 1. Informasi Kerentanan
- **Kategori OWASP:** A02:2021 - Cryptographic Failures
- **Severity:** Critical
- **Endpoint / Lokasi:** `POST /signup` & `POST /login` (`app/data/user-dao.js`)

### 2. Deskripsi
Modul akses data pengguna (`app/data/user-dao.js`) menyimpan kata sandi pengguna secara langsung (*plaintext*) ke dalam koleksi `users` pada database MongoDB tanpa proses *cryptographic hashing*.

### 3. Langkah Reproduksi (Steps to Reproduce)
1. Jalankan lingkungan Docker OWASP NodeGoat dan pastikan kontainer MongoDB aktif.
2. Buka terminal dan akses kontainer database `nodegoat-mongo-1`.
3. Lakukan kueri langsung terhadap koleksi `users` pada database `nodegoat`.
4. Jalankan perintah berikut pada terminal:
5. ```bash
   docker exec -it nodegoat-mongo-1 mongo nodegoat --eval "db.users.find({}, {userName: 1, firstName: 1, lastName: 1, password: 1}).pretty()"
   ```
6. Seluruh kata sandi akun (`Admin_123`, `User1_123`, `User2_123`) terbaca utuh dalam bentuk teks biasa.

### 4. Bukti Eksploitasi (Proof of Concept / PoC)
![Bukti Eksploitasi Temuan 2](assets/poc-2.png)

### 5. Dampak (Impact)
Jika terjadi kebocoran database atau eksploitasi NoSQL Injection, penyerang langsung memperoleh seluruh kredensial akun administrator maupun pengguna tanpa proses *cracking* (*account takeover* & *credential stuffing*).

### 6. Rekomendasi Perbaikan (Remediation)
Gunakan algoritma hashing kata sandi *salted* seperti `bcrypt` sebelum menyimpan kata sandi ke MongoDB dan gunakan `bcrypt.compareSync()` saat autentikasi.

```javascript
const hashedPassword = bcrypt.hashSync(password, bcrypt.genSaltSync(10));
const isMatch = bcrypt.compareSync(password, user.password);
```

---

## Temuan #3: Unvalidated Redirects and Forwards (Open Redirect)

### 1. Informasi Kerentanan
- **Kategori OWASP:** A01:2021 - Broken Access Control
- **Severity:** Medium
- **Endpoint / Lokasi:** `GET /learn?url=` (`app/routes/index.js`)

### 2. Deskripsi
Rute `GET /learn` pada berkas `app/routes/index.js` menerima parameter kueri `url` dan langsung meneruskannya ke `res.redirect(req.query.url)` tanpa validasi daftar putih (*allowlist*).

### 3. Langkah Reproduksi (Steps to Reproduce)
1. Login ke aplikasi OWASP NodeGoat menggunakan akun pengguna standar (`user1`).
2. Buka Developer Tools (`F12`), pilih tab *Network*, lalu centang *Keep log*.
3. Akses URL berikut melalui bilah alamat peramban:
4. ```text
   http://localhost:4000/learn?url=[https://example.com](https://example.com)
   ```
5. Tekan *Enter* dan amati respons pada tab *Network*.
6. Server merespons status `302 Found` dan mengarahkan peramban korban langsung ke domain eksternal `https://example.com`.

### 4. Bukti Eksploitasi (Proof of Concept / PoC)
![Bukti Eksploitasi Temuan 3](assets/poc-3.png)

### 5. Dampak (Impact)
Penyerang dapat menyalahgunakan tautan domain resmi aplikasi untuk meningkatkan keberhasilan serangan *phishing* ke situs eksternal.

### 6. Rekomendasi Perbaikan (Remediation)
Terapkan validasi daftar putih (*allowlist*) terhadap protokol dan *hostname* tujuan sebelum memanggil `res.redirect()`.

```javascript
const allowedHosts = ["www.khanacademy.org", "khanacademy.org"];
const parsedUrl = new URL(req.query.url);
if (parsedUrl.protocol === "https:" && allowedHosts.includes(parsedUrl.hostname)) {
  return res.redirect(parsedUrl.toString());
}
return res.status(400).send("Invalid or untrusted redirect URL");
```
