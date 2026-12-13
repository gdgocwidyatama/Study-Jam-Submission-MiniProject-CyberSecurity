# Laporan Bug Bounty — OWASP NodeGoat

* **Nama Lengkap:** Isa Anita
* **Email Terdaftar:** isaanita30@gmail.com
* **Tanggal Pengujian:** 13/12/2026
* **Target:** OWASP NodeGoat

---

## Ringkasan Eksekutif (Executive Summary)

Berikut ringkasan 4 kerentanan dari kategori OWASP Top 10:2021 yang ditemukan saat pengujian aplikasi OWASP NodeGoat secara lokal, beserta hasil perbaikannya.

| No | Judul Kerentanan | Kategori OWASP | Severity | Endpoint / Fitur Terdampak |
| :---: | :--- | :--- | :---: | :--- |
| 1 | IDOR pada Halaman Allocations & Akses Halaman Admin Benefits | A01:2021 - Broken Access Control | High (CVSS 8.1) | `/allocations/:userId`, `/benefits` |
| 2 | Server-Side JavaScript Injection melalui `eval()` pada Halaman Contributions | A03:2021 - Injection | High (CVSS 8.8) | `/contributions` |
| 3 | Security Misconfiguration pada HTTP Header, Session Cookie, & Config | A05:2021 - Security Misconfiguration | Medium (CVSS 5.4) | `server.js`, `config/env/all.js` |
| 4 | Username Enumeration, Session Tidak Diregenerasi, & Password Plaintext | A07:2021 - Identification and Authentication Failures | High (CVSS 7.5) | `/login`, `/signup` |

---

## Temuan #1: IDOR pada Halaman Allocations & Akses Halaman Admin Benefits

### 1. Informasi Kerentanan
* **Kategori OWASP:** A01:2021 - Broken Access Control
* **Severity:** High (`CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:N` — Skor `8.1`)
* **Endpoint / Lokasi:** `GET /allocations/:userId` (`app/routes/allocations.js`) dan `GET/POST /benefits` (`app/routes/index.js`)

### 2. Deskripsi
Kerentanan ini terjadi karena aplikasi tidak mengecek hak akses pengguna dengan benar di sisi server. Pada `app/routes/allocations.js`, server mengambil `userId` langsung dari URL (`req.params.userId`) tanpa mencocokkannya dengan user yang sedang login (`req.session.userId`). Akibatnya, user biasa bisa melihat data alokasi keuangan milik user lain hanya dengan mengganti angka ID di URL.

Selain itu, pada `app/routes/index.js`, halaman `/benefits` yang seharusnya khusus untuk admin hanya diberi pengecekan `isLoggedIn` tanpa `isAdmin`. Jadi, user biasa tetap bisa membuka halaman tersebut dan melihat data *Benefits Start Date* semua karyawan.

### 3. Langkah Reproduksi (Steps to Reproduce)
1. Login ke aplikasi OWASP NodeGoat (`http://localhost:4000/login`) menggunakan akun user biasa `user1` dengan password `User1_123` (ID `2`, John Doe).
2. Buka menu **Allocations**, maka URL akan mengarah ke `http://localhost:4000/allocations/2` dan menampilkan data milik John Doe.
3. Ubah angka `2` di akhir URL menjadi `3` untuk mengakses data user lain:

   ```http
   GET /allocations/3 HTTP/1.1
   Host: localhost:4000
   Cookie: connect.sid=<SESSION_COOKIE_USER1>
   ```

4. Halaman tetap terbuka dan menampilkan data **Asset Allocations for Will Smith** (Domestic Stocks `31 %`, Funds `8 %`, Bonds `61 %`).
5. Masih memakai akun `user1`, buka langsung `http://localhost:4000/benefits`. Halaman admin berisi daftar karyawan (`John Doe` dan `Will Smith`) beserta tombol `Save` langsung bisa diakses.

### 4. Bukti Eksploitasi (Proof of Concept / PoC)
**Sebelum diperbaiki — User `user1` dapat membuka `/allocations/3` milik Will Smith:**

![Bukti IDOR pada halaman Allocations](./assets/poc-1-idor-allocations.png)

**Sebelum diperbaiki — User `user1` dapat membuka halaman admin `/benefits`:**

![Bukti akses halaman Benefits oleh user biasa](./assets/poc-1b-broken-access-benefits.png)

**Sesudah diperbaiki — Akses ke `/allocations/3` ditolak dengan `403 Forbidden` (dan `/benefits` diarahkan kembali ke `/login`):**

![Hasil perbaikan IDOR menjadi 403 Forbidden](./assets/fix-1-idor-blocked.png)

### 5. Dampak (Impact)
* User biasa dapat melihat data keuangan milik user lain maupun admin hanya dengan mengganti ID pada URL.
* User biasa dapat membuka halaman admin `/benefits` dan berpotensi mengubah tanggal mulai tunjangan karyawan lain tanpa izin.

### 6. Rekomendasi Perbaikan (Remediation)
Ambil `userId` dari sesi login (`req.session.userId`) dan tolak permintaan dengan status `403 Forbidden` apabila ID di URL berbeda dengan ID user yang login. Untuk halaman `/benefits`, tambahkan middleware `isAdmin` agar hanya admin yang bisa mengaksesnya.

**Perbaikan pada `app/routes/allocations.js`:**

```diff
     this.displayAllocations = (req, res, next) => {
-        const {
-            userId
-        } = req.params;
+        const sessionUserId = req.session.userId;
+        const requestedUserId = parseInt(req.params.userId, 10);
+
+        if (req.params.userId && requestedUserId !== parseInt(sessionUserId, 10)) {
+            return res.status(403).send("403 Forbidden: You are not authorized to view another user's allocations.");
+        }
+
+        const userId = sessionUserId;
```

**Perbaikan pada `app/routes/index.js`:**

```diff
-    app.get("/benefits", isLoggedIn, benefitsHandler.displayBenefits);
-    app.post("/benefits", isLoggedIn, benefitsHandler.updateBenefits);
+    app.get("/benefits", isLoggedIn, isAdmin, benefitsHandler.displayBenefits);
+    app.post("/benefits", isLoggedIn, isAdmin, benefitsHandler.updateBenefits);
```

---

## Temuan #2: Server-Side JavaScript Injection melalui `eval()` pada Halaman Contributions

### 1. Informasi Kerentanan
* **Kategori OWASP:** A03:2021 - Injection
* **Severity:** High (`CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H` — Skor `8.8`)
* **Endpoint / Lokasi:** `POST /contributions` (`app/routes/contributions.js` baris 32–34)

### 2. Deskripsi
Pada file `app/routes/contributions.js`, data yang dikirim dari form `preTax`, `afterTax`, dan `roth` diproses menggunakan fungsi `eval()`. Fungsi ini berbahaya karena langsung menjalankan teks input dari user sebagai kode JavaScript di sisi server, bukan sekadar mengubahnya menjadi angka.

### 3. Langkah Reproduksi (Steps to Reproduce)
1. Login ke aplikasi OWASP NodeGoat menggunakan akun `user1` (`User1_123`).
2. Buka menu **Contributions** pada `http://localhost:4000/contributions`.
3. Untuk menguji apakah input benar-benar dijalankan oleh `eval()`, masukkan ekspresi matematika `5+5` pada kolom **Employee Pre-Tax**, lalu isi `0` pada kolom **Roth Contribution** dan **Employee After Tax**:

   ```http
   POST /contributions HTTP/1.1
   Host: localhost:4000
   Content-Type: application/x-www-form-urlencoded
   Cookie: connect.sid=<SESSION_COOKIE_USER1>

   preTax=5%2B5&roth=0&afterTax=0
   ```

4. Klik tombol **Submit** dan amati hasilnya.
5. Server tidak menolak teks `"5+5"`, melainkan menghitungnya menggunakan `eval()` sehingga muncul pesan **"Contributions updated successfully."** dan nilai **Employee Pre-Tax** berubah menjadi **`10 %`**.

### 4. Bukti Eksploitasi (Proof of Concept / PoC)
**Sebelum diperbaiki — Input `5+5` dijalankan oleh `eval()` dan tersimpan sebagai `10 %`:**

![Bukti penggunaan eval pada halaman Contributions](./assets/poc-2-ssjs-eval-contributions.png)

**Sesudah diperbaiki — Input `5+5` ditolak dengan pesan `Invalid contribution percentages`:**

![Hasil perbaikan validasi input pada Contributions](./assets/fix-2-ssjs-rejected.png)

### 5. Dampak (Impact)
* Karena input user langsung dieksekusi oleh `eval()` di server Node.js, celah ini berisiko dimanfaatkan untuk menjalankan perintah JavaScript berbahaya di server hingga mengambil alih aplikasi atau membuat server berhenti berjalan.
* Input yang bukan angka valid tetap bisa lolos dan tersimpan ke database.

### 6. Rekomendasi Perbaikan (Remediation)
Hapus penggunaan `eval()` untuk memproses input form. Gunakan validasi regex angka bulat (`/^\d+$/`) terlebih dahulu sebelum mengubahnya ke integer dengan `parseInt(value, 10)` supaya input non-angka seperti `"5+5"` langsung ditolak.

**Perbaikan pada `app/routes/contributions.js`:**

```diff
-        const preTax = eval(req.body.preTax);
-        const afterTax = eval(req.body.afterTax);
-        const roth = eval(req.body.roth);
+        const parseStrictInt = (value) => {
+            if (typeof value !== "string" || !/^\d+$/.test(value.trim())) {
+                return NaN;
+            }
+            return parseInt(value.trim(), 10);
+        };
+
+        const preTax = parseStrictInt(req.body.preTax);
+        const afterTax = parseStrictInt(req.body.afterTax);
+        const roth = parseStrictInt(req.body.roth);
```

---

## Temuan #3: Security Misconfiguration pada HTTP Header, Session Cookie, & Config

### 1. Informasi Kerentanan
* **Kategori OWASP:** A05:2021 - Security Misconfiguration
* **Severity:** Medium (`CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:L/I:L/A:N` — Skor `5.4`)
* **Endpoint / Lokasi:** `server.js` (baris 38–142) dan `config/env/all.js` (baris 8–9)

### 2. Deskripsi
Pada file `server.js`, beberapa pengaturan keamanan penting masih dimatikan (dikomentari). Header `X-Powered-By: Express` masih muncul di respons HTTP, sedangkan header keamanan seperti `X-Frame-Options`, `X-Content-Type-Options`, `Content-Security-Policy`, dan `Cache-Control` belum diaktifkan.

Selain itu, cookie sesi masih memakai nama bawaan `connect.sid` tanpa atribut `SameSite` dan waktu kedaluwarsa (`maxAge`), fitur `autoescape` pada template Swig disetel `false`, serta kunci rahasia `cookieSecret` dan `cryptoKey` di `config/env/all.js` masih ditulis langsung di dalam kode.

### 3. Langkah Reproduksi (Steps to Reproduce)
1. Buka terminal lalu jalankan perintah `curl` ke endpoint `/login` untuk melihat HTTP response header:

   ```bash
   curl -sD - -o /dev/null http://localhost:4000/login
   ```

2. Amati respons header sebelum diperbaiki:

   ```http
   HTTP/1.1 200 OK
   X-Powered-By: Express
   Content-Type: text/html; charset=utf-8
   Content-Length: 7208
   set-cookie: connect.sid=s%3A29HPNsN8n0ETcwaEr26cMhfBkTrvLamV...; Path=/; HttpOnly
   ```

3. Terlihat header `X-Powered-By: Express` masih terbuka dan belum ada header keamanan (`X-Frame-Options`, `X-Content-Type-Options`, `Content-Security-Policy`, `Cache-Control`).
4. Setelah perbaikan diterapkan pada `server.js` dan `config/env/all.js`, jalankan ulang `curl` untuk memastikan seluruh header keamanan sudah aktif (`X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`, `Content-Security-Policy`, `Cache-Control: no-store`, cookie `sessionId` dengan `SameSite=Lax`) dan `X-Powered-By` sudah hilang.

### 4. Bukti Eksploitasi (Proof of Concept / PoC)
**Sebelum diperbaiki — Hasil pemeriksaan HTTP Response Header melalui terminal:**

![Bukti audit HTTP Security Headers](./assets/poc-3-security-misconfig.png)

**Sesudah diperbaiki — Seluruh HTTP Security Headers aktif, `X-Powered-By` hilang, dan cookie sesi memakai `sessionId` dengan `HttpOnly; SameSite=Lax; Expires`:**

![Hasil perbaikan HTTP Security Headers dan Session Cookie](./assets/fix-3-security-misconfig.png)

### 5. Dampak (Impact)
* Tanpa `X-Frame-Options`, halaman web bisa dimasukkan ke dalam `<iframe>` situs lain untuk serangan *Clickjacking*.
* Informasi framework (`X-Powered-By`, `connect.sid`) dan *secret key* yang tertulis langsung di kode memudahkan penyerang menargetkan celah yang spesifik atau memalsukan sesi.
* Dengan `autoescape: false`, aplikasi tidak memiliki proteksi bawaan terhadap XSS saat menampilkan data ke halaman HTML.

### 6. Rekomendasi Perbaikan (Remediation)
Nonaktifkan `x-powered-by`, aktifkan middleware `helmet` dan `dont-sniff-mimetype`, tambahkan `Content-Security-Policy`, ubah pengaturan cookie sesi (`name: "sessionId"`, `httpOnly: true`, `sameSite: "lax"`, `maxAge`), aktifkan `autoescape: true` pada Swig, serta pindahkan `cookieSecret` dan `cryptoKey` ke *environment variable*.

**Perbaikan pada `server.js`:**

```diff
-// const helmet = require("helmet");
+const helmet = require("helmet");
-//const nosniff = require('dont-sniff-mimetype');
+const nosniff = require("dont-sniff-mimetype");
...
+    app.disable("x-powered-by");
+    app.use(helmet.frameguard({ action: "deny" }));
+    app.use(helmet.noCache());
+    app.use(nosniff());
+    app.use((req, res, next) => {
+        res.setHeader("Content-Security-Policy", "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; font-src 'self' data:");
+        res.setHeader("Referrer-Policy", "strict-origin-when-cross-origin");
+        next();
+    });
...
     app.use(session({
+        name: "sessionId",
         secret: cookieSecret,
-        saveUninitialized: true,
-        resave: true
+        saveUninitialized: false,
+        resave: false,
+        cookie: {
+            httpOnly: true,
+            sameSite: "lax",
+            maxAge: 3600000
+        }
     }));
...
     swig.setDefaults({
-        autoescape: false
+        autoescape: true
     });
```

**Perbaikan pada `config/env/all.js`:**

```diff
+const crypto = require("crypto");
...
-    cookieSecret: "session_cookie_secret_key_here",
-    cryptoKey: "a_secure_key_for_crypto_here",
+    cookieSecret: process.env.COOKIE_SECRET || crypto.randomBytes(32).toString("hex"),
+    cryptoKey: process.env.CRYPTO_KEY || crypto.randomBytes(32).toString("hex"),
```

---

## Temuan #4: Username Enumeration, Session Tidak Diregenerasi, & Password Plaintext

### 1. Informasi Kerentanan
* **Kategori OWASP:** A07:2021 - Identification and Authentication Failures (terkait juga A02:2021 - Cryptographic Failures)
* **Severity:** High (`CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N` — Skor `7.5`)
* **Endpoint / Lokasi:** `POST /login` & `POST /signup` (`app/routes/session.js`, `app/data/user-dao.js`, `artifacts/db-reset.js`)

### 2. Deskripsi
Pada fitur login di `app/routes/session.js`, pesan error yang ditampilkan berbeda ketika username tidak ada (`"Invalid username"`) dan ketika username ada tetapi password salah (`"Invalid password"`). Hal ini membuat orang lain bisa menebak akun mana saja yang terdaftar di aplikasi.

Selain itu, saat user berhasil login, ID sesi tidak dibuat ulang (`req.session.regenerate()` tidak dipakai), sehingga berisiko terkena *Session Fixation*. Pada `app/data/user-dao.js` dan `artifacts/db-reset.js`, password user juga disimpan dalam bentuk teks biasa (*plaintext*) tanpa di-hash memakai `bcrypt`.

### 3. Langkah Reproduksi (Steps to Reproduce)
1. Buka halaman login `http://localhost:4000/login`.
2. Coba login dengan username yang tidak terdaftar (`nonexistent_test_user`) dan password bebas → aplikasi memunculkan pesan **`Invalid username`**.
3. Coba login dengan username yang ada (`user1`) tetapi password salah (`WrongPassword123`) → aplikasi memunculkan pesan **`Invalid password`**.
4. Cek kode di `app/data/user-dao.js` dan `artifacts/db-reset.js`, terlihat bahwa password disimpan langsung tanpa hashing (`User1_123`, `Admin_123`).

### 4. Bukti Eksploitasi (Proof of Concept / PoC)
**Sebelum diperbaiki — Muncul pesan spesifik `Invalid password` yang menandakan akun `user1` terdaftar:**

![Bukti Username Enumeration pada halaman Login](./assets/poc-4-auth-enumeration.png)

**Sesudah diperbaiki — Semua kegagalan login menampilkan pesan yang sama (`Invalid username and/or password`), dan login berhasil menggunakan `bcrypt`:**

![Hasil perbaikan pesan error login generik](./assets/fix-4-auth-generic-error.png)

### 5. Dampak (Impact)
* Penyerang bisa mengumpulkan daftar username yang valid di sistem untuk mencoba menebak password (*brute force*).
* Jika database bocor, semua password user dan admin bisa langsung terbaca karena tidak di-hash.
* Tanpa regenerasi session ID saat login, akun lebih berisiko dibajak lewat *Session Fixation*.

### 6. Rekomendasi Perbaikan (Remediation)
Samakan pesan error login menjadi `"Invalid username and/or password"`, panggil `req.session.regenerate()` setiap kali login berhasil, serta gunakan `bcrypt` (`bcrypt.hashSync` dan `bcrypt.compareSync`) untuk menyimpan dan mengecek password.

**Perbaikan pada `app/routes/session.js`:**

```diff
-                        loginError: invalidUserNameErrorMessage,
+                        loginError: errorMessage,
...
-                        loginError: invalidPasswordErrorMessage,
+                        loginError: errorMessage,
...
-            req.session.userId = user._id;
-            return res.redirect(user.isAdmin ? "/benefits" : "/dashboard");
+            return req.session.regenerate((regenErr) => {
+                if (regenErr) return next(regenErr);
+                req.session.userId = user._id;
+                return res.redirect(user.isAdmin ? "/benefits" : "/dashboard");
+            });
```

**Perbaikan pada `app/data/user-dao.js`:**

```diff
-            password //received from request param
+            password: bcrypt.hashSync(password, bcrypt.genSaltSync(10))
...
-        const comparePassword = (fromDB, fromUser) => {
-            return fromDB === fromUser;
+        const comparePassword = (plainPassword, hashedPassword) => {
+            return bcrypt.compareSync(plainPassword, hashedPassword);
         };
```

**Perbaikan pada `artifacts/db-reset.js`:**

```diff
-        "password": "Admin_123",
+        "password": "$2a$10$8Zo/1e8KM8QzqOKqbDlYlONBOzukWXrM.IiyzqHRYDXqwB3gzDsba", // Admin_123
-        "password": "User1_123"
+        "password": "$2a$10$RNFhiNmt2TTpVO9cqZElb.LQM9e1mzDoggEHufLjAnAKImc6FNE86" // User1_123
-        "password": "User2_123"
+        "password": "$2a$10$Tlx2cNv15M0Aia7wyItjsepeA8Y6PyBYaNdQqvpxkIUlcONf1ZHyq" // User2_123
```
