# Laporan Bug Bounty — OWASP NodeGoat

* **Nama Lengkap:** Teguh Pamungkas Prayudi
* **Email Terdaftar:** teguhpamungkasprayudi@gmail.com
* **Tanggal Pengujian:** 12/12/2026
* **Target:** OWASP NodeGoat (Local)

---

## Ringkasan Eksekutif (Executive Summary)

| No | Judul Kerentanan | Kategori OWASP | Severity | Endpoint / Fitur Terdampak |
| :---: | :--- | :--- | :---: | :--- |
| 1 | Insecure Direct Object Reference (IDOR) pada Halaman Allocations | A01:2021 - Broken Access Control | High | `GET /allocations/:userId` |
| 2 | Penyimpanan Password Plaintext, Data Sensitif Tanpa Enkripsi, dan HTTP Tanpa TLS | A02:2021 - Cryptographic Failures | High | `app/data/user-dao.js`, `app/data/profile-dao.js`, `config/env/all.js`, `server.js` |
| 3 | Server-Side JS Injection akibat Penggunaan `eval()` pada Halaman Contributions | A03:2021 - Injection | Critical | `POST /contributions` |
| 4 | Security Headers Tidak Aktif, Header `X-Powered-By` Terbuka, dan Konfigurasi Sesi & Template Lemah | A05:2021 - Security Misconfiguration | Medium | `server.js` |

---

## Temuan #1: Insecure Direct Object Reference (IDOR) pada Halaman Allocations

### 1. Informasi Kerentanan
* **Kategori OWASP:** A01:2021 - Broken Access Control
* **Severity:** High
* **Endpoint / Lokasi:** `GET /allocations/:userId` (`app/routes/allocations.js`, `app/data/allocations-dao.js`)

### 2. Deskripsi
Di file `app/routes/allocations.js`, handler `displayAllocations` langsung mengambil `userId` dari parameter URL (`req.params.userId`) tanpa mengecek apakah ID tersebut sesuai dengan pengguna yang sedang login (`req.session.userId`). Karena tidak ada pengecekan hak akses, user biasa yang sudah login bisa melihat data alokasi aset milik user lain cukup dengan mengganti angka ID di URL.

### 3. Langkah Reproduksi (Steps to Reproduce)
1. Login ke OWASP NodeGoat sebagai akun biasa (`user1` dengan `userId` = `2`).
2. Masuk ke menu **Allocations**, browser akan membuka halaman:

   ```text
   GET /allocations/2 HTTP/1.1
   Host: localhost:4000
   ```

3. Ubah angka ID di URL dari `/allocations/2` menjadi `/allocations/3` (milik `user2` / Will Smith):

   ```text
   GET /allocations/3 HTTP/1.1
   Host: localhost:4000
   ```

4. Halaman tetap terbuka dan menampilkan data portofolio (Domestic Stocks, Funds, Bonds) milik Will Smith meskipun saat itu sedang login sebagai `user1`.

### 4. Bukti Eksploitasi (Proof of Concept / PoC)
![Bukti Eksploitasi Temuan 1](./assets/poc-1.png)

### 5. Dampak (Impact)
User yang sudah login dapat melihat data keuangan dan identitas akun pengguna lain (`userName`, `firstName`, `lastName`, serta persentase saham, reksa dana, dan obligasi) tanpa izin.

### 6. Rekomendasi Perbaikan (Remediation)
Ambil `userId` langsung dari sesi (`req.session.userId`), bukan dari parameter URL `req.params`, atau tambahkan validasi otorisasi sebelum query ke database.

```javascript
this.displayAllocations = (req, res, next) => {
    const { userId } = req.session;
    if (!userId) {
        return res.status(401).redirect("/login");
    }

    const requestedId = parseInt(req.params.userId, 10);
    if (!Number.isNaN(requestedId) && requestedId !== parseInt(userId, 10) && !req.session.isAdmin) {
        return res.status(403).send("Forbidden");
    }

    const { threshold } = req.query;
    allocationsDAO.getByUserIdAndThreshold(userId, threshold, (err, allocations) => {
        if (err) return next(err);
        return res.render("allocations", {
            userId,
            allocations,
            environmentalScripts
        });
    });
};
```

---

## Temuan #2: Penyimpanan Password Plaintext, Data Sensitif Tanpa Enkripsi, dan HTTP Tanpa TLS

### 1. Informasi Kerentanan
* **Kategori OWASP:** A02:2021 - Cryptographic Failures
* **Severity:** High
* **Endpoint / Lokasi:** `app/data/user-dao.js`, `app/data/profile-dao.js`, `config/env/all.js`, dan `server.js`

### 2. Deskripsi
Dari pengecekan kode sumber dan database MongoDB lokal ditemukan beberapa masalah kriptografi:
1. **Password Plaintext:** Di `app/data/user-dao.js`, bagian hashing `bcrypt` diberi komentar sehingga password disimpan mentah di MongoDB dan dicek langsung dengan `fromDB === fromUser`.
2. **Data Profil Tanpa Enkripsi:** Di `app/data/profile-dao.js`, field sensitif seperti `ssn` dan `dob` juga disimpan apa adanya tanpa enkripsi.
3. **Secret Hardcoded:** Di `config/env/all.js`, nilai `cookieSecret` dan `cryptoKey` ditulis langsung di dalam kode.
4. **Koneksi HTTP Biasa:** Di `server.js`, aplikasi berjalan memakai `http.createServer(app)` tanpa HTTPS/TLS.

### 3. Langkah Reproduksi (Steps to Reproduce)
1. Cek isi koleksi `users` pada database MongoDB lokal (`mongodb://127.0.0.1:27017/nodegoat`) dan baca file `config/env/all.js` serta `app/data/user-dao.js`.

   ```text
   db.users.find({}, { userName: 1, password: 1, isAdmin: 1 })
   ```

2. Terlihat seluruh password user (`Admin_123`, `User1_123`, `User2_123`) tersimpan dalam bentuk plaintext di database, dan secret aplikasi ada di `config/env/all.js`.
3. Selain itu, saat membuka `http://localhost:4000/login`, semua data login dikirim lewat HTTP tanpa enkripsi TLS.

### 4. Bukti Eksploitasi (Proof of Concept / PoC)
![Bukti Eksploitasi Temuan 2](./assets/poc-2.png)

### 5. Dampak (Impact)
Jika database bocor atau lalu lintas jaringan lokal disadap, penyerang bisa langsung membaca password akun admin maupun user biasa serta data pribadi (`ssn`, `dob`), yang dapat berujung pada pengambilalihan akun.

### 6. Rekomendasi Perbaikan (Remediation)
1. Aktifkan kembali hashing password dengan `bcrypt` saat registrasi dan verifikasi login.
2. Enkripsi data sensitif (`ssn`, `dob`) memakai `aes-256-gcm` dengan IV acak per data.
3. Pindahkan `cookieSecret` dan `cryptoKey` ke environment variable (`process.env`) serta gunakan HTTPS di production.

```javascript
const bcrypt = require("bcrypt");
const crypto = require("crypto");

// Hash & cek password
const hashedPassword = bcrypt.hashSync(password, 12);
const isValid = bcrypt.compareSync(fromUser, fromDB);

// Enkripsi AES-256-GCM dengan IV acak
const ALGO = "aes-256-gcm";
const KEY = Buffer.from(process.env.CRYPTO_KEY, "hex");

function encryptText(text) {
    const iv = crypto.randomBytes(12);
    const cipher = crypto.createCipheriv(ALGO, KEY, iv);
    const encrypted = Buffer.concat([cipher.update(text, "utf8"), cipher.final()]);
    const tag = cipher.getAuthTag();
    return `${iv.toString("hex")}:${tag.toString("hex")}:${encrypted.toString("hex")}`;
}
```

---

## Temuan #3: Server-Side JS Injection akibat Penggunaan `eval()` pada Halaman Contributions

### 1. Informasi Kerentanan
* **Kategori OWASP:** A03:2021 - Injection
* **Severity:** Critical
* **Endpoint / Lokasi:** `POST /contributions` (`app/routes/contributions.js`)

### 2. Deskripsi
Pada fungsi `handleContributionsUpdate` di `app/routes/contributions.js`, input `preTax`, `afterTax`, dan `roth` dari form diproses memakai `eval()` sebelum dicek dengan `isNaN()`. Karena `eval()` mengeksekusi string input sebagai kode JavaScript di server Node.js, fitur ini rentan terhadap Server-Side JavaScript Injection (SSJI).

### 3. Langkah Reproduksi (Steps to Reproduce)
1. Login ke aplikasi OWASP NodeGoat sebagai `user1`.
2. Buka menu **Contributions** di `/contributions`.
3. Isi kolom **Employee Pre-Tax** (`preTax`) dengan operasi matematika `10+5`, lalu isi `roth` = `5` dan `afterTax` = `5`:

   ```text
   POST /contributions HTTP/1.1
   Host: localhost:4000
   Content-Type: application/x-www-form-urlencoded

   preTax=10%2B5&roth=5&afterTax=5
   ```

4. Klik **Submit**. Aplikasi menampilkan pesan `"Contributions updated successfully."` dan nilai **Employee Pre-Tax** berubah menjadi `15 %`, yang membuktikan string `10+5` dieksekusi oleh `eval()` di sisi server alih-alih ditolak sebagai input bukan angka.

### 4. Bukti Eksploitasi (Proof of Concept / PoC)
![Bukti Eksploitasi Temuan 3](./assets/poc-3.png)

### 5. Dampak (Impact)
Karena input dieksekusi langsung oleh `eval()` di runtime Node.js, penyerang dapat menjalankan kode JavaScript arbitrer di server, mengakses file atau environment variable, hingga membuat server crash (DoS).

### 6. Rekomendasi Perbaikan (Remediation)
Hapus penggunaan `eval()` dan ganti dengan parsing angka yang ketat menggunakan regex digit + `Number.parseInt(..., 10)`.

```javascript
this.handleContributionsUpdate = (req, res, next) => {
    const parseIntStrict = (val) => {
        if (typeof val !== "string" && typeof val !== "number") return NaN;
        const s = String(val).trim();
        return /^\d+$/.test(s) ? Number.parseInt(s, 10) : NaN;
    };

    const preTax = parseIntStrict(req.body.preTax);
    const afterTax = parseIntStrict(req.body.afterTax);
    const roth = parseIntStrict(req.body.roth);
    const { userId } = req.session;

    if ([preTax, afterTax, roth].some((n) => !Number.isInteger(n) || n < 0)) {
        return res.status(400).render("contributions", {
            updateError: "Invalid contribution percentages",
            userId,
            environmentalScripts
        });
    }

    if (preTax + afterTax + roth > 30) {
        return res.status(400).render("contributions", {
            updateError: "Contribution percentages cannot exceed 30 %",
            userId,
            environmentalScripts
        });
    }

    contributionsDAO.update(userId, preTax, afterTax, roth, (err, contributions) => {
        if (err) return next(err);
        contributions.updateSuccess = true;
        return res.render("contributions", {
            ...contributions,
            environmentalScripts
        });
    });
};
```

---

## Temuan #4: Security Headers Tidak Aktif, Header `X-Powered-By` Terbuka, dan Konfigurasi Sesi & Template Lemah

### 1. Informasi Kerentanan
* **Kategori OWASP:** A05:2021 - Security Misconfiguration
* **Severity:** Medium
* **Endpoint / Lokasi:** `server.js`

### 2. Deskripsi
Pada `server.js`, beberapa pengamanan dasar Express dan template engine sengaja dinonaktifkan (diberi komentar):
1. `helmet` dan `app.disable("x-powered-by")` tidak aktif, sehingga header `X-Powered-By: Express` muncul dan header keamanan (`X-Frame-Options`, `Content-Security-Policy`, `X-Content-Type-Options`, `Strict-Transport-Security`) tidak dikirim.
2. `express-session` masih memakai nama cookie default `connect.sid` tanpa flag `sameSite`, `secure`, maupun `maxAge`.
3. Middleware `csurf` diberi komentar dan `swig.setDefaults({ autoescape: false })` mematikan auto-escaping pada template HTML.

### 3. Langkah Reproduksi (Steps to Reproduce)
1. Buka terminal lalu cek response header dari halaman login:

   ```text
   curl.exe -I http://localhost:4000/login
   ```

2. Periksa `server.js` pada bagian middleware `helmet`, `session`, `csrf`, dan `swig.setDefaults`.
3. Pada output header terlihat `X-Powered-By: Express` masih dikirim, tidak ada header proteksi seperti `X-Frame-Options` / `CSP` / `X-Content-Type-Options`, dan cookie sesi `connect.sid` belum memiliki atribut `SameSite`, `Secure`, atau `Max-Age`.

### 4. Bukti Eksploitasi (Proof of Concept / PoC)
![Bukti Eksploitasi Temuan 4](./assets/poc-4.png)

### 5. Dampak (Impact)
Penyerang lebih mudah melakukan fingerprinting teknologi backend (`Express`), dan aplikasi menjadi lebih rentan terhadap serangan clickjacking, MIME-sniffing, CSRF, serta XSS karena auto-escaping template dimatikan.

### 6. Rekomendasi Perbaikan (Remediation)
Aktifkan `helmet`, matikan header `X-Powered-By`, lengkapi opsi cookie sesi, aktifkan `csurf`, dan nyalakan `autoescape: true` pada `swig`.

```javascript
const helmet = require("helmet");
const csrf = require("csurf");

app.disable("x-powered-by");
app.use(helmet());

app.use(session({
    name: "sessionId",
    secret: process.env.COOKIE_SECRET,
    saveUninitialized: false,
    resave: false,
    cookie: {
        httpOnly: true,
        secure: process.env.NODE_ENV === "production",
        sameSite: "lax",
        maxAge: 1000 * 60 * 60
    }
}));

app.use(csrf());
swig.setDefaults({ autoescape: true });
```
