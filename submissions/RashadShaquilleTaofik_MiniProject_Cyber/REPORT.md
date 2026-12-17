# Laporan Bug Bounty — OWASP NodeGoat

- **Nama Lengkap:** Rashad Shaquille Taofik
- **Email Terdaftar:** rashadshaq17@gmail.com
- **Tanggal Pengujian:** 08/12/2026
- **Target:** OWASP NodeGoat (`http://localhost:4000` — Local Docker Environment)

---

## Ringkasan Eksekutif (Executive Summary)

| No | Judul Kerentanan | Kategori OWASP | Severity | Endpoint / Fitur Terdampak |
| :--- | :--- | :--- | :--- | :--- |
| 1 | Broken Object Level Authorization (IDOR) pada Halaman Allocations | A01:2021 - Broken Access Control | Medium | `GET /allocations/:userId` |
| 2 | Broken Access Control (Vertical Privilege Escalation) pada Halaman Benefits | A01:2021 - Broken Access Control | High | `GET /benefits`, `POST /benefits` |
| 3 | Server-Side JavaScript Injection (SSJI) via `eval()` pada Halaman Contributions | A03:2021 - Injection | High | `POST /contributions` |
| 4 | Cross-Site Scripting (XSS) pada Halaman Profile | A03:2021 - Injection | Medium | `POST /profile` |

---

## Temuan #1: Broken Object Level Authorization (IDOR) pada Halaman Allocations

### 1. Informasi Kerentanan
- **Kategori OWASP:** A01:2021 - Broken Access Control
- **Severity:** Medium (`CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N` — Skor 6.5)
- **Endpoint / Lokasi:** `GET /allocations/:userId` (`app/routes/allocations.js`)

### 2. Deskripsi
Endpoint `GET /allocations/:userId` menerima parameter `userId` langsung dari URL tanpa memvalidasi apakah ID tersebut cocok dengan ID pengguna yang sedang login pada sesi aktif (`req.session.userId`). Akibatnya, aplikasi hanya memeriksa status autentikasi tanpa melakukan otorisasi kepemilikan objek (Insecure Direct Object Reference).

### 3. Langkah Reproduksi (Steps to Reproduce)
1. Login ke aplikasi OWASP NodeGoat menggunakan akun pengguna standar (`user1` / `User1_123`).
2. Buka menu **Allocations** pada endpoint `/allocations/2` dan tangkap permintaan HTTP-nya menggunakan Burp Suite Proxy, lalu kirim ke **Repeater**.
3. Ubah nilai parameter `userId` pada path URL dari `2` menjadi `1` (milik akun `admin`):
   ```http
   GET /allocations/1 HTTP/1.1
   Host: localhost:4000
   Cookie: connect.sid=<SESSION_USER1>
   ```
4. Klik **Send** dan amati respons server yang mengembalikan status `200 OK` beserta halaman **Asset Allocations for Node Goat Admin**.

### 4. Bukti Eksploitasi (Proof of Concept / PoC)

**Before Patching (Eksploitasi Berhasil — `200 OK`):**
![Bukti Eksploitasi IDOR Before Patching](assets/01-idor-before-patching.png)

**After Patching (Diblokir — `403 Forbidden`) & Uji Regresi Akses Sah (`200 OK`):**
![Bukti Verifikasi IDOR After Patching](assets/02-idor-after-patching.png)
![Bukti Uji Regresi Akses Sah](assets/05-regression-valid-user.png)

### 5. Dampak (Impact)
Pengguna standar dapat mengakses dan membaca informasi keuangan serta rincian portofolio investasi milik pengguna lain maupun administrator secara tidak sah hanya dengan melakukan enumerasi angka pada parameter `userId`.

### 6. Rekomendasi Perbaikan (Remediation)
Tambahkan validasi otorisasi pada sisi server sebelum mengambil data dari database untuk memastikan `userId` pada parameter URL sesuai dengan `req.session.userId` (atau pengguna memiliki hak akses administrator).

```javascript
// app/routes/allocations.js
this.displayAllocations = (req, res, next) => {
    const { userId } = req.params;

    if (String(req.session.userId) !== String(userId)) {
        return res.status(403).send("403 Forbidden: Anda tidak berhak mengakses data pengguna lain.");
    }

    allocationsDAO.getByUserIdAndThreshold(userId, threshold, (err, allocations) => {
        if (err) return next(err);
        return res.render("allocations", { userId, allocations, environmentalScripts });
    });
};
```

---

## Temuan #2: Broken Access Control (Vertical Privilege Escalation) pada Halaman Benefits

### 1. Informasi Kerentanan
- **Kategori OWASP:** A01:2021 - Broken Access Control
- **Severity:** High (`CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:N` — Skor 8.1)
- **Endpoint / Lokasi:** `GET /benefits`, `POST /benefits` (`app/routes/benefits.js`)

### 2. Deskripsi
Menu **Benefits** disembunyikan dari bilah navigasi antarmuka ketika pengguna standar login, tetapi handler backend pada rute `GET /benefits` dan `POST /benefits` tidak memverifikasi atribut peran administrator (`req.session.isAdmin`). Proteksi hanya bergantung pada penyembunyian elemen antarmuka di sisi klien.

### 3. Langkah Reproduksi (Steps to Reproduce)
1. Login ke aplikasi OWASP NodeGoat menggunakan akun pengguna non-admin (`user1` / `User1_123`).
2. Akses langsung endpoint `/benefits` melalui browser atau kirim permintaan HTTP berikut melalui Burp Suite Repeater:
   ```http
   GET /benefits HTTP/1.1
   Host: localhost:4000
   Cookie: connect.sid=<SESSION_USER1>
   ```
3. Klik **Send** dan amati respons aplikasi yang menampilkan tabel penuh **Benefits Start Date** untuk seluruh karyawan dengan status `200 OK`.

### 4. Bukti Eksploitasi (Proof of Concept / PoC)

**Before Patching (Akses Tanpa Hak Admin Berhasil — `200 OK`):**
![Bukti Eksploitasi Benefits Before Patching](assets/03-benefits-before-patching.png)

**After Patching (Ditolak Server — `403 Forbidden`):**
![Bukti Verifikasi Benefits After Patching](assets/04-benefits-after-patching.png)

### 5. Dampak (Impact)
Pengguna biasa dapat melakukan eskalasi hak akses vertikal (*Vertical Privilege Escalation*) untuk melihat data tunjangan seluruh karyawan sekaligus memodifikasi tanggal mulai tunjangan (*Benefits Start Date*) milik pengguna lain melalui `POST /benefits`.

### 6. Rekomendasi Perbaikan (Remediation)
Terapkan pemeriksaan peran administrator (`req.session.isAdmin`) secara eksplisit pada seluruh handler rute administratif sebelum memproses permintaan.

```javascript
// app/routes/benefits.js
this.displayBenefits = (req, res, next) => {
    if (!req.session.isAdmin) {
        return res.status(403).send("403 Forbidden: Akses khusus Administrator.");
    }

    benefitsDAO.getAllNonAdminUsers((err, users) => {
        if (err) return next(err);
        return res.render("benefits", { users, environmentalScripts });
    });
};

this.updateBenefits = (req, res, next) => {
    if (!req.session.isAdmin) {
        return res.status(403).send("403 Forbidden: Akses khusus Administrator.");
    }
    // ... proses pembaruan data
};
```

---

## Temuan #3: Server-Side JavaScript Injection (SSJI) via `eval()` pada Halaman Contributions

### 1. Informasi Kerentanan
- **Kategori OWASP:** A03:2021 - Injection
- **Severity:** High (`CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H` — Skor 8.8)
- **Endpoint / Lokasi:** `POST /contributions` (`app/routes/contributions.js`)

### 2. Deskripsi
Handler `POST /contributions` memproses nilai persentase kontribusi dari body permintaan (`req.body.preTax`, `req.body.afterTax`, `req.body.roth`) menggunakan fungsi `eval()`. Karena input pengguna dievaluasi langsung sebagai kode JavaScript di runtime Node.js tanpa sanitasi maupun validasi tipe data, penyerang dapat menyuntikkan perintah arbitrer di sisi server.

### 3. Langkah Reproduksi (Steps to Reproduce)
1. Login ke aplikasi OWASP NodeGoat menggunakan akun pengguna standar (`user1` / `User1_123`).
2. Buka menu **Contributions** pada endpoint `/contributions`, isi formulir, lalu kirim permintaan `POST /contributions` ke Burp Suite Repeater.
3. Ubah parameter `preTax` pada body permintaan dengan payload JavaScript yang di-URL-encode untuk membuang seluruh variabel lingkungan server (`process.env`):
   ```http
   POST /contributions HTTP/1.1
   Host: localhost:4000
   Cookie: connect.sid=<SESSION_USER1>
   Content-Type: application/x-www-form-urlencoded

   preTax=res.end%28JSON.stringify%28process.env%29%29&afterTax=10&roth=10
   ```
4. Klik **Send** dan amati respons server yang mengeksekusi payload serta mengembalikan objek JSON berisi konfigurasi internal server (`NODE_ENV`, `MONGO_URI`, `COOKIE_SECRET`).

### 4. Bukti Eksploitasi (Proof of Concept / PoC)

**Before Patching (Eksekusi Kode Server & Kebocoran `process.env`):**
![Bukti Eksploitasi SSJI Before Patching](assets/06-ssji-before-patching.png)

**After Patching (Payload Ditolak Validasi Numerik):**
![Bukti Verifikasi SSJI After Patching](assets/07-ssji-after-patching.png)

### 5. Dampak (Impact)
Penyerang terautentikasi dapat mengeksekusi kode JavaScript arbitrer pada server Node.js, membaca kredensial sensitif maupun rahasia sesi di `process.env`, memanipulasi respons HTTP, hingga melakukan *Remote Code Execution* (RCE) melalui modul `child_process`.

### 6. Rekomendasi Perbaikan (Remediation)
Hapus penggunaan fungsi `eval()` sepenuhnya dan gunakan fungsi konversi angka standar seperti `parseInt()` disertai validasi batas numerik (`isNaN()`).

```javascript
// app/routes/contributions.js
const preTax = parseInt(req.body.preTax, 10);
const afterTax = parseInt(req.body.afterTax, 10);
const roth = parseInt(req.body.roth, 10);

if (isNaN(preTax) || isNaN(afterTax) || isNaN(roth) || preTax < 0 || afterTax < 0 || roth < 0) {
    return res.render("contributions", {
        updateError: "Invalid contribution percentages",
        environmentalScripts
    });
}
```

---

## Temuan #4: Cross-Site Scripting (XSS) pada Halaman Profile

### 1. Informasi Kerentanan
- **Kategori OWASP:** A03:2021 - Injection
- **Severity:** Medium (`CVSS:3.1/AV:N/AC:L/PR:L/UI:R/S:C/C:L/I:L/A:N` — Skor 5.4)
- **Endpoint / Lokasi:** `POST /profile` (`app/views/profile.html`, `app/routes/profile.js`)

### 2. Deskripsi
Template `app/views/profile.html` merender variabel input pengguna (`firstName`, `lastName`, `firstNameSafeString`) ke dalam atribut HTML `value` dan `href` tanpa filter *HTML entity encoding*, sementara `app/routes/profile.js` tidak memvalidasi karakter khusus HTML pada kolom nama. Hal ini memungkinkan penyuntikan tag HTML maupun event handler JavaScript yang tersimpan di basis data dan dirender ulang ke halaman profil.

### 3. Langkah Reproduksi (Steps to Reproduce)
1. Login ke aplikasi OWASP NodeGoat menggunakan akun pengguna standar (`user1` / `User1_123`).
2. Buka menu **Profile** pada endpoint `/profile`.
3. Masukkan payload berikut pada kolom **First Name**:
   ```html
   "><img src=x onerror=alert(document.domain)>
   ```
4. Klik tombol **Submit**, lalu muat ulang halaman `/profile` dan amati munculnya dialog pop-up `localhost` akibat eksekusi JavaScript.

### 4. Bukti Eksploitasi (Proof of Concept / PoC)

**Before Patching (Eksekusi JavaScript `alert(document.domain)`):**
![Bukti Eksploitasi XSS Before Patching](assets/08-xss-before-patching.png)

**After Patching (Input Ditolak & Ter-Escape dengan Aman):**
![Bukti Verifikasi XSS After Patching](assets/09-xss-after-patching.png)

### 5. Dampak (Impact)
Penyerang dapat menyisipkan skrip berbahaya yang dieksekusi di peramban korban saat halaman profil dimuat, sehingga berisiko menyebabkan pencurian cookie sesi, pengalihan halaman (*phishing*), atau pemalsuan tindakan pengguna di dalam aplikasi.

### 6. Rekomendasi Perbaikan (Remediation)
Terapkan *context-aware output encoding* menggunakan filter `| escape` pada template Swig di `app/views/profile.html` serta tambahkan validasi *allowlist* regex di `app/routes/profile.js` agar kolom nama hanya menerima karakter yang sah.

```html
<!-- app/views/profile.html -->
<input type="text" class="form-control" id="firstName" name="firstName" value="{{firstName | escape}}" placeholder="Enter first name">
<input type="text" class="form-control" id="lastName" name="lastName" value="{{lastName | escape}}" placeholder="Enter last name">
<a href="{{firstNameSafeString | escape}}">Google search this profile by name</a>
```

```javascript
// app/routes/profile.js
const nameRegex = /^[a-zA-Z\s'-]{1,50}$/;
if (!nameRegex.test(firstName) || !nameRegex.test(lastName)) {
    return res.render("profile", {
        updateError: "Nama hanya boleh berisi huruf, spasi, tanda hubung, atau apostrof.",
        firstName: "",
        firstNameSafeString: "",
        lastName: "",
        ssn, dob, address, bankAcc, bankRouting, environmentalScripts
    });
}
```