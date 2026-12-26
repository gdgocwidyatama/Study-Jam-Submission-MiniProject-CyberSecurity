# Laporan Bug Bounty — OWASP NodeGoat

- **Nama Lengkap:** Mohammad Jhovan Firmansyah
- **Email Terdaftar:** jovanfirmansyah23@gmail.com
- **Tanggal Pengujian:** 12/12/2026
- **Target:** OWASP NodeGoat (`http://localhost:4000` — Local Docker Environment)

---

## Ringkasan Eksekutif (Executive Summary)

| No | Judul Kerentanan | Kategori OWASP | Severity | Endpoint / Fitur Terdampak |
| :--- | :--- | :--- | :--- | :--- |
| 1 | Broken Object Level Authorization (IDOR) pada Halaman Allocations | A01:2021 - Broken Access Control | Medium | `GET /allocations/:userId` |
| 2 | Broken Access Control (Vertical Privilege Escalation) pada Halaman Benefits | A01:2021 - Broken Access Control | High | `GET /benefits`, `POST /benefits` |
| 3 | Cross-Site Scripting (XSS) pada Halaman Profile | A03:2021 - Injection | Medium | `POST /profile` |

---

## Temuan #1: Broken Object Level Authorization (IDOR) pada Halaman Allocations

### 1. Informasi Kerentanan
- **Kategori OWASP:** A01:2021 - Broken Access Control
- **Severity:** Medium (`CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N` — Skor 6.5)
- **Endpoint / Lokasi:** `GET /allocations/:userId` (`app/routes/allocations.js`)

### 2. Deskripsi
Endpoint GET /allocations/:userId memproses parameter userId dari URL secara langsung tanpa mencocokkannya dengan req.session.userId. Celah Insecure Direct Object Reference (IDOR) ini muncul karena aplikasi hanya memeriksa apakah pengguna sudah terautentikasi, namun mengabaikan validasi otorisasi terhadap kepemilikan objek.

### 3. Langkah Reproduksi (Steps to Reproduce)
1. Login ke aplikasi OWASP NodeGoat menggunakan akun pengguna biasa (`user1` / `User1_123`).
2. Buka menu **Allocations** pada endpoint `/allocations/2` dan ganti parameter *2* menjadi angka yang lain, misal ubah menjadi 1.
3. Sekarang cek pada menu *Asset Allocations* akan berubah nama pemiliknya dan status allocationnya (Domestic Stocks, Funds, Bonds).

### 4. Bukti Eksploitasi (Proof of Concept / PoC)

**Eksploitasi Berhasil**
![Bukti Eksploitasi IDOR](assets/01-idor.png)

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
Meskipun menu Benefits tidak ditampilkan di antarmuka ketika pengguna standar login, rute backend GET /benefits dan POST /benefits tidak memvalidasi status req.session.isAdmin. Akibatnya, mekanisme proteksi hanya bertumpu pada penyembunyian tombol di sisi klien dan tetap memungkinkan akses langsung dari pengguna non-administrator.

### 3. Langkah Reproduksi (Steps to Reproduce)
1. Login ke aplikasi OWASP NodeGoat menggunakan akun pengguna non-admin (`user1` / `User1_123`).
2. Akses langsung endpoint `/benefits` melalui browser.
3. Amati respons aplikasi yang menampilkan tabel penuh **Benefits Start Date** untuk seluruh karyawan dengan status `200 OK`.

### 4. Bukti Eksploitasi (Proof of Concept / PoC)

**Akses Tanpa Hak Admin Berhasil :**
![Bukti Eksploitasi Benefits Before Patching](assets/02-benefits.png)

### 5. Dampak (Impact)
Melalui eskalasi hak akses vertikal (Vertical Privilege Escalation), pengguna biasa dapat melihat daftar tunjangan seluruh karyawan sekaligus memanipulasi tanggal mulai tunjangan (Benefits Start Date) milik akun lain dengan mengirimkan permintaan ke POST /benefits.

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

## Temuan #3: Cross-Site Scripting (XSS) pada Halaman Profile

### 1. Informasi Kerentanan
- **Kategori OWASP:** A03:2021 - Injection
- **Severity:** Medium (`CVSS:3.1/AV:N/AC:L/PR:L/UI:R/S:C/C:L/I:L/A:N` — Skor 5.4)
- **Endpoint / Lokasi:** `POST /profile` (`app/views/profile.html`, `app/routes/profile.js`)

### 2. Deskripsi
app/views/profile.html merender variabel input pengguna (firstName, lastName, dan firstNameSafeString) langsung ke dalam atribut HTML value dan href tanpa mekanisme HTML entity encoding. Celah ini diperparah oleh app/routes/profile.js yang tidak memvalidasi karakter khusus HTML pada kolom nama, sehingga penyerang dapat menyuntikkan tag HTML maupun event handler JavaScript yang tersimpan di basis data dan dieksekusi ulang saat halaman profil diakses.

### 3. Langkah Reproduksi (Steps to Reproduce)
1. Login ke aplikasi OWASP NodeGoat menggunakan akun pengguna standar (`user1` / `User1_123`).
2. Buka menu **Profile** pada endpoint `/profile`.
3. Masukkan payload berikut pada kolom **First Name**:
   ```html
   "><img src=x onerror=alert(document.domain)>
   ```
4. Klik tombol **Submit**, lalu muat ulang halaman `/profile` dan amati munculnya dialog pop-up `localhost` akibat eksekusi JavaScript.

### 4. Bukti Eksploitasi (Proof of Concept / PoC)

**Eksekusi JavaScript `alert('XSS')`:**
![Bukti Eksploitasi XSS Before Patching](assets/03-xss.png)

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
