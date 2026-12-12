# Laporan Bug Bounty - OWASP NodeGoat

* **Nama Lengkap:** Rafi Syahri Ramadani
* **Email Terdaftar:** rafisyahri1409@gmail.com
* **Tanggal Pengujian:** 12/12/2026
* **Target:** OWASP NodeGoat

---

## Ringkasan Eksekutif (Executive Summary)

| No | Judul Kerentanan | Kategori OWASP | Severity | Endpoint / Fitur Terdampak |
| :---: | :--- | :--- | :---: | :--- |
| 1 | Server-Side Request Forgery (SSRF) pada Fitur Stock Market Research | A10:2021 - Server-Side Request Forgery (SSRF) | High | `GET /research` (`app/routes/research.js`) |
| 2 | Broken Access Control (IDOR) pada Halaman Asset Allocations | A01:2021 - Broken Access Control | High | `GET /allocations/:userId` (`app/routes/allocations.js`) |
| 3 | Server-Side JavaScript Injection (RCE) pada Fitur Contributions | A03:2021 - Injection | Critical | `POST /contributions` (`app/routes/contributions.js`) |

---

## Temuan #1: Server-Side Request Forgery (SSRF) pada Fitur Stock Market Research

### 1. Informasi Kerentanan
* **Kategori OWASP:** A10:2021 - Server-Side Request Forgery (SSRF)
* **Severity:** High
* **Endpoint / Lokasi:** `GET /research` (`app/routes/research.js`)

### 2. Deskripsi
Aplikasi memiliki fitur **Stock Market Research** pada endpoint `/research` yang menerima parameter URL tujuan melalui query string `url` dan `symbol` untuk mengambil data dari server eksternal menggunakan library `needle` di sisi server. Karena tidak terdapat validasi atau pembatasan (*allowlist*) terhadap parameter `url`, penyerang dapat memanipulasi URL tersebut agar server mengirimkan permintaan HTTP ke layanan internal (`localhost`) maupun jaringan internal lainnya yang tidak dapat diakses langsung dari luar.

### 3. Langkah Reproduksi (Steps to Reproduce)
1. Login ke aplikasi OWASP NodeGoat (`http://localhost:4000`) menggunakan akun pengguna standar.
2. Buka menu **Research** pada endpoint `http://localhost:4000/research`.
3. Ubah parameter `url` pada address bar browser untuk mengarah ke layanan internal server dengan URL brikut:

   ```text
   http://localhost:4000/research?url=http://localhost:4000/login&symbol=%23
   ```

4. Tekan **Enter** dan amati bahwa server mengambil serta merender halaman internal `/login` secara langsung di dalam halaman `/research`.

### 4. Bukti Eksploitasi (Proof of Concept / PoC)
![Bukti Eksploitasi Temuan 1 - SSRF pada Research](assets/poc-1.png)

### 5. Dampak (Impact)
Penyerang dapat memanfaatkan server aplikasi sebagai perantara (*proxy*) untuk melakukan pemindaian port internal, mengakses endpoint administratif internal yang seharusnya terlindungi firewall, serta membaca metadata sensitif pada lingkungan cloud atau container internal.

### 6. Rekomendasi Perbaikan (Remediation)
Terapkan mekanisme *allowlist* domain yang diizinkan serta hindari menerima URL penuh secara langsung dari input pengguna; gunakan kode simbol saham saja sebagai parameter dan pastikan domain tujuan telah ditentukan secara statis di sisi server.

```javascript
// Perbaikan pada app/routes/research.js
const ALLOWED_BASE_URL = "https://finance.yahoo.com/quote/";

exports.displayResearch = (req, res, next) => {
    const symbol = req.query.symbol;
    // Validasi ketat hanya menerima karakter alfanumerik untuk simbol saham
    if (symbol && /^[A-Z0-9.-]{1,10}$/i.test(symbol)) {
        const targetUrl = `${ALLOWED_BASE_URL}${encodeURIComponent(symbol)}`;
        needle.get(targetUrl, (error, newResponse, body) => {
            if (!error && newResponse.statusCode === 200) {
                res.writeHead(200, { "Content-Type": "text/html" });
                res.write("<h1>The following is the stock information you requested.</h1>\n\n");
                res.write(body);
                return res.end();
            }
            return next(error);
        });
    } else {
        return res.render("research", { environmentalScripts: config.environmentalScripts });
    }
};
```

---

## Temuan #2: Broken Access Control (IDOR) pada Halaman Asset Allocations

### 1. Informasi Kerentanan
* **Kategori OWASP:** A01:2021 - Broken Access Control
* **Severity:** High
* **Endpoint / Lokasi:** `GET /allocations/:userId` (`app/routes/allocations.js`)

### 2. Deskripsi
Endpoint `/allocations/:userId` menggunakan parameter `userId` yang dikirimkan secara langsung melalui URL untuk mengambil data alokasi portofolio investasi pengguna dari database. Aplikasi tidak memberifikasi apakah `userId` diminta pada URL sesuai dengan identitas sesi pengguna yang sedang login (`req.session.userId`), sehingga terjadi celah *Insecure Direct Object Reference* (IDOR).

### 3. Langkah Reproduksi (Steps to Reproduce)
1. Login ke aplikasi OWASP NodeGoat menggunakan akun pengguna standar (`Doe`).
2. Buka menu **Allocations** pada sidebar kiri yang mengarah ke URL alokasi milik akun sendiri.
3. Ubah nilai parameter `userId` pada bagian akhir URL di address bar menjadi ID milik akun Administrator (`1`):

   ```text
   http://localhost:4000/allocations/1
   ```

4. Tekan **Enter** dan amati bahwa aplikasi menampilkan rincian aset investasi milik **Node Goat Admin** tanpa adanya penolakan akses.

### 4. Bukti Eksploitasi (Proof of Concept / PoC)
![Bukti Eksploitasi Temuan 2 - IDOR pada Allocations](assets/poc-2.png)

### 5. Dampak (Impact)
Setiap pengguna yang telah terautentikasi dapat melihat informasi keuangan dan rincian alokasi investasi milik seluruh pengguna lain maupun akun administrator hanya dengan menebak atau mengurutkan nomor ID pengguna (*enumeration*).

### 6. Rekomendasi Perbaikan (Remediation)
Jangan mengandalkan parameter ID dari URL untuk menentukan kepemilikan data. Gunakan `userId` yang tersimpan secara aman di dalam sesi server (`req.session.userId`) atau lakukan pengekekan otorisasi eksplisit sebelum mengembalikan data.

```javascript
// Perbaikan pada app/routes/allocations.js
exports.displayAllocations = (req, res, next) => {
    // Ambil userId langsung dari sesi pengguna yang terautentikasi
    const userId = req.session.userId;

    // Jika tetap menggunakan parameter URL, pastikan cocok dengan sesi pengguna
    if (req.params.userId && req.params.userId !== String(userId)) {
        return res.status(403).send("Forbidden: Anda tidak memiliki akses ke data pengguna lain.");
    }

    allocationsDAO.getByUserIdAndThreshold(userId, req.query.threshold, (err, allocations) => {
        if (err) return next(err);
        return res.render("allocations", {
            userId,
            allocations,
            environmentalScripts: config.environmentalScripts
        });
    });
};
```

---

## Temuan #3: Server-Side JavaScript Injection (RCE) pada Fitur Contributions

### 1. Informasi Kerentanan
* **Kategori OWASP:** A03:2021 - Injection
* **Severity:** Critical
* **Endpoint / Lokasi:** `POST /contributions` (`app/routes/contributions.js`)

### 2. Deskripsi
Pada fitur pembaruan persentase kontribusi gaji (`POST /contributions`), aplikasi memproses input string dari parameter `preTax`, `afterTax`, dan `roth` menggunakan fungsi berbahaya `eval()` di sisi server Node.js untuk mengonversi nilai menjadi angka, tanpa melakukan validasi tipe data terlebih dahulu. Hal ini memungkinkan penyerang menyuntikkan kode JavaScript arbitrer yang dieksekusi langsung oleh proses Node.js di server.

### 3. Langkah Reproduksi (Steps to Reproduce)
1. Login ke aplikasi OWASP NodeGoat menggunakan akun pengguna standar.
2. Buka menu **Contributions** pada endpoint `http://localhost:4000/contributions`.
3. Masukkan payload JavaScript berikut pada kolom input **Employee Pre-Tax**:

   ```javascript
   res.end(require('fs').readFileSync('/etc/passwd', 'utf8'))
   ```

4. Klik tombol **Submit** dan amati bahwa server mengeksekusi perintah tersebut serta menampilkan seluruh isi berkas sistem `/etc/passwd` ke layar browser.

### 4. Bukti Eksploitasi (Proof of Concept / PoC)
![Bukti Eksploitasi Temuan 3 - Server-Side JS Injection pada Contributions](assets/poc-3.png)

### 5. Dampak (Impact)
Kerentanan ini berdampak **Critical** karena memberikan kemampuan *Remote Code Execution* (RCE) penuh kepada penyerang. Penyerang dapat membaca berkas sensitif sistem operasi (seperti `/etc/passwd` maupun variabel lingkungan aplikasi), memodifikasi atau menghapus data di server, hingga mengambil alih kendali penuh atas host/container server.

### 6. Rekomendasi Perbaikan (Remediation)
Hapus sepenuhnya penggunaan fungsi `eval()` untuk mem-parsing input pengguna. Gunakan fungsi konversi numerik bawaan seperti `parseInt()` atau `Number()` disertai validasi rentang angka yang sah.

```javascript
// Perbaikan pada app/routes/contributions.js
const preTax = parseInt(req.body.preTax, 10);
const afterTax = parseInt(req.body.afterTax, 10);
const roth = parseInt(req.body.roth, 10);

// Validasi bahwa input merupakan angka valid dalam rentang 0-30%
const validations = [preTax, afterTax, roth].every(
    (val) => !Number.isNaN(val) && val >= 0 && val <= 30
);

if (!validations) {
    return res.render("contributions", {
        updateError: "Invalid contribution percentages",
        environmentalScripts: config.environmentalScripts
    });
}
```
