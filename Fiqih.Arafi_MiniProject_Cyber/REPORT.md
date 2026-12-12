# Laporan Bug Bounty — OWASP NodeGoat

* **Nama Lengkap:** [Fiqih Arafi]
* **Email Terdaftar:** [fiqiharafi60@gmail.com]
* **Tanggal Pengujian:** [8/12/2026]
* **Target:** OWASP NodeGoat

---

## Ringkasan Eksekutif (Executive Summary)

| No | Judul Kerentanan | Kategori OWASP | Severity | Endpoint / Fitur Terdampak |
| :---: | :--- | :--- | :---: | :--- |
| 1 | [Stored Cross-Site Scripting (Stored XSS) pada Halaman Profile ] | A03:2021 - Injection | High | `/profile` |
| 2 | [Insecure Direct Object Reference (IDOR) pada Halaman Allocations] | A03:2021 - Broken Acces Control | Hight | `/allocations/:userId` |
| 3 | [Server-Side JavaScript Injection pada Halaman Contributions] | A03:2021 - Injection | Critical | `/contributions` |


---

## Temuan #1: [Stored XXS pada halaman profile]

### 1. Informasi Kerentanan
* **Kategori OWASP:** [A03:2021 - Injection]
* **Severity:** [High]
* **Endpoint / Lokasi:** `[POST /profile]`

### 2. Deskripsi
[Aplikasi memiliki celah Stored XSS pada halaman /profile karena input kolom First Name disimpan ke database tanpa sanitasi. Pada file tampilan (app/views/profile.html), fitur keamanan bawaan template engine Swig sengaja dimatikan memakai tag {% autoescape false %}. Akibatnya, browser langsung menjalankan kode <script> alih-alih menampilkannya sebagai teks biasa.]

### 3. Langkah Reproduksi (Steps to Reproduce)
1. Login ke aplikasi OWASP NodeGoat menggunakan akun pengguna standar (`sosro`).
2. Buka menu `[profile]` pada endpoint `[/profile]`.
3. Masukkan payload berikut pada kolom `[First Name]`:

   ```html
   [<script>alert('XSS Berhasil!')</script>]
   ```

4. **Last Name** `[sosro]`
   **SSN** `[123-45-6789]`
   **Bank Account #** `[123456789]`
   **Bank Routing #** `[011000015#]`
5. Klik tombol `[Submit]` dan amati respons aplikasi yang muncul.
   (browser langsung mengeksekusi *payload* dan menampilkan kotak peringatan *pop-up* `XSS Berhasil!`).

### 4. Bukti Eksploitasi (Proof of Concept / PoC)
> Pastikan gambar bukti sudah diunggah ke dalam folder `assets/` dan nama filenya sama persis (termasuk huruf besar dan kecil).

![assets/poc-1.png]

### 5. Dampak (Impact)
[Jika kerentanan ini dieksploitasi, skrip JavaScript berbahaya yang tersimpan di server akan dieksekusi secara otomatis pada sesi browser pengguna atau administrator yang membuka halaman profil terkait. Dampak yang ditimbulkan meliputi:

* Pencurian session cookie atau token autentikasi untuk melakukan pengambilalihan akun (Account Takeover).
* Pengalihan pengguna secara diam-diam ke situs phishing eksternal.
* Manipulasi tampilan halaman web (defacement) atau menjalankan aksi tidak sah atas nama korban.]

### 6. Rekomendasi Perbaikan (Remediation)
[Untuk mencegah eksekusi skrip berbahaya (Stored XSS) dan menghilangkan pop-up pada halaman profil, terapkan langkah mitigasi berikut:

* **Aktifkan Auto-Escaping pada Template Engine:** Hapus tag `{% autoescape false %}` dan `{% endautoescape %}` pada file `app/views/profile.html` agar template engine Swig melakukan HTML encoding otomatis pada setiap output variabel.
* **Validasi dan Sanitasi Input di Sisi Server:** Bersihkan input pengguna pada endpoint `POST /profile` sebelum disimpan ke database menggunakan library seperti `validator` atau `DOMPurify`.
* **Terapkan Content Security Policy (CSP):** Tambahkan middleware `helmet` pada Express.js untuk membatasi eksekusi inline script yang tidak sah di browser.]

```javascript
// Perbaikan pada Backend (app/routes/profile.js)
const validator = require("validator");

// Sanitasi input nama sebelum disimpan ke database
const firstName = validator.escape(req.body.firstName.trim());
const lastName = validator.escape(req.body.lastName.trim());
```

---
## Temuan #2: [Insecure Direct Object Reference (IDOR) pada Halaman Allocations]

### 1. Informasi Kerentanan
* **Kategori OWASP:** [A03:2021 - Broken Acces Control]
* **Severity:** [High]
* **Endpoint / Lokasi:** `[GET /allocations/:userId]`

### 2. Deskripsi
[Aplikasi memiliki celah Insecure Direct Object Reference (IDOR) pada fitur Allocations. Saat pengguna membuka halaman alokasi aset melalui parameter URL :userId, server tidak melakukan pengecekan otorisasi (authorization check) untuk memvalidasi apakah userId yang diminta pada URL sesuai dengan ID pengguna yang sedang login di sesi aktif. Akibatnya, pengguna dapat mengubah nilai parameter userId secara manual untuk mengakses informasi finansial milik akun lain.]

### 3. Langkah Reproduksi (Steps to Reproduce)
1. Login ke aplikasi OWASP NodeGoat menggunakan akun pengguna standar (`sosro`).
2. Buka menu `[allocations]` ehingga URL mengarah ke halaman alokasi milik akun tersebut..
3. Ubah nilai parameter userId pada bagian akhir URL di address bar browser menjadi 1 (ID milik administrator):

   
   ```text
   http://localhost:4000/allocations/1
   ```
4. Tekan *Enter* dan amati respons halaman yang muncul. Aplikasi langsung menampilkan rincian data alokasi aset milik *Node Goat Admin* (Domestic Stocks: 40%, Funds: 3%, Bonds: 57%) tanpa penolakan akses.
5. Begitu juga jika mengubah parameter userId pada bagian akhir URL di address bar browser menjadi 2/3 maka akan muncul rincian data alokasi yang lain

### 4. Bukti Eksploitasi (Proof of Concept / PoC)
> Pastikan gambar bukti sudah diunggah ke dalam folder `assets/` dan nama filenya sama persis (termasuk huruf besar dan kecil).

![assets/poc-2.png]

### 5. Dampak (Impact)
[ika kerentanan ini dieksploitasi, penyerang dengan akun pengguna biasa dapat melakukan pencurian data (horizontal/vertical privilege escalation) dan melihat seluruh rincian portofolio investasi maupun informasi finansial sensitif milik pengguna lain serta administrator hanya dengan mengganti angka userId pada URL.]

### 6. Rekomendasi Perbaikan (Remediation)
[Untuk mencegah akses tidak sah ke data pengguna lain, terapkan validasi otorisasi di sisi server sebelum mengambil data dari database dengan mencocokkan parameter URL terhadap ID pengguna di dalam sesi aktif (req.session.userId):

* *Validasi Kepemilikan Sesi (Authorization Check):* Pastikan backend memeriksa kesesuaian antara req.params.userId dengan req.session.userId. Jika tidak cocok, server harus menolak permintaan dengan status HTTP 403 Forbidden.
* *Gunakan ID Sesi Secara Langsung:* Hindari mengekspos userId pada parameter URL jika fitur tersebut memang hanya ditujukan untuk melihat data pribadi pengguna yang sedang login.]

```javascript
// Perbaikan pada Backend (app/routes/allocations.js)
const userId = req.params.userId;

// Validasi kesesuaian ID pada URL dengan sesi pengguna yang sedang login
if (req.session.userId !== userId) {
    return res.status(403).send("Akses ditolak: Anda tidak memiliki izin untuk melihat data alokasi pengguna lain.");
}
```

---

## Temuan #3: Server-Side JavaScript Injection pada Halaman Contributions

### 1. Informasi Kerentanan
* **Kategori OWASP:** A03:2021 - Injection
* **Severity:** Critical
* **Endpoint / Lokasi:** `[POST /contributions]`

### 2. Deskripsi
Aplikasi memiliki kerentanan Server-Side JavaScript Injection pada fitur Contributions. Input nilai persentase kontribusi yang dikirimkan oleh pengguna melalui permintaan HTTP POST (`preTax`, `afterTax`, dan `roth`) langsung dievaluasi menggunakan fungsi bawaan JavaScript `eval()` di sisi server tanpa validasi tipe data numerik terlebih dahulu. Akibatnya, penyerang dapat mencegat permintaan menggunakan proxy seperti Burp Suite dan menyisipkan kode JavaScript arbitrer yang langsung dijalankan oleh server Node.js.

### 3. Langkah Reproduksi (Steps to Reproduce)
1. Login ke aplikasi OWASP NodeGoat menggunakan akun pengguna standar (`user1`).
2. Buka menu **Contributions** (`http://localhost:4000/contributions`), aktifkan **Proxy Intercept** pada **Burp Suite**, lalu klik tombol **Submit** untuk menangkap permintaan `POST /contributions` dan kirimkan ke fitur **Repeater**.
3. Ubah nilai parameter `preTax` pada body permintaan menjadi payload JavaScript berikut:

   ```text
   preTax=res.end("Injection Berhasil!")&afterTax=10&roth=10
   ```

4. Klik tombol **Send** pada Burp Repeater dan amati panel **Response**. Server langsung mengeksekusi kode JavaScript yang disisipkan dan mengembalikan respons HTTP `200 OK` berisi teks `Injection Berhasil!`.

### 4. Bukti Eksploitasi (Proof of Concept / PoC)
> Pastikan gambar bukti sudah diunggah ke dalam folder `assets/` dan nama filenya sama persis (termasuk huruf besar dan kecil).

![assets/poc-3.png]

### 5. Dampak (Impact)
Jika kerentanan ini dieksploitasi, penyerang dapat melakukan *Remote Code Execution (RCE)* untuk menjalankan perintah sistem sewenang-wenang pada server, membaca variabel lingkungan (*environment variables*) yang menyimpan kredensial sensitif, memodifikasi atau menghapus file di server, hingga mengambil alih kendali penuh atas sistem aplikasi.

### 6. Rekomendasi Perbaikan (Remediation)
Untuk mencegah eksekusi kode berbahaya di sisi server, hilangkan penggunaan fungsi `eval()` dan terapkan validasi tipe data yang ketat sebelum memproses input:

* **Hindari Penggunaan `eval()`:** Ganti fungsi `eval()` dengan fungsi konversi tipe data numerik yang aman seperti `parseInt()` atau `parseFloat()`.
* **Validasi Input Numerik di Sisi Server:** Pastikan setiap parameter kontribusi benar-benar berupa angka yang valid (`!isNaN()`) dan berada dalam rentang nilai yang wajar (0–100) sebelum diproses lebih lanjut.

```javascript
// Perbaikan pada Backend (app/routes/contributions.js)
const preTax = parseInt(req.body.preTax, 10);
const afterTax = parseInt(req.body.afterTax, 10);
const roth = parseInt(req.body.roth, 10);

if (isNaN(preTax) || isNaN(afterTax) || isNaN(roth)) {
    return res.status(400).send("Input kontribusi harus berupa angka yang valid.");
}
```

---
