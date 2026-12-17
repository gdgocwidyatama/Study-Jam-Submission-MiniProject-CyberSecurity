# Laporan Bug Bounty — OWASP NodeGoat

* **Nama Lengkap:** Naufal Dheana Hanafi
* **Email Terdaftar:** ndheanahanafi@gmail.com
* **Tanggal Pengujian:** 06/12/2026
* **Target:** OWASP NodeGoat

---

## Ringkasan Eksekutif (Executive Summary)

| No | Judul Kerentanan | Kategori OWASP | Severity | Endpoint / Fitur Terdampak |
| :---: | :--- | :--- | :---: | :--- |
| 1 | Server-Side JS Injection | A05:2025 - Injection | Critical | `/contributions` |
| 2 | Stored XSS | A05:2025 - Injection | Medium | `/profile` |
| 3 | IDOR (Broken Access Control) | A01:2025 - Broken Access Control | High | `/allocations/{id}` |
| 4 | Missing Security Headers & Server Info Disclosure | A02:2025 - Security Misconfiguration | Low | `/*` |

---

## Temuan #1: Server-Side JS Injection

### 1. Informasi Kerentanan
* **Kategori OWASP:** A05:2025 - Injection
* **Severity:** Critical
* **Endpoint / Lokasi:** `POST http://localhost:4000/contributions`

### 2. Deskripsi
Input persentase kontribusi pada halaman Contributions diproses langsung di sisi server pada `routes/contributions.js` menggunakan fungsi `eval()` tanpa validasi angka terlebih dahulu. Akibatnya, input teks dari pengguna ikut dieksekusi sebagai kode JavaScript di runtime Node.js server.

### 3. Langkah Reproduksi (Steps to Reproduce)
1. Login ke OWASP NodeGoat di `http://localhost:4000/login`.
2. Buka halaman **Contributions** pada endpoint `http://localhost:4000/contributions`.
3. Masukkan payload berikut pada kolom `Pre-Tax`:

   ```text
   res.end(require('child_process').execSync('whoami').toString())
   ```

4. Klik tombol `[Submit]` dan amati respons yang muncul di layar.

### 4. Bukti Eksploitasi (Proof of Concept / PoC)
![Bukti Eksploitasi Temuan 1](./assets/poc-1.png)

### 5. Dampak (Impact)
Penyerang dapat menjalankan kode JavaScript secara langsung di server Node.js, termasuk mengeksekusi perintah sistem operasi seperti `whoami`, membaca file sensitif di server, mengubah data aplikasi, hingga mematikan layanan server.

### 6. Rekomendasi Perbaikan (Remediation)
Jangan gunakan `eval()`, `Function()`, atau `setTimeout()` dengan argumen string untuk memproses input pengguna. Konversi input menggunakan `parseFloat` atau `parseInt`, lalu pastikan nilainya benar-benar angka dan berada pada rentang yang valid.

```javascript
const preTax = parseFloat(req.body.preTax);
if (Number.isNaN(preTax) || preTax < 0 || preTax > 100) {
    return res.status(400).send("Input persentase tidak valid.");
}
```

---

## Temuan #2: Stored Cross-Site Scripting (XSS)

### 1. Informasi Kerentanan
* **Kategori OWASP:** A05:2025 - Injection
* **Severity:** Medium
* **Endpoint / Lokasi:** `POST http://localhost:4000/profile`

### 2. Deskripsi
Input pada kolom `First Name` dan `Last Name` di halaman **Profile** disimpan langsung ke database tanpa sanitasi, lalu ditampilkan kembali di pojok kanan atas tanpa output encoding pada `profile.js` dan `profile.html`. Karena itu, kode HTML atau JavaScript yang disimpan akan langsung dijalankan oleh browser saat halaman dibuka.

### 3. Langkah Reproduksi (Steps to Reproduce)
1. Login ke OWASP NodeGoat di `http://localhost:4000/login`.
2. Buka halaman **Profile** pada endpoint `http://localhost:4000/profile`.
3. Pada kolom `First Name`, masukkan payload XSS berikut:

   ```html
   <img src=x onerror=alert('xss')>
   ```

4. Isi kolom `Bank Routing #` sesuai format yang diminta, misalnya `0198212#`, lalu klik tombol `[Submit]`.
5. Refresh halaman, maka pop-up alert `xss` akan langsung muncul.

### 4. Bukti Eksploitasi (Proof of Concept / PoC)
![Bukti Eksploitasi Temuan 2](./assets/poc-2.png)

### 5. Dampak (Impact)
Skrip berbahaya yang tersimpan akan dieksekusi di browser setiap kali halaman dirender. Kondisi ini bisa dimanfaatkan untuk mencuri session cookie yang tidak dilindungi flag `HttpOnly`, membajak sesi pengguna, atau memodifikasi tampilan halaman.

### 6. Rekomendasi Perbaikan (Remediation)
Aktifkan fitur auto-escaping pada template engine Swig di `server.js` agar karakter khusus HTML otomatis di-encode sebelum ditampilkan, serta aktifkan flag `httpOnly: true` pada konfigurasi session cookie Express.

```javascript
swig.setDefaults({
    autoescape: true
});
```

---

## Temuan #3: Insecure Direct Object Reference (IDOR)

### 1. Informasi Kerentanan
* **Kategori OWASP:** A01:2025 - Broken Access Control
* **Severity:** High
* **Endpoint / Lokasi:** `GET http://localhost:4000/allocations/{id}`

### 2. Deskripsi
Aplikasi mengambil `userId` langsung dari parameter URL `req.params.userId` pada `routes/allocations.js` lalu memanggil `allocationsDAO.getByUserId` tanpa mengecek apakah akun yang sedang login berhak melihat data ID tersebut. Akibatnya, pengguna biasa bisa melihat data alokasi aset milik pengguna lain, termasuk milik **NodeGoat Admin**, cukup dengan mengganti angka ID di URL.

### 3. Langkah Reproduksi (Steps to Reproduce)
1. Login ke OWASP NodeGoat di `http://localhost:4000/login` menggunakan akun pengguna biasa.
2. Buka menu **Allocations**, sehingga URL mengarah ke halaman akun sendiri di `http://localhost:4000/allocations/4`.
3. Ubah angka ID di akhir URL menjadi `http://localhost:4000/allocations/1`, lalu tekan `Enter`.
4. Halaman langsung menampilkan data alokasi aset milik **NodeGoat Admin** tanpa adanya penolakan akses.

### 4. Bukti Eksploitasi (Proof of Concept / PoC)
**Halaman Allocations milik user sendiri:**
![Bukti Eksploitasi Temuan 3 - User Sendiri](./assets/poc-3.png)

**Halaman Allocations milik NodeGoat Admin:**
![Bukti Eksploitasi Temuan 3 - NodeGoat Admin](./assets/poc-4.png)

### 5. Dampak (Impact)
Pengguna yang sudah login dapat menebak atau mengganti angka ID pada URL untuk melihat data finansial dan alokasi aset milik seluruh pengguna lain, termasuk akun administrator.

### 6. Rekomendasi Perbaikan (Remediation)
Jangan mengambil `userId` dari parameter URL `req.params.userId` untuk mengakses data pribadi. Ambil ID pengguna langsung dari sesi login di server melalui `req.session.userId` atau tambahkan pengecekan otorisasi sebelum menampilkan data.

```javascript
const userId = req.session.userId;
allocationsDAO.getByUserId(userId, threshold, (err, allocations) => {
    // ...
});
```

---

## Temuan #4: Missing Security Headers & Server Info Disclosure

### 1. Informasi Kerentanan
* **Kategori OWASP:** A02:2025 - Security Misconfiguration
* **Severity:** Low
* **Endpoint / Lokasi:** `GET http://localhost:4000/dashboard` (berlaku di seluruh endpoint)

### 2. Deskripsi
Konfigurasi server Express pada `server.js` tidak menonaktifkan header bawaan `X-Powered-By` dan tidak menerapkan HTTP security headers seperti `X-Frame-Options`, `Content-Security-Policy`, `X-Content-Type-Options`, maupun `Strict-Transport-Security`. Akibatnya, informasi framework yang dipakai server terlihat jelas di setiap respons HTTP dan browser tidak mendapat proteksi tambahan dari sisi header.

### 3. Langkah Reproduksi (Steps to Reproduce)
1. Buka halaman aplikasi OWASP NodeGoat di `http://localhost:4000/dashboard`.
2. Buka DevTools browser dengan menekan `F12`, lalu masuk ke tab **Network**.
3. Refresh halaman dengan `F5` dan klik request dokumen utama `dashboard`.
4. Periksa bagian **Response Headers** dan amati munculnya header `X-Powered-By: Express` serta tidak adanya security headers standar.

### 4. Bukti Eksploitasi (Proof of Concept / PoC)
![Bukti Eksploitasi Temuan 4](./assets/poc-5.png)

### 5. Dampak (Impact)
Informasi pada header `X-Powered-By` mempermudah penyerang mengidentifikasi teknologi server yang digunakan untuk mencari celah spesifik pada Express. Selain itu, ketiadaan `X-Frame-Options` dan `Content-Security-Policy` meningkatkan risiko serangan clickjacking serta memperbesar dampak jika terjadi XSS.

### 6. Rekomendasi Perbaikan (Remediation)
Nonaktifkan header `X-Powered-By` pada aplikasi Express dan pasang middleware `helmet` di `server.js` agar seluruh HTTP security headers standar otomatis diterapkan di setiap respons.

```javascript
const helmet = require("helmet");

app.disable("x-powered-by");
app.use(helmet());
```