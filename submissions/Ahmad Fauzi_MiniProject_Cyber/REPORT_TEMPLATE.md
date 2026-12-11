# Laporan Bug Bounty — OWASP NodeGoat

* **Nama Lengkap:** Ahmad Fauzi
* **Email Terdaftar:** ahmadf0708@gmail.com
* **Tanggal Pengujian:** 9/12/2026
* **Target:** OWASP NodeGoat

---

## Ringkasan Eksekutif (Executive Summary)

| No | Judul Kerentanan | Kategori OWASP | Severity | Endpoint / Fitur Terdampak |
| :---: | :--- | :--- | :---: | :--- |
| 1 | Server-Side JavaScript Injection (SSJI) pada Halaman Contributions | A03:2021 - Injection | Critical | `/contributions` |
| 2 | Broken Access Control (Missing Function Level Access Control) pada Halaman Benefits | A01:2021 - Broken Access Control | High | `/benefits` |
| 3 | Stored Cross-Site Scripting (Stored XSS) pada Halaman Profile | A03:2021 - Injection (XSS) | High | `/profile` |

---

## Temuan #1: Server-Side JavaScript Injection (SSJI) pada Halaman Contributions

### 1. Informasi Kerentanan
* **Kategori OWASP:** A03:2021 - Injection
* **Severity:** Critical
* **Endpoint / Lokasi:** `POST /contributions` (`app/routes/contributions.js`)

### 2. Deskripsi
Halaman `/contributions` memungkinkan pengguna mengatur persentase kontribusi dana pensiun (Pre-Tax, After Tax, dan Roth). Pada sisi server, aplikasi memproses nilai input dari pengguna menggunakan fungsi `eval()` tanpa validasi tipe data terlebih dahulu. Akibatnya, input yang dimasukkan pengguna tidak hanya diperlakukan sebagai angka, melainkan dieksekusi langsung sebagai kode JavaScript di sisi server (Server-Side JavaScript Injection).

### 3. Langkah Reproduksi (Steps to Reproduce)
1. Login ke aplikasi OWASP NodeGoat menggunakan akun pengguna standar (`user1` / Doe).
2. Buka menu **Contributions** pada endpoint `http://localhost:4000/contributions`.
3. Masukkan ekspresi JavaScript berikut pada kolom input **Pre-Tax** (atau kolom kontribusi lainnya):

   ```text
   1+1
   ```

4. Klik tombol **Submit** dan amati hasil persentase yang ditampilkan pada tabel kontribusi. Aplikasi mengeksekusi ekspresi `1+1` dan menampilkan hasil `2 %` di halaman web.

### 4. Bukti Eksploitasi (Proof of Concept / PoC)
![Bukti Eksploitasi Temuan 1 - Server-Side JavaScript Injection](assets/poc-1.png)

### 5. Dampak (Impact)
Karena server mengeksekusi input pengguna menggunakan `eval()`, penyerang dapat menyisipkan perintah Node.js berbahaya untuk melakukan Remote Code Execution (RCE), membaca daftar file dan data sensitif pada server (misalnya dengan modul `fs`), melakukan Denial of Service (DoS) dengan menghentikan proses server, hingga mengambil alih kendali penuh atas sistem server.

### 6. Rekomendasi Perbaikan (Remediation)
Hindari penggunaan fungsi `eval()` untuk memproses input pengguna. Ganti fungsi `eval()` dengan konversi angka yang aman seperti `parseInt()` atau `Number()`, serta tambahkan validasi untuk memastikan input berupa angka dalam rentang yang diizinkan.

```javascript
// Sebelum (Rentan):
const preTax = eval(req.body.preTax);
const afterTax = eval(req.body.afterTax);
const roth = eval(req.body.roth);

// Sesudah (Aman):
const preTax = parseInt(req.body.preTax, 10);
const afterTax = parseInt(req.body.afterTax, 10);
const roth = parseInt(req.body.roth, 10);

if (isNaN(preTax) || isNaN(afterTax) || isNaN(roth) || preTax < 0 || afterTax < 0 || roth < 0) {
    return res.render("contributions", {
        updateError: "Invalid contribution percentages"
    });
}
```

---

## Temuan #2: Broken Access Control pada Halaman Benefits

### 1. Informasi Kerentanan
* **Kategori OWASP:** A01:2021 - Broken Access Control
* **Severity:** High
* **Endpoint / Lokasi:** `GET /benefits` dan `POST /benefits` (`app/routes/index.js`, `app/routes/benefits.js`)

### 2. Deskripsi
Fitur **Benefits** (`/benefits`) dirancang khusus untuk pengguna dengan hak akses **Admin** guna melihat dan mengubah tanggal mulai manfaat (Benefits Start Date) seluruh karyawan. Meskipun menu Benefits disembunyikan dari tampilan sidebar pengguna biasa, endpoint `/benefits` di sisi server hanya memeriksa status login (`isLoggedIn`) tanpa memverifikasi apakah pengguna tersebut memiliki hak akses admin (`isAdmin`). Akibatnya, pengguna standar dapat mengakses dan memodifikasi halaman admin hanya dengan mengetikkan URL secara langsung.

### 3. Langkah Reproduksi (Steps to Reproduce)
1. Login ke aplikasi OWASP NodeGoat menggunakan akun pengguna standar (`user1` / Doe) yang bukan merupakan Admin.
2. Perhatikan bahwa pada menu navigasi sebelah kiri tidak tersedia menu **Benefits**.
3. Akses endpoint admin secara langsung melalui kolom alamat URL browser:

   ```text
   http://localhost:4000/benefits
   ```

4. Tekan **Enter** dan amati respons aplikasi. Halaman **Benefits Start Date** terbuka dan menampilkan data seluruh pengguna lain (seperti Will Smith) lengkap dengan tombol **Save** untuk mengubah datanya.

### 4. Bukti Eksploitasi (Proof of Concept / PoC)
![Bukti Eksploitasi Temuan 2 - Broken Access Control](assets/poc-2.png)

### 5. Dampak (Impact)
Pengguna biasa tanpa otorisasi dapat melihat informasi internal milik seluruh karyawan lain serta memodifikasi jadwal benefits pengguna lain secara tidak sah (Privilege Escalation / modifikasi data ilegal), yang merusak integritas dan kerahasiaan data perusahaan.

### 6. Rekomendasi Perbaikan (Remediation)
Terapkan pemeriksaan otorisasi di sisi server (server-side access control) pada setiap endpoint sensitif, bukan sekadar menyembunyikan menu di antarmuka pengguna. Tambahkan middleware `isAdmin` pada routing `/benefits` di file `app/routes/index.js`.

```javascript
// Sebelum (Rentan — hanya cek login):
app.get("/benefits", isLoggedIn, benefitsHandler.displayBenefits);
app.post("/benefits", isLoggedIn, benefitsHandler.updateBenefits);

// Sesudah (Aman — wajib cek login dan hak akses admin):
app.get("/benefits", isLoggedIn, isAdmin, benefitsHandler.displayBenefits);
app.post("/benefits", isLoggedIn, isAdmin, benefitsHandler.updateBenefits);
```

---

## Temuan #3: Stored Cross-Site Scripting (Stored XSS) pada Halaman Profile

### 1. Informasi Kerentanan
* **Kategori OWASP:** A03:2021 - Injection (Cross-Site Scripting)
* **Severity:** High
* **Endpoint / Lokasi:** `POST /profile` (`app/routes/profile.js` dan konfigurasi template engine `server.js`)

### 2. Deskripsi
Aplikasi OWASP NodeGoat tidak melakukan sanitasi input maupun HTML output encoding secara otomatis (`autoescape: false` pada template engine Swig) saat menyimpan dan menampilkan data profil pengguna. Ketika kode JavaScript disisipkan ke kolom **First Name** pada halaman `/profile`, kode tersebut tersimpan secara permanen di database MongoDB dan langsung dieksekusi oleh browser setiap kali halaman yang menampilkan nama pengguna dimuat (termasuk pada navigation bar di seluruh halaman aplikasi).

### 3. Langkah Reproduksi (Steps to Reproduce)
1. Login ke aplikasi OWASP NodeGoat menggunakan akun pengguna standar (`user1` / Doe).
2. Buka menu **Profile** pada endpoint `http://localhost:4000/profile`.
3. Pada kolom **First Name**, masukkan payload XSS berikut:

   ```html
   <script>alert('XSS-PoC')</script>
   ```

4. Pastikan kolom **Bank Routing** terisi sesuai format validasi yang diminta (contoh: `0198212#`), lalu klik tombol **Submit**.
5. Amati respons browser: kotak pop-up bertuliskan `XSS-PoC` langsung muncul dan terus tereksekusi setiap kali halaman yang menampilkan profil/navbar dimuat ulang.

### 4. Bukti Eksploitasi (Proof of Concept / PoC)
![Bukti Eksploitasi Temuan 3 - Stored XSS](assets/poc-3.png)

### 5. Dampak (Impact)
Penyerang dapat menyisipkan skrip berbahaya yang tereksekusi secara otomatis pada browser korban (termasuk Admin saat membuka halaman `/benefits` atau profil pengguna). Skrip ini dapat digunakan untuk mencuri session cookie (Session Hijacking), mengambil alih akun korban, mengubah tampilan halaman (defacement), atau mengarahkan korban ke situs phishing.

### 6. Rekomendasi Perbaikan (Remediation)
Aktifkan fitur autoescape pada template engine agar karakter khusus HTML (`<`, `>`, `"`, `'`) diubah menjadi entitas HTML yang aman saat dirender, lakukan sanitasi input di sisi server, serta terapkan header keamanan `Content-Security-Policy (CSP)` dan flag `HttpOnly` pada cookie sesi.

```javascript
// Pada server.js — aktifkan autoescape pada template engine Swig:
swig.setDefaults({
    autoescape: true
});

// Tambahkan header keamanan menggunakan library Helmet:
const helmet = require("helmet");
app.use(helmet());
```