# Laporan Bug Bounty — OWASP NodeGoat

- **Nama Lengkap:** Dzaki Ahmad Farid
- **Email Terdaftar:** dzakiahmadfarid@gmail.com
- **Tanggal Pengujian:** 09/12/2026
- **Target:** OWASP NodeGoat (`http://localhost:4000`)

---

## Ringkasan Eksekutif (Executive Summary)

| No | Judul Kerentanan | Kategori OWASP | Severity | Endpoint / Fitur Terdampak |
| :--- | :--- | :--- | :--- | :--- |
| 1 | Insecure Direct Object Reference (IDOR) | A01:2021 - Broken Access Control | High | `GET /allocations/:userId` (`app/routes/allocations.js`) |
| 2 | Stored Cross-Site Scripting (Stored XSS) | A03:2021 - Injection | High | `POST /profile` (`app/routes/profile.js`) |
| 3 | Server-Side JavaScript (SSJS) Injection | A03:2021 - Injection | Critical | `POST /contributions` (`app/routes/contributions.js`) |

---

## Temuan #1: Insecure Direct Object Reference (IDOR)

### 1. Informasi Kerentanan
- **Kategori OWASP:** A01:2021 - Broken Access Control
- **Severity:** High
- **Endpoint / Lokasi:** `GET /allocations/:userId` (`app/routes/allocations.js`)

### 2. Deskripsi
Fungsi `displayAllocations` mengambil parameter `userId` langsung dari URL (`req.params.userId`) tanpa memverifikasi kecocokannya dengan sesi pengguna yang sedang login (`req.session.userId`).

### 3. Langkah Reproduksi (Steps to Reproduce)
1. Login ke aplikasi OWASP NodeGoat menggunakan akun pengguna standar (`user1`).
2. Buka menu *Allocations* untuk melihat alokasi aset milik pengguna saat ini.
3. Ubah parameter `userId` pada bilah alamat peramban menjadi `1` (ID milik administrator):
4. ```text
   http://localhost:4000/allocations/1
   ```
5. Tekan *Enter* untuk memuat halaman.
6. Aplikasi menampilkan seluruh rincian data alokasi aset investasi milik **Node Goat Admin** secara tidak sah.

### 4. Bukti Eksploitasi (Proof of Concept / PoC)
![Bukti Eksploitasi Temuan 1](assets/poc-1.png)

### 5. Dampak (Impact)
Pengguna biasa yang terautentikasi dapat mengakses dan membaca informasi keuangan serta rincian alokasi investasi rahasia milik pengguna lain maupun administrator hanya dengan mengubah angka parameter `userId` pada URL.

### 6. Rekomendasi Perbaikan (Remediation)
Ambil identitas pengguna langsung dari sesi server (`req.session.userId`) alih-alih mempercayai parameter URL dari sisi klien.

```javascript
// Perbaikan pada app/routes/allocations.js
const { userId } = req.session;
```

---

## Temuan #2: Stored Cross-Site Scripting (Stored XSS)

### 1. Informasi Kerentanan
- **Kategori OWASP:** A03:2021 - Injection
- **Severity:** High
- **Endpoint / Lokasi:** `POST /profile` (`app/routes/profile.js` & `app/views/profile.html`)

### 2. Deskripsi
Input kolom profil (`lastName`, `firstName`, `address`) disimpan ke database MongoDB dan dirender kembali ke templat HTML (yang menonaktifkan *auto-escaping*) tanpa *HTML entity encoding*.

### 3. Langkah Reproduksi (Steps to Reproduce)
1. Login ke aplikasi OWASP NodeGoat menggunakan akun pengguna standar (`user1`).
2. Buka menu *Profile* pada endpoint `http://localhost:4000/profile`.
3. Masukkan payload skrip berbahaya berikut pada kolom **Last Name**:
4. ```html
   <script>alert('XSS_PoC_NodeGoat')</script>
   ```
5. Klik tombol **Submit** untuk menyimpan perubahan profil.
6. Peramban mengeksekusi payload JavaScript yang tersimpan dan memunculkan jendela pop-up alert.

### 4. Bukti Eksploitasi (Proof of Concept / PoC)
![Bukti Eksploitasi Temuan 2](assets/poc-2.png)

### 5. Dampak (Impact)
Penyerang dapat menyisipkan kode JavaScript berbahaya yang tersimpan secara permanen di database dan otomatis dieksekusi di peramban setiap kali halaman profil dibuka, berisiko pencurian sesi (*session hijacking*), pengalihan halaman, maupun manipulasi tampilan.

### 6. Rekomendasi Perbaikan (Remediation)
Lakukan *HTML entity encoding* menggunakan pustaka `ESAPI` sebelum merender data profil pengguna ke halaman HTML.

```javascript
// Perbaikan pada app/routes/profile.js
const encodedLastName = ESAPI.encoder().encodeForHTML(doc.lastName);
```

---

## Temuan #3: Server-Side JavaScript (SSJS) Injection

### 1. Informasi Kerentanan
- **Kategori OWASP:** A03:2021 - Injection
- **Severity:** Critical
- **Endpoint / Lokasi:** `POST /contributions` (`app/routes/contributions.js`)

### 2. Deskripsi
Fungsi `handleContributionsUpdate` memproses input numerik (`preTax`, `afterTax`, `roth`) menggunakan fungsi `eval()`, sehingga memungkinkan eksekusi ekspresi JavaScript secara langsung di sisi server Node.js.

### 3. Langkah Reproduksi (Steps to Reproduce)
1. Login ke aplikasi OWASP NodeGoat menggunakan akun pengguna standar (`user1`).
2. Buka menu *Contributions* pada endpoint `http://localhost:4000/contributions`.
3. Masukkan ekspresi aritmatika JavaScript berikut pada kolom **Pre-Tax (%)**:
4. ```javascript
   10 + 15
   ```
5. Klik tombol **Submit** untuk memperbarui kontribusi.
6. Server mengevaluasi ekspresi kode tersebut secara dinamis dan menyimpan hasilnya menjadi `25 %`.

### 4. Bukti Eksploitasi (Proof of Concept / PoC)
![Bukti Eksploitasi Temuan 3](assets/poc-3.png)

### 5. Dampak (Impact)
Penyerang dapat mengeksekusi kode JavaScript arbitrer pada server Node.js (*Remote Code Execution* / *Denial of Service*), membaca berkas sensitif sistem, maupun memanipulasi proses aplikasi di server.

### 6. Rekomendasi Perbaikan (Remediation)
Hindari penggunaan `eval()` pada input pengguna dan gunakan fungsi konversi angka eksplisit seperti `parseInt()`.

```javascript
// Perbaikan pada app/routes/contributions.js
const preTax = parseInt(req.body.preTax, 10);
const afterTax = parseInt(req.body.afterTax, 10);
const roth = parseInt(req.body.roth, 10);
```
