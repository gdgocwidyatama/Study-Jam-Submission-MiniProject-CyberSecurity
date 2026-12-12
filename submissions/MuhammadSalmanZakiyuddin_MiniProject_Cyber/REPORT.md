# Laporan Bug Bounty — OWASP NodeGoat

* **Nama Lengkap:** Muhammad Salman Zakiyuddin
* **Email Terdaftar:** salmanzakiyuddin@gmail.com
* **Tanggal Pengujian:** 04/12/2026 s.d. 12/12/2026
* **Target:** OWASP NodeGoat

---

## Ringkasan Eksekutif (Executive Summary)

| No | Judul Kerentanan | Kategori OWASP | Severity | Endpoint / Fitur Terdampak |
| :---: | :--- | :--- | :---: | :--- |
| 1 | Insecure Direct Object Reference (IDOR) pada Halaman Allocations | A01:2021 - Broken Access Control | Medium | `/allocations/:userId` |
| 2 | Server-Side JS Injection via eval() pada Halaman Contributions | A03:2021 - Injection | High | `/contributions` |
| 3 | Stored Cross-Site Scripting (XSS) pada Halaman Profile | A03:2021 - Injection | Medium | `/profile` |

---

## Temuan #1: Insecure Direct Object Reference (IDOR) pada Halaman Allocations

### 1. Informasi Kerentanan
* **Kategori OWASP:** A01:2021 - Broken Access Control
* **Severity:** Medium (CVSS 6.5)
* **Endpoint / Lokasi:** `GET /allocations/:userId` — `app/routes/allocations.js`, fungsi `displayAllocations`

### 2. Deskripsi
Endpoint `/allocations/:userId` mengambil `userId` langsung dari parameter URL (`req.params`) tanpa memverifikasi apakah user yang login berhak mengakses data tersebut. Akibatnya, user yang login bisa melihat data alokasi aset finansial milik user lain, termasuk akun admin, hanya dengan mengganti angka ID di URL.

### 3. Langkah Reproduksi (Steps to Reproduce)
1. Login ke aplikasi OWASP NodeGoat menggunakan akun `user1` / `User1_123`.
2. Buka menu `Allocations` pada endpoint `http://localhost:4000/allocations/2`.
3. Ganti angka ID pada URL secara manual menjadi `1`:

   ```text
   GET /allocations/1 HTTP/1.1
   Host: localhost:4000
   Status: 304 Not Modified
   ```

4. Amati respons aplikasi yang menampilkan data milik user lain (Node Goat Admin), bukan data milik user yang sedang login.

### 4. Bukti Eksploitasi (Proof of Concept / PoC)
![Sebelum patch - data admin bocor](assets/before-idor-admin-data.png)
![Sesudah patch - IDOR tertutup](assets/after-allocations-1.png)

### 5. Dampak (Impact)
Kebocoran data finansial sensitif (persentase alokasi saham, dana, obligasi) milik seluruh karyawan, termasuk admin, ke user biasa mana pun yang login, hanya dengan menebak/mengganti angka ID di URL.

### 6. Rekomendasi Perbaikan (Remediation)
Mengambil `userId` dari sesi login (`req.session`) alih-alih dari parameter URL, sehingga data yang ditampilkan selalu sesuai pemilik sesi, apa pun ID yang dimasukkan di URL.

```javascript
// Sebelum
const { userId } = req.params;

// Sesudah
const { userId } = req.session;
```

---
## Temuan #2: Server-Side JS Injection via eval() pada Halaman Contributions

### 1. Informasi Kerentanan
* **Kategori OWASP:** A03:2021 - Injection
* **Severity:** High (CVSS 8.8)
* **Endpoint / Lokasi:** `POST /contributions` — `app/routes/contributions.js`, fungsi `handleContributionsUpdate`

### 2. Deskripsi
Fungsi `handleContributionsUpdate()` menggunakan `eval()` untuk mengonversi input kontribusi dari user menjadi angka, tanpa validasi tipe data. Akibatnya, server mengeksekusi ekspresi JavaScript apa pun yang dikirim user, bukan hanya membaca angka biasa.

### 3. Langkah Reproduksi (Steps to Reproduce)
1. Login ke aplikasi OWASP NodeGoat menggunakan akun `user1` / `User1_123`.
2. Buka menu `Contributions` pada endpoint `http://localhost:4000/contributions`.
3. Masukkan payload berikut pada kolom `Employee After Tax`:

   ```text
   7*4
   ```

4. Klik tombol `Submit` dan amati respons aplikasi yang muncul.

### 4. Bukti Eksploitasi (Proof of Concept / PoC)
![Sebelum patch - eval menghasilkan 28](assets/before-ssjs-eval-28.png)
![Sesudah patch - parseInt menghasilkan 7](assets/after-ssjs-parseint-7.png)

### 5. Dampak (Impact)
Server mengeksekusi kode JavaScript arbitrer yang dikirim user. Berpotensi disalahgunakan untuk denial-of-service (`while(1)`), membaca file sistem, atau mengeksekusi perintah lain di server (Remote Code Execution).

### 6. Rekomendasi Perbaikan (Remediation)
Mengaktifkan auto-escaping pada konfigurasi template engine Swig di `server.js`, yang sebelumnya dinonaktifkan secara eksplisit.

```javascript
// Sebelum (server.js)
swig.setDefaults({
    autoescape: false
});

// Sesudah
swig.setDefaults({
    autoescape: true
});
```

### 7. Verifikasi
Setelah patch diterapkan, payload yang sama tidak lagi dieksekusi sebagai kode, melainkan ditampilkan sebagai teks biasa di navbar:

![Sesudah patch - XSS tertutup](assets/after-xss-patched.png)

---
## Temuan #3: Stored Cross-Site Scripting (XSS) pada Halaman Profile

### 1. Informasi Kerentanan
* **Kategori OWASP:** A03:2021 - Injection
* **Severity:** Medium (CVSS 5.4)
* **Endpoint / Lokasi:** `POST /profile` — `app/routes/profile.js`, field `firstName`/`lastName`

### 2. Deskripsi
Form profil mengirim nilai field nama depan dan nama belakang ke server, dan tanpa validasi apa pun langsung disimpan ke database. Nilai-nilai itu kemudian dikirim balik ke browser tanpa escaping yang benar untuk ditampilkan di menu kanan atas, sehingga kode HTML/JavaScript yang disisipkan ikut dieksekusi.

### 3. Langkah Reproduksi (Steps to Reproduce)
1.