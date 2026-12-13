# Laporan Bug Bounty — OWASP NodeGoat

* **Nama Lengkap:** Mohamad Ibnu Raffi
* **Email Terdaftar:** mibnuraffi13@gmail.com
* **Tanggal Pengujian:** 10/12/2026
* **Target:** OWASP NodeGoat

---

## Ringkasan Eksekutif (Executive Summary)

| No | Judul Kerentanan | Kategori OWASP | Severity | Endpoint / Fitur Terdampak |
| :---: | :--- | :--- | :---: | :--- |
| 1 | Server Side JavaScript Injection pada halaman Contributions | A05:2025 - Injection | High | `POST /contributions` |
| 2 | IDOR pada halaman Allocations | A01:2025 - Broken Access Control | Medium | `GET /allocations/:userId` |
| 3 | NoSQL Injection dalam operator MongoDB | A05:2025 - Injection | High | `GET /allocations/:userId?threshold=` |

---

## Temuan #1: SSJS Injection pada halaman Contributions

### 1. Informasi Kerentanan
* **Kategori OWASP:** A05:2025 - Injection
* **Severity:** High
* **Endpoint / Lokasi:** `POST /contributions`

### 2. Deskripsi
Ini adalah kerentanan Server Side JavaScript Injection, aplikasi menggunakan fungsi bawaan JavaScript `eval()` secara langsung untuk memparsing input mentah dari pengguna tanpa sanitasi atau validasi tipe data.

### 3. Langkah Reproduksi (Steps to Reproduce)
1. Login ke aplikasi OWASP NodeGoat menggunakan akun pengguna standar.
2. Buka menu `Contributions` dan perhatikan input box pada tabel.
3. Di kolom `New Payroll Contribution Percent` pada tabel, masukkan code injection seperti berikut pada salah satu input kolom:
   
   ```javascript
   res.end(require('fs').readdirSync('.').toString())
   ```
    
4. Klik enter dan daftar file di direktori kerja saat ini akan muncul

### 4. Bukti Eksploitasi (Proof of Concept / PoC)

![Proof of Concept 1](assets/poc%201.1.png)

![Proof of Concept 2](assets/poc%201.2.png)

### 5. Dampak (Impact)
Fungsi `eval()` mengeksekusi string apa pun yang diterimanya sebagai kode JavaScript di server side. Jika penyerang mengirimkan payload berisikan kode berbahaya seperti `process.exit()` untuk Denial of Service atau `require('child_process').exec(...)` untuk RCE, server Node.js akan menjalankan perintah tersebut dengan hak akses aplikasi.

### 6. Rekomendasi Perbaikan (Remediation)
Bisa dimitigasi dengan mengganti `eval()` dengan fungsi konversi tipe data yang lebih aman dan spesifik seperti `parseInt()` atau `parseFloat()` sehingga input hanya diproses sebagai nilai numerik dan tidak pernah dieksekusi sebagai kode.

```javascript
const preTax = parseInt(req.body.preTax);
const afterTax = parseInt(req.body.afterTax);
const roth = parseInt(req.body.roth);
```

---

## Temuan #2: IDOR pada halaman Allocations

### 1. Informasi Kerentanan
* **Kategori OWASP:** A01:2025 - Broken Access Control
* **Severity:** Medium
* **Endpoint / Lokasi:** `GET /allocations/:userId`

### 2. Deskripsi
Sebuah Insecure Direct Object Reference, aplikasi mengambil parameter `userId` langsung dari parameter URL (`req.params`) yang sepenuhnya dikendalikan oleh pengguna, lalu memakainya untuk mengambil data di database (`allocationsDAO.getByUserIdAndThreshold(userId, ...)`) tanpa memeriksa apakah `userId` tersebut benar-benar milik pengguna yang sedang login.

### 3. Langkah Reproduksi (Steps to Reproduce)
1. Login ke aplikasi OWASP NodeGoat menggunakan akun pengguna standar.
2. Pilih Allocations pada panel menu kiri
3. Pada URL, bisa dilihat `.../allocations/2` dimana angka terakhir adalah titik eksploitasi
4. Ubah angka tersebut menjadi 1 dan lihat data Asset Allocation user Admin

### 4. Bukti Eksploitasi (Proof of Concept / PoC)

![Proof of Concept 1](assets/poc%202.1.png)

![Proof of Concept 1](assets/poc%202.2.png)

### 5. Dampak (Impact)
Pengguna biasa yang sudah login dapat dengan mudah mengganti angka ID pada URL seperti `.../allocations/2` menjadi `.../allocations/1` atau `.../allocations/3` untuk mengintip dan mengakses data alkoasi aset milik pengguna lain secara tidak sah.

### 6. Rekomendasi Perbaikan (Remediation)
Mengambil `userId` dari objek sesi server yang terautentikasi alih-alih mempercayai input dari parameter URL.

```javascript
const { userId } = req.session;
```

---

## Temuan #3: NoSQL Injection dalam operator MongoDB

### 1. Informasi Kerentanan
* **Kategori OWASP:** A05:2025 - Injection
* **Severity:** High
* **Endpoint / Lokasi:** `GET /allocations/:userId?threshold=`

### 2. Deskripsi
Sebuah Server Side JavaScript Injection, aplikasi menyisipkan nilai mentah `threshold` dari pengguna langsung ke dalam string ekspresi JavaScript milik operator MongoDB `$where` menggunakan Template Literal tanpa sanitasi atau validasi tipe data (`$where: \ this.userId == ${parsedUserId} && this.stocks > '${threshold}'`). Karena operator `$where` mengevaluasi string tersebut sebagai kode JavaScript di mesin database MongoDB, penyerang dapat memutus tanda kutip tunggal dan menyuntikkan logika JavaScript arbitter.

### 3. Langkah Reproduksi (Steps to Reproduce)
1. Login ke aplikasi OWASP NodeGoat menggunakan akun pengguna standar.
2. Klik menu Allocations pada panel kiri.
3. Pada kolom input Filter Assets, masukkan angka normal seperti 10 lalu klik submit dan perhatikan bahwa URL sudah berubah menjadi `.../allocations/2?threshold=10` dan hanya menampilkan data alokasi dengan nilai saham di atas 10%
4. Di kolom input yang sama, masukkan payload berikut `1'; return 1 == '1`
5. Klik submit, permintaan yang dikirim nanti adalah `GET /allocations/2?threshold=1';%20return%201%20==%20'1`
6. Amati hasilnya, aplikasi akan menampilkan seluruh data alokasi milik semua pengguna di database

### 4. Bukti Eksploitasi (Proof of Concept / PoC)

![Proof of Concept 1](assets/poc%203.1.png) 

![Proof of Concept 2](assets/poc%203.2.png) 

### 5. Dampak (Impact)
Bisa terjadi kebocoran seluruh data dalam database serta lumpuhnya layanan aplikasi akibat seraangan Denial of Service akbiat eksekusi infinite loop yang mengabiskan kapasitas CPU database. 

### 6. Rekomendasi Perbaikan (Remediation)
Konversi input menjadi angka terlebih dahulu menggunakan `parseInt(threshold, 10)` dan vaidasi rentang nilainya sebelum memasukkannya ke dalam query

```javascript
const parsedThreshold = parseInt(threshold, 10);

if (parsedThreshold >= 0 && parsedThreshold <= 99) {
    return {$where: `this.userId == ${parsedUserId} && this.stocks > ${parsedThreshold}`};
}
```

atau menghindari penggunaan `$where` sama sekali dan gunakan operator standar MongoDB seperti `$gt` 

---
