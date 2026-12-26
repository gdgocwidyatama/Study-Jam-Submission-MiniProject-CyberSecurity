# Laporan Bug Bounty — OWASP NodeGoat

* **Nama Lengkap:** Rizki Maulana Hakim
* **Email Terdaftar:** rizkimaulanahakim28@gmail.com
* **Tanggal Pengujian:** 13/12/2026
* **Target:** OWASP NodeGoat

---

## Ringkasan Eksekutif (Executive Summary)

| No | Judul Kerentanan | Kategori OWASP | Severity | Endpoint / Fitur Terdampak |
| :---: | :--- | :--- | :---: | :--- |
| 1 | Missing Function-Level Access Control pada Halaman Benefits | A01:2021 - Broken Access Control | High | `GET /benefits` & `POST /benefits` (`app/routes/index.js`) |
| 2 | NoSQL Injection pada Parameter `threshold` di Halaman Allocations | A03:2021 - Injection | High | `GET /allocations/:userId` (`app/data/allocations-dao.js`) |
| 3 | Session Fixation pada Proses Login | A07:2021 - Identification and Authentication Failures | Medium | `POST /login` (`app/routes/session.js`) |

---

## Temuan #1: Missing Function-Level Access Control pada Halaman Benefits

### 1. Informasi Kerentanan
* **Kategori OWASP:** A01:2021 - Broken Access Control
* **Severity:** High
* **Endpoint / Lokasi:** `GET /benefits` & `POST /benefits` (`app/routes/index.js`, `app/routes/benefits.js`)

### 2. Deskripsi
Di tampilan dashboard user biasa (`app/views/layout.html`), menu **Benefits** memang disembunyikan dan hanya muncul kalau akun berstatus admin (`user.isAdmin`). Masalahnya, di `app/routes/index.js`, route `GET /benefits` dan `POST /benefits` hanya dipasangi middleware `isLoggedIn` tanpa middleware pengecekan admin (`isAdmin`). Ditambah lagi, handler `displayBenefits` di `app/routes/benefits.js` langsung mengirim `user: { isAdmin: true }` ke halaman tersebut. Jadi, user biasa yang sudah login tetap bisa membuka dan mengubah halaman admin `/benefits` asalkan tahu URL-nya.

### 3. Langkah Reproduksi (Steps to Reproduce)
1. Login ke aplikasi OWASP NodeGoat memakai akun user standar (`Hakim Hakim`, Employee ID `4`). Pada sidebar dashboard, hanya ada menu user biasa dan menu **Benefits** tidak muncul.
2. Lakukan pencarian endpoint tersembunyi menggunakan `ffuf` dengan cookie sesi akun user biasa (`connect.sid`):

   ```bash
   ffuf -u http://localhost:4000/FUZZ -w /usr/share/seclists/Discovery/Web-Content/raft-large-directories.txt -H "Cookie: connect.sid=<SESSION_COOKIE>" -mc 200
   ```

3. Dari hasil `ffuf`, muncul endpoint `/benefits` dengan status `200 OK` (`Size: 7627`).
4. Buka langsung URL `/benefits` di browser yang masih login sebagai user biasa:

   ```http
   GET /benefits HTTP/1.1
   Host: localhost:4000
   ```

5. Halaman **Benefits Start Date** langsung terbuka dan menampilkan seluruh daftar karyawan (`Employee ID 2: John Doe`, `Employee ID 3: Will Smith`, `Employee ID 4: Hakim Hakim`) lengkap dengan kolom tanggal dan tombol **Save**.

### 4. Bukti Eksploitasi (Proof of Concept / PoC)
![Tampilan Dashboard Akun Standar Tanpa Menu Benefits](assets/halaman_normal.png)

![Hasil Enumerasi Endpoint Tersembunyi Menggunakan FFUF](assets/mencari_endpoint_yang%20tersembunyi.png)

![Halaman Admin Benefits Terbuka Menggunakan Akun Standar](assets/hasil_endpoint_yang_tersembunyi.png)

### 5. Dampak (Impact)
User biasa yang tidak punya akses admin bisa melihat ID karyawan, nama lengkap, serta tanggal mulai benefit milik seluruh karyawan lain, dan bahkan bisa mengubah tanggal tersebut lewat `POST /benefits`.

### 6. Rekomendasi Perbaikan (Remediation)
Tambahkan middleware `isAdmin` (`sessionHandler.isAdminUserMiddleware`) pada route `GET /benefits` dan `POST /benefits` di `app/routes/index.js` agar server menolak akses dari user yang bukan admin.

```javascript
// Perbaikan pada app/routes/index.js
app.get("/benefits", isLoggedIn, isAdmin, benefitsHandler.displayBenefits);
app.post("/benefits", isLoggedIn, isAdmin, benefitsHandler.updateBenefits);
```

---

## Temuan #2: NoSQL Injection pada Parameter `threshold` di Halaman Allocations

### 1. Informasi Kerentanan
* **Kategori OWASP:** A03:2021 - Injection
* **Severity:** High
* **Endpoint / Lokasi:** `GET /allocations/:userId?threshold=...` (`app/routes/allocations.js`, `app/data/allocations-dao.js`)

### 2. Deskripsi
Halaman Allocations (`GET /allocations/:userId`) memiliki fitur filter persentase saham memakai parameter query `threshold`. Di `app/data/allocations-dao.js`, nilai `threshold` dari user digabungkan langsung ke dalam operator MongoDB `$where` (`$where: \`this.userId == ${parsedUserId} && this.stocks > '${threshold}'\``) tanpa validasi angka. Karena `$where` mengeksekusi ekspresi JavaScript di sisi database, input yang disisipi tanda kutip dan logika tambahan bisa mengubah hasil query.

### 3. Langkah Reproduksi (Steps to Reproduce)
1. Login ke OWASP NodeGoat sebagai akun standar (`Hakim Hakim`, `userId = 4`) lewat proxy Burp Suite dan buka menu **Allocations** (`http://localhost:4000/allocations/4`).
2. Coba masukkan nilai normal `99` di kolom **Stocks Threshold** lalu klik **Submit**. Di **Burp Suite → Proxy → HTTP history**, request `GET /allocations/4?threshold=99` mendapat respons `500 Internal Error` karena tidak ada alokasi saham di atas 99%.
3. Masukkan payload berikut di kolom **Stocks Threshold**, lalu klik **Submit**:

   ```text
   99' || '1'=='1
   ```

   Request HTTP yang terkirim ke server:

   ```http
   GET /allocations/4?threshold=99%27+%7C%7C+%271%27%3D%3D%271 HTTP/1.1
   Host: localhost:4000
   ```

4. Server langsung membalas `200 OK` dan menampilkan semua data alokasi aset, termasuk milik user lain seperti **Node Goat Admin** dan **John Doe**, padahal batas threshold diset `99`.

### 4. Bukti Eksploitasi (Proof of Concept / PoC)
![Perbandingan Request Normal threshold=99 dan Payload Injeksi di Burp Suite](assets/tidak_ada_99.png)

![Data Alokasi Pengguna Lain Muncul Setelah Injeksi NoSQL](assets/Setelah_nosqlinjection.png)

### 5. Dampak (Impact)
Pengguna bisa mem-bypass filter query untuk mengintip komposisi aset (saham, reksa dana, dan obligasi) milik seluruh user lain di database. Penyalahgunaan operator `$where` juga berisiko membebani server MongoDB.

### 6. Rekomendasi Perbaikan (Remediation)
Hindari memakai `$where` dengan penggabungan string dari input user. Konversi parameter `threshold` menjadi angka bulat (`parseInt`) dengan batas `0–99`, lalu gunakan operator query MongoDB standar (`$gt`) agar input tidak dieksekusi sebagai kode.

```javascript
// Perbaikan pada app/data/allocations-dao.js
if (threshold) {
  const parsedThreshold = parseInt(threshold, 10);
  if (Number.isNaN(parsedThreshold) || parsedThreshold < 0 || parsedThreshold > 99) {
    throw new Error(`Invalid threshold value: ${threshold}`);
  }
  return {
    userId: parsedUserId,
    stocks: { $gt: parsedThreshold },
  };
}
```

---

## Temuan #3: Session Fixation pada Proses Login

### 1. Informasi Kerentanan
* **Kategori OWASP:** A07:2021 - Identification and Authentication Failures
* **Severity:** Medium
* **Endpoint / Lokasi:** `POST /login` (`app/routes/session.js`)

### 2. Deskripsi
Pada `server.js`, middleware `express-session` dikonfigurasi dengan `saveUninitialized: true`, sehingga browser langsung mendapatkan cookie sesi `connect.sid` saat membuka halaman `/login` sebelum autentikasi. Di `app/routes/session.js` pada fungsi `handleLoginRequest`, setelah username dan password cocok, aplikasi langsung mengisi `req.session.userId = user._id` tanpa memanggil `req.session.regenerate()`. Akibatnya, cookie `connect.sid` sebelum login dan sesudah login tetap memakai nilai yang sama.

### 3. Langkah Reproduksi (Steps to Reproduce)
1. Buka halaman `http://localhost:4000/login` lewat browser yang terhubung ke Burp Suite.
2. Cek request `GET /login` di Burp Suite dan catat nilai cookie `connect.sid` yang sudah aktif sebelum login (`s%3ARTc5VGqvXE0y7XnGbtD66GNCv_90ey05...pFTqbP4EECXIra4`).
3. Login seperti biasa di `/login` sampai masuk ke halaman `/dashboard`.
4. Cek request `GET /dashboard` setelah login di Burp Suite:

   ```http
   GET /dashboard HTTP/1.1
   Host: localhost:4000
   Referer: http://localhost:4000/login
   Cookie: connect.sid=s%3ARTc5VGqvXE0y7XnGbtD66GNCv_90ey05...pFTqbP4EECXIra4
   ```

5. Terlihat cookie `connect.sid` pada `GET /login` (sebelum login) dan `GET /dashboard` (sesudah login) nilainya sama persis dan tidak diperbarui.

### 4. Bukti Eksploitasi (Proof of Concept / PoC)
![Nilai Cookie connect.sid Sebelum Login pada GET /login](assets/cookie1.png)

![Nilai Cookie connect.sid Sesudah Login pada GET /dashboard Tetap Sama](assets/cookie2.png)

### 5. Dampak (Impact)
Jika ada pihak yang berhasil mengetahui atau menanamkan nilai `connect.sid` ke browser korban sebelum korban login, pihak tersebut bisa langsung memakai ID sesi yang sama untuk masuk ke akun korban setelah proses login berhasil karena sesinya tidak pernah di-reset.

### 6. Rekomendasi Perbaikan (Remediation)
Panggil `req.session.regenerate()` di dalam `handleLoginRequest` pada `app/routes/session.js` saat login berhasil, supaya ID sesi lama dihapus dan diganti dengan Session ID baru.

```javascript
// Perbaikan pada app/routes/session.js (di dalam handleLoginRequest)
req.session.regenerate((err) => {
  if (err) return next(err);
  req.session.userId = user._id;
  return res.redirect(user.isAdmin ? "/benefits" : "/dashboard");
});
```
