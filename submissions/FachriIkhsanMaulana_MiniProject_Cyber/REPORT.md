# Laporan Bug Bounty — OWASP NodeGoat

* **Nama Lengkap:** Fachri Ikhsan Maulana
* **Email Terdaftar:** fachriikhsanmaulana07@gmail.com
* **Tanggal Pengujian:** 08/12/2026
* **Target:** OWASP NodeGoat

> Laporan selesai — Temuan #1, #2, dan #3 sudah terbukti dari pengujian lokal di http://localhost:4000 pada 08/12/2026. Siap diunggah ke GitHub, tinggal isi Email Terdaftar.

---

## Ringkasan Eksekutif (Executive Summary)

| No | Judul Kerentanan | Kategori OWASP | Severity | Endpoint / Fitur Terdampak |
| :---: | :--- | :--- | :---: | :--- |
| 1 | NoSQL Injection via $where di Allocations | A03:2021 - Injection | High | `GET /allocations/:userId` |
| 2 | Password Disimpan Plaintext | A02:2021 - Cryptographic Failures | High | `app/data/user-dao.js` |
| 3 | Open Redirect di /learn | A01:2021 - Broken Access Control | Medium | `GET /learn?url=` |

---

## Temuan #1: NoSQL Injection via $where di Allocations

### 1. Informasi Kerentanan
* **Kategori OWASP:** A03:2021 - Injection (CWE-943)
* **Severity:** High
* **Endpoint / Lokasi:** `GET /allocations/:userId` (`app/data/allocations-dao.js`)

### 2. Deskripsi
Halaman Allocations punya kotak threshold saham. Nilai threshold ditempel mentah ke dalam query MongoDB `$where`, yaitu ekspresi JavaScript yang dijalankan basis data pada setiap record. Karena itu teks pengguna dapat mengubah logika query, bukan hanya menjadi nilai pembanding.

### 3. Langkah Reproduksi (Steps to Reproduce)
1. Login ke aplikasi OWASP NodeGoat menggunakan akun pengguna standar (`user1` / `User1_123`).
2. Buka menu Allocations pada endpoint `http://localhost:4000/allocations/2`.
3. Masukkan nilai normal pada kolom Threshold:

   ```text
   0
   ```

4. Klik tombol Submit dan amati respons aplikasi: hanya tampil 1 akun, **John Doe** (Domestic Stocks: 38%, Funds: 12%, Bonds: 50%).
5. Ulangi dengan payload berikut pada kolom Threshold:

   ```text
   0' ? 1 : '1
   ```

6. Klik tombol Submit dan amati respons aplikasi: tampil 3 akun sekaligus — **Node Goat Admin, John Doe, dan Will Smith** — padahal threshold seharusnya menyaring.

### 4. Bukti Eksploitasi (Proof of Concept / PoC)
![Bukti Eksploitasi Temuan 1](assets/poc-1.png)

Pembanding normal (threshold `0`, hanya John Doe) tersimpan sebagai `assets/poc-1-normal.png`.

Hasil injeksi yang terlihat di screenshot:
* Asset Allocations for Node Goat Admin — Domestic Stocks: 15%, Funds: 21%, Bonds: 64%
* Asset Allocations for John Doe — Domestic Stocks: 38%, Funds: 12%, Bonds: 50%
* Asset Allocations for Will Smith — Domestic Stocks: 18%, Funds: 38%, Bonds: 44%

### 5. Dampak (Impact)
Penyerang dapat melewati filter threshold dan membaca data alokasi seluruh pengguna, termasuk admin. Karena `$where` menjalankan JavaScript, varian payload lain dapat membuat query menggantung (denial of service pada basis data sendiri).

### 6. Rekomendasi Perbaikan (Remediation)
Jangan pernah menempel input ke `$where`. Ubah threshold menjadi angka dan validasi rentangnya sebelum dipakai di query:

```javascript
const parsedThreshold = parseInt(threshold, 10);
if (parsedThreshold < 0 || parsedThreshold > 99) {
  throw 'Threshold tidak valid: ' + parsedThreshold;
}
// pakai parsedThreshold (angka) di query, bukan string mentah
```

---
## Temuan #2: Password Disimpan Plaintext

### 1. Informasi Kerentanan
* **Kategori OWASP:** A02:2021 - Cryptographic Failures (CWE-256)
* **Severity:** High
* **Endpoint / Lokasi:** `app/data/user-dao.js` (pendaftaran & login)

### 2. Deskripsi
Saat pengguna mendaftar, password disimpan mentah ke MongoDB. Pemanggilan `bcrypt.hashSync()` di `user-dao.js` dikomentari (dinonaktifkan), sehingga tidak ada hashing sama sekali. Siapa pun yang dapat membaca basis data langsung mendapat password asli semua pengguna.

### 3. Langkah Reproduksi (Steps to Reproduce)
1. Buka aplikasi OWASP NodeGoat di `http://localhost:4000` dan klik Sign Up.
2. Daftar akun baru dengan password unik untuk bukti:

   ```text
   Username: testpoc2
   Password: Bukti12345!
   ```

3. Login dengan akun tersebut untuk memastikan akun tersimpan.
4. Masuk ke MongoDB lewat Docker (image `mongo:4.4`, shell lama `mongo`, bukan `mongosh`):

   ```bash
   docker compose exec mongo mongo nodegoat
   ```

5. Jalankan query berikut di shell MongoDB:

   ```javascript
   db.users.find({userName: "testpoc2"}, {userName: 1, password: 1, _id: 0})
   ```

6. Amati hasilnya: password tampil persis sama seperti yang diketik saat signup, bukan hash bcrypt.

### 4. Bukti Eksploitasi (Proof of Concept / PoC)
![Bukti Eksploitasi Temuan 2](assets/poc-2.png)

Hasil query yang terlihat di screenshot:
```text
{ "userName" : "testpoc2", "password" : "Bukti12345!" }
```

### 5. Dampak (Impact)
Kebocoran basis data berarti kebocoran seluruh akun seketika — tidak perlu cracking. Dampaknya berlipat bila pengguna memakai password yang sama di layanan lain, dan makin parah bila digabung dengan Temuan #1 yang membaca data pengguna lain.

### 6. Rekomendasi Perbaikan (Remediation)
Hash password sebelum disimpan dan bandingkan hash saat login:

```javascript
const bcrypt = require('bcrypt');
// saat daftar:
password: bcrypt.hashSync(password, 10)

// saat login:
bcrypt.compareSync(passwordInput, user.password)
```

---
## Temuan #3: Open Redirect di /learn

### 1. Informasi Kerentanan
* **Kategori OWASP:** A01:2021 - Broken Access Control (CWE-601), dulu A10:2017 - Unvalidated Redirects and Forwards
* **Severity:** Medium
* **Endpoint / Lokasi:** `GET /learn?url=` (`app/routes/index.js`)

### 2. Deskripsi
Endpoint `/learn` menerima parameter `url` dari pengguna dan langsung dimasukkan ke `res.redirect()` tanpa validasi atau whitelist tujuan. Akibatnya, siapa pun bisa membuat link yang awalnya terlihat dari domain terpercaya (`localhost:4000`) tetapi langsung mengarahkan korban ke situs eksternal mana pun.

### 3. Langkah Reproduksi (Steps to Reproduce)
1. Login ke aplikasi OWASP NodeGoat menggunakan akun pengguna standar (`user1` / `User1_123`).
2. Buka URL berikut di browser:

   ```text
   http://localhost:4000/learn?url=https://example.com
   ```

3. Amati respons aplikasi: browser langsung pindah ke `https://example.com`.
4. Ulangi dengan Burp Suite Repeater: kirim request berikut:

   ```http
   GET /learn?url=https://example.com HTTP/1.1
   Host: localhost:4000
   ```

5. Amati respons server:

   ```http
   HTTP/1.1 302 Found
   Location: https://example.com
   ```

### 4. Bukti Eksploitasi (Proof of Concept / PoC)
![Bukti Eksploitasi Temuan 3](assets/poc-3.png)

Bagian atas screenshot: Burp Repeater menunjukkan request `GET /learn?url=https://example.com` dan respons `302 Found` dengan `Location: https://example.com`. Bagian bawah: browser sudah terbuka di `https://example.com`.

### 5. Dampak (Impact)
Penyerang dapat membuat link phishing yang terlihat berasal dari domain terpercaya, lalu mengarahkan korban ke halaman login palsu, situs malware, atau situs yang memanen kredensial. Kepercayaan pengguna pada domain awal dimanfaatkan untuk melewati kewaspadaan korban.

### 6. Rekomendasi Perbaikan (Remediation)
Hanya izinkan redirect ke path relatif atau domain yang di-whitelist, dan tolak URL eksternal lainnya:

```javascript
const redirectUrl = req.query.url;
if (redirectUrl && !redirectUrl.startsWith('http://') && !redirectUrl.startsWith('https://') && !redirectUrl.startsWith('//')) {
  return res.redirect(redirectUrl);
}
return res.redirect('/dashboard');
```
