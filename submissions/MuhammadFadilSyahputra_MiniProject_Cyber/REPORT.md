# Laporan Bug Bounty — OWASP NodeGoat

* **Nama Lengkap:** Muhammad Fadil Syahputra
* **Email Terdaftar:** fadilsyh26@gmail.com
* **Tanggal Pengujian:** 13/12/2026
* **Target:** OWASP NodeGoat

---

## Ringkasan Eksekutif (Executive Summary)

| No | Judul Kerentanan | Kategori OWASP (2021) | Severity | Endpoint / Fitur Terdampak |
| :---: | :--- | :--- | :---: | :--- |
| 1 | Insecure Direct Object Reference (IDOR) | A01:2021 - Broken Access Control | Medium | `/allocations/{user_id}` |
| 2 | Cross-Site Scripting (XSS) | A03:2021 - Injection | Low | `/profile` |
| 3 | Server-Side JavaScript Injection (SSJI) | A03:2021 - Injection | High | `/contributions` |

---

## Temuan #1: Insecure Direct Object Reference (IDOR) pada Allocations

### 1. Informasi Kerentanan

* **Kategori OWASP:** A01:2021 - Broken Access Control
* **Severity:** Medium
* **Endpoint / Lokasi:** `/allocations/{user_id}`

### 2. Deskripsi

Fitur Allocations menggunakan ID pengguna pada URL sebagai referensi langsung untuk mengambil data alokasi investasi dari database. Berdasarkan pengujian, server tidak memverifikasi apakah ID yang diminta pada URL sesuai dengan identitas pengguna yang sedang login. Akibatnya, nilai `user_id` pada parameter URL dapat diubah secara bebas oleh pengguna untuk mengambil data milik akun lain.

Akar permasalahan ini adalah tidak adanya pengecekan otorisasi (authorization check) pada sisi server sebelum data dikembalikan ke klien. Server hanya memvalidasi bahwa pengguna sudah login (autentikasi), tetapi tidak memvalidasi kepemilikan objek yang diakses (otorisasi).

### 3. Langkah Reproduksi (Steps to Reproduce)

1. Akses aplikasi OWASP NodeGoat melalui `http://127.0.0.1:4000`.
2. Login menggunakan akun pengguna standar.
3. Setelah berhasil login, buka menu **Allocations**.
4. Amati URL halaman yang terbentuk, dengan format `/allocations/{user_id}`.
5. Ubah nilai `{user_id}` pada URL menjadi ID pengguna lain (pada pengujian ini digunakan nilai `2`).
6. Muat ulang halaman, lalu amati bahwa data Asset Allocations yang ditampilkan adalah milik pengguna dengan ID `2`, bukan milik akun yang sedang digunakan untuk login.

### 4. Bukti Eksploitasi (Proof of Concept / PoC)

![Bukti Eksploitasi Temuan 1](assets/poc-1.jpeg)

### 5. Dampak (Impact)

**Dampak yang terbukti:** Pengujian membuktikan bahwa akun pengguna standar dapat melihat data Asset Allocations milik pengguna lain hanya dengan mengubah ID pada URL, tanpa memerlukan otorisasi tambahan. Aspek keamanan yang terbukti terdampak adalah **Confidentiality**. Dampak terhadap Integrity dan Availability tidak diuji pada pengujian ini karena hanya operasi pembacaan (GET) yang dicoba.


### 6. Rekomendasi Perbaikan (Remediation)

Server harus melakukan pemeriksaan hak akses terhadap setiap objek yang diminta pengguna. Identitas pengguna yang tersimpan dalam sesi autentikasi perlu digunakan sebagai dasar validasi kepemilikan data, bukan nilai yang dikirim oleh klien melalui URL.

```javascript
if (!req.session || !req.session.userId) {
    return res.sendStatus(401);
}

if (String(req.session.userId) !== String(req.params.userId)) {
    return res.sendStatus(403);
}
```

Pemeriksaan otorisasi tersebut harus dijalankan pada sisi server sebelum data dikirimkan ke klien. Apabila aplikasi memiliki kebutuhan akses lintas pengguna (misalnya untuk role administrator), hak akses tersebut perlu diatur secara eksplisit dan terpisah dari alur akses pengguna standar.

---

## Temuan #2: Cross-Site Scripting (XSS) pada Profile

### 1. Informasi Kerentanan

* **Kategori OWASP:** A03:2021 - Injection
* **Severity:** Low
* **Endpoint / Lokasi:** `/profile`

### 2. Deskripsi

Kerentanan Cross-Site Scripting ditemukan pada kolom nama pengguna (last name) di halaman Profile. Input yang berisi tag `<script>` tersimpan oleh aplikasi dan dieksekusi oleh browser pada saat halaman dimuat kembali, sehingga kerentanan ini tergolong **Stored XSS**, bukan Reflected XSS.

Akar permasalahan ini adalah tidak adanya output encoding pada saat aplikasi menyisipkan nilai nama pengguna ke dalam halaman HTML. Nilai input diperlakukan sebagai markup/kode, bukan sebagai teks biasa, sehingga payload JavaScript yang disisipkan ikut dieksekusi oleh browser.

### 3. Langkah Reproduksi (Steps to Reproduce)

1. Akses aplikasi OWASP NodeGoat melalui `http://127.0.0.1:4000`.
2. Login menggunakan akun pengguna standar.
3. Setelah berhasil login, buka menu **Profile**.
4. Pada kolom **Last Name**, masukkan payload `<script>alert(window.location.origin)</script>`.
5. Klik tombol submit untuk menyimpan perubahan profil.
6. Amati bahwa browser menampilkan kotak dialog (alert) berisi origin aplikasi segera setelah perubahan disimpan, yang menunjukkan payload tersebut dieksekusi sebagai kode JavaScript, bukan ditampilkan sebagai teks biasa.

### 4. Bukti Eksploitasi (Proof of Concept / PoC)

![Bukti Eksploitasi Temuan 2](assets/poc-2.1.jpeg)
![Bukti Eksploitasi Temuan 2](assets/poc-2.2.jpeg)

### 5. Dampak (Impact)

**Dampak yang terbukti:** Payload yang disisipkan berhasil dieksekusi sebagai JavaScript pada browser milik akun yang digunakan untuk pengujian, dibuktikan melalui kemunculan kotak dialog `alert()`. Pengujian ini dilakukan terhadap akun milik penguji sendiri, sehingga dampak yang benar-benar terbukti bersifat self-XSS. Belum ada bukti bahwa payload ini terlihat atau tereksekusi pada sesi pengguna lain, misalnya melalui tampilan profil oleh administrator atau pengguna lain.

**Dampak potensial:** Apabila nama pengguna yang mengandung payload ini dapat dilihat oleh pengguna lain atau administrator, XSS ini berpotensi digunakan untuk:

* Manipulasi tampilan halaman yang dilihat korban.
* Pencurian sesi (session hijacking) melalui akses terhadap cookie atau token yang dapat dijangkau JavaScript.
* Pengambilan informasi yang dapat diakses melalui konteks browser korban.
* Pelaksanaan aksi atas nama korban tanpa persetujuannya.

### 6. Rekomendasi Perbaikan (Remediation)

Aplikasi perlu menerapkan output encoding sesuai konteks penempatan data pada halaman HTML. Informasi nama pengguna harus ditampilkan sebagai teks biasa, bukan sebagai markup HTML atau kode JavaScript.

```javascript
const nameElement = document.getElementById("user-name");

nameElement.textContent = userProfile.firstName;
```

Selain penanganan pada sisi tampilan, template engine yang digunakan pada sisi server harus memastikan automatic escaping tetap aktif untuk setiap variabel yang berasal dari input pengguna. Penerapan Content Security Policy (CSP) juga disarankan sebagai lapisan mitigasi tambahan untuk membatasi dampak apabila payload berhasil disisipkan.

---

## Temuan #3: Server-Side JavaScript Injection (SSJI) pada Contributions

### 1. Informasi Kerentanan

* **Kategori OWASP:** A03:2021 - Injection
* **Severity:** High
* **Endpoint / Lokasi:** `/contributions`

### 2. Deskripsi

Kerentanan ini ditemukan pada fitur Contributions yang digunakan untuk mengatur persentase kontribusi dana pensiun pengguna. Kolom tersebut seharusnya hanya menerima nilai numerik, tetapi pada pengujian, input `process.exit()` diterima dan diproses sedemikian rupa sehingga proses Node.js pada server berhenti.

Perilaku ini mengindikasikan adanya mekanisme pada sisi server yang mengevaluasi input pengguna sebagai kode JavaScript (misalnya melalui fungsi sejenis `eval()`), bukan memperlakukannya murni sebagai data numerik. Input yang bersifat dinamis dari pengguna dievaluasi langsung oleh interpreter JavaScript tanpa validasi maupun sanitasi yang memadai.

### 3. Langkah Reproduksi (Steps to Reproduce)

1. Akses aplikasi OWASP NodeGoat melalui `http://127.0.0.1:4000`.
2. Login menggunakan akun pengguna standar.
3. Setelah berhasil login, buka menu **Contributions**.
4. Pada kolom persentase kontribusi, masukkan input `process.exit()` menggantikan nilai numerik yang seharusnya diisi.
5. Terapkan/submit perubahan pada form kontribusi.
6. Amati bahwa aplikasi tidak lagi dapat diakses (connection refused/time out) setelah input tersebut diproses, yang menandakan proses Node.js pada server telah berhenti.

### 4. Bukti Eksploitasi (Proof of Concept / PoC)

![Bukti Eksploitasi Temuan 3](assets/poc-3.1.jpeg)
![Bukti Eksploitasi Temuan 3](assets/poc-3.2.jpeg)

### 5. Dampak (Impact)

**Dampak yang terbukti:** Input `process.exit()` menyebabkan proses Node.js pada server berhenti sepenuhnya, sehingga aplikasi tidak dapat diakses oleh siapa pun selama proses belum dijalankan ulang. Aspek keamanan yang terbukti terdampak adalah **Availability**. Dampak terhadap Confidentiality dan Integrity tidak diuji lebih lanjut pada pengujian ini, sesuai batasan pengujian yang dilakukan.

**Dampak potensial:** Kondisi di mana input pengguna dapat dievaluasi sebagai kode JavaScript pada sisi server pada dasarnya merupakan primitif eksekusi kode (code execution), bukan sekadar DoS. Apabila dieksplorasi lebih lanjut, kerentanan sejenis ini berpotensi memungkinkan:

* Pengungkapan informasi internal server, termasuk variabel environment.
* Pembacaan atau manipulasi data dan konfigurasi aplikasi.
* Eksekusi kode JavaScript tambahan pada sisi server di luar cakupan `process.exit()`.

### 6. Rekomendasi Perbaikan (Remediation)

Developer perlu menghilangkan penggunaan fungsi evaluasi kode dinamis seperti `eval()` atau mekanisme sejenis dalam pemrosesan input pengguna pada fitur Contributions.

Nilai kontribusi harus dikonversi menjadi tipe numerik dan divalidasi berdasarkan rentang persentase yang diperbolehkan sebelum diproses lebih lanjut.

```javascript
const input = req.body.contribution;

if (typeof input !== "string" || input.trim() === "") {
    return res.status(400).send("Invalid input");
}

const value = Number(input);

if (!Number.isFinite(value) || value < 0 || value > 100) {
    return res.status(400).send("Invalid contribution");
}
```

Validasi tersebut harus diterapkan secara konsisten pada seluruh kolom kontribusi di sisi server, sehingga input pengguna selalu diproses sebagai data numerik murni dan tidak pernah dievaluasi sebagai ekspresi JavaScript.

Sebagai lapisan mitigasi tambahan, proses aplikasi disarankan dijalankan dengan hak akses (privilege) minimum, sehingga dampak yang mungkin timbul apabila terjadi eksekusi kode tanpa otorisasi dapat dibatasi.

---