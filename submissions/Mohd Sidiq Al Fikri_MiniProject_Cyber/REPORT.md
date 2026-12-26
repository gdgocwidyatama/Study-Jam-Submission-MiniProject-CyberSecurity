# Laporan Bug Bounty — OWASP NodeGoat

* **Nama Lengkap:** Mohd Sidiq Al Fikri
* **Email Terdaftar:** sidiqfikri117@gmail.com
* **Tanggal Pengujian:** 13/12/2026
* **Target:** OWASP NodeGoat — instance lokal
* **URL Target:** `http://localhost:4000`
* **Lingkungan:** Node.js / Express, MongoDB, Docker Compose, Ubuntu WSL2

---

## Ringkasan Eksekutif (Executive Summary)

Pengujian dilakukan pada aplikasi OWASP NodeGoat yang dijalankan secara lokal. Pemeriksaan source code dan pengujian terkontrol menghasilkan tiga temuan dari kategori OWASP Top 10 yang berbeda. Remediasi diterapkan dan retest lokal dilakukan untuk ketiga temuan.

| No | Judul Kerentanan | Kategori OWASP | Severity / CVSS v3.1 | Endpoint / Fitur Terdampak |
| :---: | :--- | :--- | :---: | :--- |
| 1 | Server-Side Request Forgery (SSRF) | A10:2021 — Server-Side Request Forgery | Medium — **5.0** | `GET /research` |
| 2 | Insecure Direct Object Reference (IDOR) | A01:2021 — Broken Access Control | Medium — **4.3** | `GET /allocations/:userId` |
| 3 | Server-Side JavaScript Injection | A03:2021 — Injection | High — **8.8** | `POST /contributions` |

**Batas klaim:** laporan ini membahas tiga temuan yang dipilih untuk mini project. Laporan ini tidak menyatakan bahwa seluruh kerentanan pada OWASP NodeGoat telah ditemukan atau diremediasi. Seluruh pengujian dibatasi pada instance lokal dan listener lokal yang dikendalikan penguji.

---

## Temuan #1: Server-Side Request Forgery (SSRF)

### 1. Informasi Kerentanan

* **Kategori OWASP:** A10:2021 — Server-Side Request Forgery (SSRF)
* **Severity:** Medium — CVSS v3.1 Base Score **5.0**
* **CVSS Vector:** `CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:C/C:L/I:N/A:N`
* **Endpoint / Lokasi:** `GET /research`, `app/routes/research.js`

### 2. Deskripsi

Pada implementasi awal, route Research menyusun URL tujuan dari parameter `url` dan `symbol` yang dikirim pengguna, kemudian meneruskan URL tersebut ke `needle.get()`. Karena bagian URL dapat dikendalikan melalui request pengguna, server dapat diarahkan untuk membuat request HTTP ke tujuan yang tidak ditentukan aplikasi.

Pengujian awal pada lingkungan lokal mencatat bahwa NodeGoat mengirim request ke HTTP listener lokal `127.0.0.1:5001`, menerima marker `LOCAL_SSRF_PROOF_OK`, dan listener mencatat request `GET /health-check`.

### 3. Langkah Reproduksi (Steps to Reproduce)

**Skenario awal sebelum remediasi — hanya pada lab lokal:**

1. Jalankan OWASP NodeGoat secara lokal dan login menggunakan akun demo.
2. Siapkan HTTP listener pengujian yang dikendalikan sendiri pada `127.0.0.1:5001` dan respons untuk path `/health-check` yang berisi marker `LOCAL_SSRF_PROOF_OK`.
3. Akses route Research dengan parameter URL yang menunjuk ke listener lokal dan `symbol` yang membentuk path `/health-check`, misalnya `GET /research?url=http%3A%2F%2F127.0.0.1%3A5001&symbol=%2Fhealth-check`.
4. Amati bahwa halaman Research menampilkan marker dari listener dan listener mencatat request `GET /health-check`.

**Retest setelah remediasi:**

1. Masukkan input berbentuk URL, `https://127.0.0.1:5001`, sebagai nilai simbol saham.
2. Pastikan aplikasi menolak input dengan HTTP 400 dan pesan `Invalid stock symbol.`.
3. Masukkan simbol valid `AAPL`; pastikan aplikasi menampilkan tombol Yahoo Finance dan tombol membuka halaman quote pada tab baru.

### 4. Bukti Eksploitasi (Proof of Concept / PoC)

Catatan PoC awal merekam marker respons dan dua request `GET /health-check` pada listener lokal. **Screenshot awal yang memperlihatkan marker PoC dan log listener mentah tidak tersedia dalam paket akhir.** Catatan tekstual tersebut tidak diklaim sebagai screenshot atau log mentah.

Bukti retest dan fungsi normal versi akhir:

![Input berbentuk URL ditolak dengan HTTP 400](assets/ssrf-01-invalid-url-rejected.png)

![Halaman Research final menampilkan AAPL dan tombol Yahoo Finance](assets/ssrf-02-final-aapl-ui.png)

![Browser membuka halaman quote AAPL di Yahoo Finance](assets/ssrf-03-yahoo-finance-aapl.png)

Catatan audit tambahan (bukan output listener mentah):

![Catatan audit retest SSRF](assets/ssrf-04-retest-audit-notes.png)

### 5. Dampak (Impact)

SSRF dapat membuat server mengakses resource atau layanan yang dapat dijangkau dari jaringan server tetapi tidak seharusnya dapat ditentukan langsung oleh pengguna. Bergantung pada konfigurasi jaringan dan hak akses proses aplikasi, risiko dapat mencakup pengungkapan respons dari layanan internal. Pengujian hanya membuktikan request ke listener lokal yang dikendalikan penguji; tidak ada layanan internal produksi yang diuji.

### 6. Rekomendasi Perbaikan (Remediation)

* Hilangkan kemampuan pengguna menentukan host atau URL tujuan request server.
* Jika integrasi server-side memang diperlukan, gunakan destination allowlist, validasi skema/host/IP, pembatasan redirect, serta timeout.
* Pada implementasi remediasi proyek ini, request server-side dihilangkan. Backend menetapkan host Yahoo Finance secara statis, memvalidasi simbol, lalu membangun tautan keluar untuk dibuka browser pengguna.

**Before — pola rentan:**

```javascript
const url = req.query.url + req.query.symbol;
return needle.get(url, (error, response, body) => {
    // response dari URL pilihan pengguna diproses server
});
```

**After — pola remediasi:**

```javascript
const STOCK_QUOTE_BASE_URL = "https://finance.yahoo.com/quote/";
const STOCK_SYMBOL_PATTERN = /^[A-Za-z0-9.^_=-]{1,20}$/;

const stockUrl = STOCK_QUOTE_BASE_URL + encodeURIComponent(symbol) + "/";
return res.render("research", {
    environmentalScripts,
    stockSymbol: symbol,
    stockUrl
});
```

Tautan pada template menggunakan `target="_blank"` dan `rel="noopener noreferrer"`. Konsekuensinya, fitur Research versi akhir membuka halaman Yahoo Finance di tab baru, bukan mem-proxy HTML Yahoo Finance melalui backend.

**Hasil retest:** URL-shaped input ditolak dengan HTTP 400; alur normal `AAPL` menampilkan tautan ke `https://finance.yahoo.com/quote/AAPL/` dan berhasil dibuka di tab terpisah.

---

## Temuan #2: Insecure Direct Object Reference (IDOR) / Broken Access Control

### 1. Informasi Kerentanan

* **Kategori OWASP:** A01:2021 — Broken Access Control
* **Severity:** Medium — CVSS v3.1 Base Score **4.3**
* **CVSS Vector:** `CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:L/I:N/A:N`
* **Endpoint / Lokasi:** `GET /allocations/:userId`, `app/routes/allocations.js`, `app/routes/index.js`

### 2. Deskripsi

Implementasi awal mengambil identitas pengguna dari parameter path `/allocations/:userId`. Pengguna yang telah login dapat mengganti identifier pada URL untuk mencoba mengakses data alokasi milik akun lain. Pada skenario awal, sesi John Doe dapat diarahkan ke identifier Will Smith dan menampilkan data alokasi milik akun tersebut.

### 3. Langkah Reproduksi (Steps to Reproduce)

**Skenario awal sebelum remediasi — akun demo lokal:**

1. Login ke NodeGoat sebagai John Doe.
2. Akses `GET /allocations/2` dan amati alokasi John Doe.
3. Ubah identifier menjadi `GET /allocations/3`.
4. Amati bahwa halaman menampilkan alokasi Will Smith walaupun sesi yang digunakan tetap John Doe.

**Retest setelah remediasi:**

1. Tetap login sebagai John Doe.
2. Akses `GET /allocations?userId=3`.
3. Pastikan aplikasi tetap menampilkan alokasi John Doe karena identitas diambil dari session, bukan query parameter.
4. Akses route lama `GET /allocations/3` dan pastikan route tersebut tidak lagi tersedia.

### 4. Bukti Eksploitasi (Proof of Concept / PoC)

![Sebelum remediasi: John Doe dapat melihat data alokasi Will Smith melalui identifier 3](assets/idor-01-before-user-3-data-disclosure.png)

![Sebelum remediasi: alokasi John Doe pada identifier 2](assets/idor-02-before-user-2-john-doe.png)

![Sesudah remediasi: query userId=3 tidak mengganti identitas sesi John Doe](assets/idor-03-after-query-userid-3-session-bound.png)

![Sesudah remediasi: route lama ditolak](assets/idor-04-after-legacy-route-rejected.png)

### 5. Dampak (Impact)

Pengguna terautentikasi dapat membaca informasi alokasi akun lain dengan memodifikasi object identifier pada URL. Pada data demo, informasi yang terlihat mencakup persentase alokasi stocks, funds, dan bonds milik akun lain. Dalam deployment nyata, pola ini dapat mengungkap informasi finansial atau data pengguna yang seharusnya dibatasi berdasarkan kepemilikan.

### 6. Rekomendasi Perbaikan (Remediation)

* Jangan menggunakan identifier yang dikendalikan pengguna sebagai satu-satunya dasar otorisasi objek.
* Ambil identitas akun dari session terautentikasi atau lakukan pemeriksaan ownership eksplisit di backend.
* Hapus identifier pengguna dari route dan navigasi jika tidak diperlukan.

**Before — pola rentan:**

```javascript
const { userId } = req.params;
app.get("/allocations/:userId", isLoggedIn, allocationsHandler.displayAllocations);
```

**After — pola remediasi:**

```javascript
const { userId } = req.session;
app.get("/allocations", isLoggedIn, allocationsHandler.displayAllocations);
```

Form dan tautan navigasi juga diperbarui agar menggunakan `/allocations` tanpa `userId` pada URL.

**Hasil retest:** perubahan `userId` melalui query tidak mengubah akun yang digunakan; route lama `/allocations/3` tidak lagi tersedia.

---

## Temuan #3: Server-Side JavaScript Injection

### 1. Informasi Kerentanan

* **Kategori OWASP:** A03:2021 — Injection
* **Severity:** High — CVSS v3.1 Base Score **8.8**
* **CVSS Vector:** `CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H`
* **Endpoint / Lokasi:** `POST /contributions`, `app/routes/contributions.js`

### 2. Deskripsi

Implementasi awal menggunakan `eval()` untuk memproses input pengguna pada field `preTax`, `afterTax`, dan `roth`. Karena ekspresi dievaluasi sebagai JavaScript sebelum validasi angka dilakukan, nilai input dapat mengeksekusi ekspresi pada proses Node.js. Dalam catatan PoC lokal, browser menampilkan `Invalid contribution percentages`, tetapi container log mencatat marker `SSJS_POC_REACHED`, yang menunjukkan bahwa ekspresi telah dievaluasi sebelum validasi menolak hasilnya.

### 3. Langkah Reproduksi (Steps to Reproduce)

**Skenario awal sebelum remediasi — hanya pada NodeGoat lokal:**

1. Login ke NodeGoat menggunakan akun demo John Doe.
2. Buka menu Contributions dan kirim form `POST /contributions`.
3. Isi field `preTax` dengan `console.log("SSJS_POC_REACHED") || NaN`.
4. Isi field `afterTax` dan `roth` dengan `0`.
5. Amati pesan `Invalid contribution percentages` pada browser dan marker `SSJS_POC_REACHED` pada log container.

**Retest setelah remediasi:**

1. Masukkan nilai numerik normal, misalnya Pre-Tax 6%, Roth 5%, dan After-Tax 5%; pastikan update berhasil.
2. Masukkan string JavaScript `console.log("SSJS_RETEST_MARKER")` pada salah satu field.
3. Pastikan aplikasi menolak input sebagai `Invalid contribution percentages` dan marker retest tidak ditemukan pada log container.

### 4. Bukti Eksploitasi (Proof of Concept / PoC)

Screenshot input uji awal yang tersedia:

![Payload pengujian dimasukkan ke field Pre-Tax](assets/ssjs-01-initial-test-payload-entered.png)

**Batas bukti awal:** screenshot yang memperlihatkan marker `SSJS_POC_REACHED` pada log server tidak tersedia dalam paket akhir. Hasil marker tersebut tercatat dalam audit notes dan ditranskripsikan ke catatan PoC; transkripsi tersebut bukan log mentah.

Bukti retest setelah remediasi:

![Form input normal](assets/ssjs-02-normal-input-form.png)

![Update kontribusi normal berhasil](assets/ssjs-03-normal-update-success.png)

![Input nonnumerik ditolak](assets/ssjs-04-nonnumeric-input-rejected.png)

![Marker retest tidak ditemukan pada log container](assets/ssjs-05-retest-server-log-marker-not-found.png)

### 5. Dampak (Impact)

Input yang dievaluasi dengan `eval()` dapat menjalankan JavaScript dalam proses server dengan hak akses proses aplikasi. Bergantung pada lingkungan dan objek yang dapat dijangkau, hal ini berpotensi memengaruhi kerahasiaan, integritas, dan ketersediaan aplikasi. Pengujian yang tercatat membuktikan eksekusi ekspresi melalui marker log; pengujian tidak mencoba membaca file sensitif, mengakses secret, atau mengganggu layanan.

### 6. Rekomendasi Perbaikan (Remediation)

* Jangan gunakan `eval()` untuk mengonversi input numerik.
* Validasi tipe dan format input secara ketat di backend.
* Konversi nilai menggunakan `Number()` setelah format dipastikan numerik.
* Tolak nilai non-finite, nilai negatif, dan nilai yang melanggar batas bisnis.

**Before — pola rentan:**

```javascript
const preTax = eval(req.body.preTax);
const afterTax = eval(req.body.afterTax);
const roth = eval(req.body.roth);
```

**After — pola remediasi:**

```javascript
const parsePercentage = (value) => {
    if (typeof value !== "string") return NaN;
    const normalized = value.trim();
    if (!/^-?\d+(?:\.\d+)?$/.test(normalized)) return NaN;
    return Number(normalized);
};

const preTax = parsePercentage(req.body.preTax);
const afterTax = parsePercentage(req.body.afterTax);
const roth = parsePercentage(req.body.roth);
```

Validasi lanjutan menggunakan `Number.isFinite()` dan tetap mempertahankan aturan total kontribusi maksimum 30%.

**Hasil retest:** nilai normal diterima; string JavaScript ditolak dan marker `SSJS_RETEST_MARKER` tidak ditemukan pada log container.

---

## Kesimpulan

Tiga temuan dari kategori OWASP Top 10 yang berbeda berhasil diidentifikasi pada instance OWASP NodeGoat lokal. Perubahan kode diterapkan dan retest menunjukkan bahwa jalur yang diuji telah diperbaiki sesuai tujuan remediasi. Untuk SSRF, implementasi akhir menghilangkan request HTTP server-side dan mengganti hasil Research menjadi tautan eksternal Yahoo Finance. Untuk IDOR, identitas akun diambil dari session. Untuk Server-Side JavaScript Injection, `eval()` dihapus dan diganti parsing numerik yang dibatasi formatnya.

Laporan ini mempertahankan batas bukti secara terbuka: screenshot PoC awal SSRF dan log marker awal SSJS tidak tersedia pada paket akhir; hasil tersebut hanya didukung catatan transkripsi audit. Screenshot retest dan fungsi normal yang tersedia dilampirkan di folder `assets/`.
