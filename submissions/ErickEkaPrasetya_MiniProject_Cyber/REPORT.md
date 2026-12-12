# Laporan Bug Bounty — OWASP NodeGoat

- **Nama Lengkap:** Erick Eka Prasetya
- **Email Terdaftar:** erickekaprasetya12@gmail.com
- **Tanggal Pengujian:** 08/12/2026
- **Target:** OWASP NodeGoat (`http://localhost:4000`)

---

## Ringkasan Eksekutif (Executive Summary)

| No  | Judul Kerentanan                                                        | Kategori OWASP                                        | Severity | Endpoint / Fitur Terdampak                               |
| :-: | :---------------------------------------------------------------------- | :---------------------------------------------------- | :------: | :------------------------------------------------------- |
|  1  | Insecure Direct Object Reference (IDOR) pada Halaman Allocations        | A01:2021 - Broken Access Control                      |   High   | `GET /allocations/:userId` (`app/routes/allocations.js`) |
|  2  | Stored Cross-Site Scripting (Stored XSS) pada Fitur Profil Pengguna     | A03:2021 - Injection                                  |   High   | `POST /profile` (`app/routes/profile.js`)                |
|  3  | Server-Side Request Forgery (SSRF) pada Fitur Stock Market Research     | A10:2021 - Server-Side Request Forgery                |   High   | `GET /research` (`app/routes/research.js`)               |
|  4  | Missing HTTP Security Headers & Information Disclosure (`X-Powered-By`) | A05:2021 - Security Misconfiguration                  |   Low    | Global HTTP Response (`server.js`)                       |
|  5  | Server-Side JavaScript (`eval`) Injection pada Fitur Contributions      | A03:2021 - Injection                                  | Critical | `POST /contributions` (`app/routes/contributions.js`)    |
|  6  | Insecure Session Cookie Configuration (Missing `SameSite` & Expiration) | A07:2021 - Identification and Authentication Failures |  Medium  | Session Management (`server.js`)                         |
|  7  | Cross-Site Request Forgery (CSRF) pada Fitur Memos                      | A01:2021 - Broken Access Control                      |  Medium  | `POST /memos` (`app/routes/memos.js`)                    |
|  8  | Username Enumeration via Verbose Login Error Messages                   | A07:2021 - Identification and Authentication Failures |   Low    | `POST /login` (`app/routes/session.js`)                  |
|  9  | Weak Password Policy / Missing Password Complexity Validation           | A07:2021 - Identification and Authentication Failures |  Medium  | `POST /signup` (`app/routes/session.js`)                 |
| 10  | Sensitive Data Exposure (Unmasked SSN & Date of Birth)                  | A02:2021 - Cryptographic Failures                     |  Medium  | `GET /profile` (`app/views/profile.html`)                |

---

## Temuan #1: Insecure Direct Object Reference (IDOR) pada Halaman Allocations

### 1. Informasi Kerentanan

- **Kategori OWASP:** A01:2021 - Broken Access Control
- **Severity:** High
- **Endpoint / Lokasi:** `GET /allocations/:userId` (`app/routes/allocations.js`)

### 2. Deskripsi

Endpoint `GET /allocations/:userId` mengambil dan menampilkan data alokasi aset investasi langsung berdasarkan parameter `userId` yang dikirimkan melalui URL tanpa memverifikasi apakah ID tersebut cocok dengan identitas pengguna yang sedang aktif pada sesi login (`req.session.userId`). Akibatnya, pengguna biasa yang telah terautentikasi dapat melihat rincian aset investasi milik pengguna lain hanya dengan mengubah angka ID pada URL.

### 3. Langkah Reproduksi (Steps to Reproduce)

1. Login ke aplikasi OWASP NodeGoat menggunakan akun pengguna standar (`user1`).
2. Buka menu **Allocations** pada sidebar.
3. Ganti parameter ID pada bagian akhir URL dengan ID milik pengguna lain (`3`):

   ```http
   GET /allocations/3 HTTP/1.1
   Host: localhost:4000
   ```

4. Tekan **Enter** dan amati bahwa halaman menampilkan data _Asset Allocations for Will Smith_ (`Domestic Stocks: 36 %`, `Funds: 29 %`, `Bonds: 35 %`) tanpa penolakan akses.

### 4. Bukti Eksploitasi (Proof of Concept / PoC)

![Bukti Eksploitasi IDOR Allocations](assets/poc-1-idor.png)

### 5. Dampak (Impact)

Penyerang dengan akun pengguna standar dapat melakukan enumerasi `userId` secara berurutan dan membaca informasi portofolio serta komposisi aset keuangan pribadi milik seluruh pengguna lain di dalam sistem.

### 6. Rekomendasi Perbaikan (Remediation)

Tambahkan validasi kepemilikan sesi di sisi server sebelum melakukan kueri data alokasi ke database, serta kembalikan respons `403 Forbidden` apabila `userId` pada parameter URL berbeda dari `req.session.userId`.

```javascript
// Perbaikan pada app/routes/allocations.js
this.displayAllocations = (req, res, next) => {
  const { userId } = req.params;
  const sessionUserId = req.session.userId;

  if (String(userId) !== String(sessionUserId)) {
    return res
      .status(403)
      .send("403 Forbidden: Access denied to another user's allocations.");
  }

  allocationsDAO.getByUserId(userId, (err, docs) => {
    if (err) return next(err);
    return res.render("allocations", {
      userId,
      stocks: docs.stocks,
      funds: docs.funds,
      bonds: docs.bonds,
    });
  });
};
```

---

## Temuan #2: Stored Cross-Site Scripting (Stored XSS) pada Fitur Profil Pengguna

### 1. Informasi Kerentanan

- **Kategori OWASP:** A03:2021 - Injection
- **Severity:** High
- **Endpoint / Lokasi:** `POST /profile` (`app/routes/profile.js`)

### 2. Deskripsi

Aplikasi menerima input teks bebas pada kolom **First Name** di halaman profil (`POST /profile`) dan menyimpannya ke database MongoDB tanpa sanitasi karakter HTML berbahaya. Saat pengguna membuka halaman lain seperti `/dashboard`, nama pengguna dirender secara mentah sehingga skrip JavaScript berbahaya otomatis dieksekusi di browser.

### 3. Langkah Reproduksi (Steps to Reproduce)

1. Login ke aplikasi OWASP NodeGoat menggunakan akun pengguna standar (`user1`).
2. Buka menu **Profile** pada endpoint `http://localhost:4000/profile`.
3. Masukkan payload XSS berikut pada kolom **First Name**:

   ```html
   <script>alert('XSS-PoC')</script>
   ```

4. Klik tombol **Submit** untuk menyimpan perubahan profil, lalu buka menu **Dashboard** (`http://localhost:4000/dashboard`) dan amati kotak dialog alert `XSS-PoC` yang muncul secara otomatis.

### 4. Bukti Eksploitasi (Proof of Concept / PoC)

![Bukti Eksploitasi Stored XSS](assets/poc-2-xss.png)

### 5. Dampak (Impact)

Payload JavaScript berbahaya yang tersimpan secara permanen dapat mengeksekusi kode di dalam sesi browser korban untuk mencuri token sesi, memodifikasi tampilan antarmuka, atau menjalankan aksi tidak sah atas nama pengguna yang sedang aktif.

### 6. Rekomendasi Perbaikan (Remediation)

Terapkan sanitasi input di sisi server sebelum data profil disimpan ke database dengan menghapus karakter berbahaya (`<`, `>`, `"`, `'`, `/`) sehingga tag HTML tidak dapat dirender sebagai skrip aktif.

```javascript
// Perbaikan pada app/routes/profile.js
const sanitizeInput = (str) => String(str || "").replace(/[<>"'/]/g, "");

const firstName = sanitizeInput(req.body.firstName);
const lastName = sanitizeInput(req.body.lastName);
```

---

## Temuan #3: Server-Side Request Forgery (SSRF) pada Fitur Stock Market Research

### 1. Informasi Kerentanan

- **Kategori OWASP:** A10:2021 - Server-Side Request Forgery (SSRF)
- **Severity:** High
- **Endpoint / Lokasi:** `GET /research` (`app/routes/research.js`)

### 2. Deskripsi

Endpoint `GET /research` menggabungkan parameter `req.query.url` dan `req.query.symbol` dari permintaan pengguna lalu langsung melakukan HTTP request di sisi server menggunakan pustaka `needle.get(url)` tanpa validasi domain tujuan. Akibatnya, penyerang dapat memanipulasi parameter `url` untuk memaksa server mengakses layanan internal (`localhost`) dan menampilkan responsnya di browser.

### 3. Langkah Reproduksi (Steps to Reproduce)

1. Login ke aplikasi OWASP NodeGoat menggunakan akun pengguna standar (`user1`).
2. Akses endpoint **Research** dengan memodifikasi parameter `url` agar mengarah ke layanan internal `http://localhost:4000/login?`:

   ```http
   GET /research?url=http://localhost:4000/login?&symbol=test HTTP/1.1
   Host: localhost:4000
   ```

3. Kirim permintaan melalui browser dan amati bahwa seluruh antarmuka halaman login internal berhasil ditarik oleh server dan ditampilkan di bawah pesan _The following is the stock information you requested_.

### 4. Bukti Eksploitasi (Proof of Concept / PoC)

![Bukti Eksploitasi SSRF Research](assets/poc-3-ssrf.png)

### 5. Dampak (Impact)

Penyerang dapat memanfaatkan server aplikasi sebagai perantara untuk memindai port internal, membaca layanan administratif lokal yang tidak terekspos ke internet publik, maupun mengakses metadata infrastruktur internal.

### 6. Rekomendasi Perbaikan (Remediation)

Terapkan validasi berbasis _allowlist_ di sisi server untuk memastikan parameter `req.query.url` hanya mengarah ke domain resmi yang diizinkan (`https://finance.yahoo.com/`) sebelum menjalankan permintaan HTTP keluar.

```javascript
// Perbaikan pada app/routes/research.js
if (!req.query.url || !req.query.url.startsWith("https://finance.yahoo.com/")) {
  return res
    .status(403)
    .send(
      "403 Forbidden: SSRF blocked. Only finance.yahoo.com URLs are allowed.",
    );
}
```

---

## Temuan #4: Missing HTTP Security Headers & Information Disclosure (`X-Powered-By`)

### 1. Informasi Kerentanan

- **Kategori OWASP:** A05:2021 - Security Misconfiguration
- **Severity:** Low
- **Endpoint / Lokasi:** Global HTTP Response (`server.js`)

### 2. Deskripsi

Server Express secara default menyertakan header `X-Powered-By: Express` pada setiap respons HTTP serta tidak mengirimkan header perlindungan browser standar seperti `X-Frame-Options`, `X-Content-Type-Options`, `Referrer-Policy`, dan `Content-Security-Policy`. Hal ini membocorkan identitas framework backend sekaligus mengurangi lapisan pertahanan di sisi browser pengguna.

### 3. Langkah Reproduksi (Steps to Reproduce)

1. Buka aplikasi OWASP NodeGoat pada halaman `http://localhost:4000/login`.
2. Buka **Developer Tools (`F12`) → tab Network**, lalu muat ulang halaman (`F5`).
3. Pilih permintaan utama (`GET /login`) dan periksa bagian **Response Headers**:

   ```http
   HTTP/1.1 304 Not Modified
   X-Powered-By: Express
   ```

4. Amati bahwa header `X-Powered-By: Express` tampil terbuka dan tidak ditemukan header proteksi `X-Frame-Options` maupun `X-Content-Type-Options`.

### 4. Bukti Eksploitasi (Proof of Concept / PoC)

![Bukti Missing Security Headers](assets/poc-4-headers.png)

### 5. Dampak (Impact)

Ketiadaan `X-Frame-Options` dan `Content-Security-Policy` meningkatkan risiko serangan _Clickjacking_ melalui penyematan halaman ke dalam `<iframe>` berbahaya, sementara header `X-Powered-By` mempermudah penyerang mengidentifikasi teknologi server untuk memetakan kerentanan spesifik framework.

### 6. Rekomendasi Perbaikan (Remediation)

Nonaktifkan header `x-powered-by` pada instance Express dan tambahkan middleware HTTP Security Headers secara global di `server.js`.

```javascript
// Perbaikan pada server.js
app.disable("x-powered-by");
app.use((req, res, next) => {
  res.setHeader("X-Frame-Options", "DENY");
  res.setHeader("X-Content-Type-Options", "nosniff");
  res.setHeader("Referrer-Policy", "no-referrer");
  res.setHeader(
    "Content-Security-Policy",
    "default-src 'self' 'unsafe-inline' 'unsafe-eval'",
  );
  next();
});
```

---

## Temuan #5: Server-Side JavaScript (`eval`) Injection pada Fitur Contributions

### 1. Informasi Kerentanan

- **Kategori OWASP:** A03:2021 - Injection
- **Severity:** Critical
- **Endpoint / Lokasi:** `POST /contributions` (`app/routes/contributions.js`)

### 2. Deskripsi

Endpoint `POST /contributions` memproses input persentase kontribusi pensiun (`preTax`, `roth`, dan `afterTax`) menggunakan fungsi berbahaya `eval()` secara langsung di sisi backend Node.js. Meskipun antarmuka browser membatasi input form sebagai angka, penyerang dapat mencegat dan memodifikasi request HTTP melalui **Burp Suite Repeater** untuk menyuntikkan ekspresi maupun kode JavaScript arbitrer yang dieksekusi langsung oleh server.

### 3. Langkah Reproduksi (Steps to Reproduce)

1. Login ke aplikasi OWASP NodeGoat sebagai `user1` melalui proxy **Burp Suite** dan buka menu **Contributions**.
2. Kirim form kontribusi (`preTax=10&roth=10&afterTax=10`), tangkap request `POST /contributions` di **Proxy → HTTP history**, lalu kirim ke **Repeater**.
3. Modifikasi body request pada parameter `preTax` menjadi payload non-numerik untuk menguji evaluasi `eval()`:

   ```http
   POST /contributions HTTP/1.1
   Host: localhost:4000
   Content-Type: application/x-www-form-urlencoded

   preTax=10+25&roth=10&afterTax=10
   ```

4. Klik **Send** dan amati respons server `500 Internal Server Error` dengan pesan `SyntaxError: Unexpected number`, yang membuktikan input pengguna diproses langsung oleh interpreter `eval()` di sisi server.

### 4. Bukti Eksploitasi (Proof of Concept / PoC)

![Bukti Eksploitasi Server-Side Eval Injection](assets/poc-5-injection.png)

### 5. Dampak (Impact)

Penyerang yang terautentikasi dapat menyuntikkan kode JavaScript berbahaya ke dalam `eval()` di sisi server untuk mencapai _Remote Code Execution (RCE)_, membaca file sensitif server, mengakses variabel lingkungan (_environment variables_), atau mengambil alih kendali penuh atas sistem.

### 6. Rekomendasi Perbaikan (Remediation)

Hapus penggunaan `eval()`, terapkan validasi regex numerik ketat (`/^\d+(\.\d+)?$/`) sebelum pemrosesan data, serta gunakan fungsi konversi tipe angka yang aman (`parseFloat()`).

```javascript
// Perbaikan pada app/routes/contributions.js
const isValidNumber = (val) => /^\d+(\.\d+)?$/.test(String(val || ""));
if (
  !isValidNumber(req.body.preTax) ||
  !isValidNumber(req.body.roth) ||
  !isValidNumber(req.body.afterTax)
) {
  return res
    .status(400)
    .send(
      "400 Bad Request: Invalid numeric input detected (Injection blocked).",
    );
}

const preTax = parseFloat(req.body.preTax);
const afterTax = parseFloat(req.body.afterTax);
const roth = parseFloat(req.body.roth);
```

---

## Temuan #6: Insecure Session Cookie Configuration (Missing `SameSite` & Expiration)

### 1. Informasi Kerentanan

- **Kategori OWASP:** A07:2021 - Identification and Authentication Failures
- **Severity:** Medium
- **Endpoint / Lokasi:** Session Management (`server.js`)

### 2. Deskripsi

Middleware `express-session` pada `server.js` menginisialisasi cookie sesi `connect.sid` hanya dengan atribut `Path=/; HttpOnly` tanpa menetapkan atribut `SameSite=Strict` maupun batas waktu kedaluwarsa sesi (`maxAge` / `Expires`). Akibatnya, browser tetap mengirimkan cookie sesi pada permintaan lintas-situs (_cross-site requests_) dan sesi tetap aktif tanpa batas waktu kedaluwarsa eksplisit.

### 3. Langkah Reproduksi (Steps to Reproduce)

1. Buka aplikasi OWASP NodeGoat (`http://localhost:4000/`) melalui proxy **Burp Suite**.
2. Buka tab **Proxy → HTTP history** dan pilih permintaan awal `GET /` yang menginisialisasi sesi baru.
3. Periksa header `Set-Cookie` pada panel **Response**:

   ```http
   HTTP/1.1 302 Found
   Set-Cookie: connect.sid=s%3A...; Path=/; HttpOnly
   ```

4. Amati bahwa cookie `connect.sid` tidak menyertakan flag `SameSite=Strict` maupun atribut `Expires` / `Max-Age`.

### 4. Bukti Eksploitasi (Proof of Concept / PoC)

![Bukti Insecure Session Cookie](assets/poc-6-cookie.png)

### 5. Dampak (Impact)

Ketiadaan atribut `SameSite=Strict` memungkinkan browser menyertakan cookie sesi secara otomatis ketika pengguna mengunjungi situs berbahaya pihak ketiga, sehingga memperbesar celah serangan _Cross-Site Request Forgery (CSRF)_ dan pembajakan sesi (_session hijacking_).

### 6. Rekomendasi Perbaikan (Remediation)

Konfigurasikan opsi `cookie` secara eksplisit pada middleware `express-session` di `server.js` dengan menambahkan `httpOnly: true`, `sameSite: "strict"`, dan batas waktu sesi `maxAge: 3600000` (1 jam).

```javascript
// Perbaikan pada server.js
app.use(
  session({
    secret: cookieSecret,
    saveUninitialized: true,
    resave: true,
    cookie: {
      httpOnly: true,
      sameSite: "strict",
      maxAge: 3600000,
    },
  }),
);
```

---

## Temuan #7: Cross-Site Request Forgery (CSRF) pada Fitur Memos

### 1. Informasi Kerentanan

- **Kategori OWASP:** A01:2021 - Broken Access Control
- **Severity:** Medium
- **Endpoint / Lokasi:** `POST /memos` (`app/routes/memos.js`)

### 2. Deskripsi

Endpoint `POST /memos` tidak menerapkan validasi token anti-CSRF maupun pengecekan header `Origin` / `Referer` untuk memastikan bahwa permintaan perubahan data berasal dari aplikasi yang sah. Akibatnya, request `POST /memos` yang dikirim dengan header `Origin` dari domain eksternal tetap diproses oleh server selama menyertakan sesi pengguna.

### 3. Langkah Reproduksi (Steps to Reproduce)

1. Login ke aplikasi OWASP NodeGoat sebagai `user1` melalui proxy **Burp Suite** dan kirim satu memo pada menu **Memos** (`http://localhost:4000/memos`).
2. Tangkap request `POST /memos` di **Proxy → HTTP history**, lalu kirim ke **Repeater**.
3. Ubah header `Origin` menjadi domain luar milik penyerang (`http://evil-attacker.com`) dan kirim body memo baru:

   ```http
   POST /memos HTTP/1.1
   Host: localhost:4000
   Origin: http://evil-attacker.com
   Content-Type: application/x-www-form-urlencoded

   memo=Hacked+via+CSRF+Attack
   ```

4. Klik **Send** dan amati bahwa server tetap membalas `HTTP/1.1 200 OK` dan menyimpan memo dari origin eksternal tersebut ke dalam sistem.

### 4. Bukti Eksploitasi (Proof of Concept / PoC)

![Bukti Eksploitasi CSRF Memos](assets/poc-7-csrf.png)

### 5. Dampak (Impact)

Penyerang dapat membuat halaman web berbahaya yang mengirimkan permintaan `POST /memos` secara diam-diam saat korban yang sedang login mengunjungi situs tersebut, sehingga memaksa akun korban membuat catatan atau konten tanpa sepengetahuan pemilik akun.

### 6. Rekomendasi Perbaikan (Remediation)

Tambahkan validasi header `Origin` dan `Referer` pada handler `POST /memos` di `app/routes/memos.js` untuk menolak setiap permintaan yang tidak berasal dari origin aplikasi (`http://localhost:4000`), serta aktifkan proteksi token anti-CSRF.

```javascript
// Perbaikan pada app/routes/memos.js
const origin = req.get("origin") || req.get("referer") || "";
if (!origin.startsWith("http://localhost:4000")) {
  return res
    .status(403)
    .send("403 Forbidden: CSRF attack blocked (Invalid Origin).");
}
```

---

## Temuan #8: Username Enumeration via Verbose Login Error Messages

### 1. Informasi Kerentanan

- **Kategori OWASP:** A07:2021 - Identification and Authentication Failures
- **Severity:** Low
- **Endpoint / Lokasi:** `POST /login` (`app/routes/session.js` / `app/data/user-dao.js`)

### 2. Deskripsi

Endpoint autentikasi `POST /login` mengembalikan pesan kesalahan yang berbeda antara nama pengguna yang tidak ditemukan di database (`Invalid username`) dan nama pengguna yang terdaftar tetapi kata sandinya salah (`Invalid password`). Perbedaan respons spesifik ini memungkinkan penyerang mengidentifikasi akun yang valid secara sistematis.

### 3. Langkah Reproduksi (Steps to Reproduce)

1. Buka halaman login OWASP NodeGoat pada `http://localhost:4000/login`.
2. Masukkan username terdaftar seperti `admin` beserta password acak (`salah123`), lalu klik **Submit**.
3. Amati pesan kesalahan merah yang tampil pada halaman: `Invalid password` (yang mengonfirmasi bahwa username `admin` valid dan terdaftar di sistem).

### 4. Bukti Eksploitasi (Proof of Concept / PoC)

![Bukti Eksploitasi Username Enumeration](assets/poc-8-enum.png)

### 5. Dampak (Impact)

Penyerang dapat melakukan enumerasi daftar username yang valid secara otomatis, lalu memfokuskan serangan _brute-force_ atau _credential stuffing_ hanya pada akun-akun yang terbukti aktif.

### 6. Rekomendasi Perbaikan (Remediation)

Gunakan pesan kesalahan autentikasi yang seragam (generik) untuk setiap kegagalan login baik akibat username maupun password yang keliru.

```javascript
// Perbaikan pada app/data/user-dao.js
const invalidLoginError = new Error("Invalid username or password");
```

---

## Temuan #9: Weak Password Policy / Missing Password Complexity Validation

### 1. Informasi Kerentanan

- **Kategori OWASP:** A07:2021 - Identification and Authentication Failures
- **Severity:** Medium
- **Endpoint / Lokasi:** `POST /signup` (`app/routes/session.js`)

### 2. Deskripsi

Fitur pendaftaran pengguna baru (`POST /signup`) tidak menerapkan kebijakan kompleksitas password minimal (seperti panjang karakter minimum, kombinasi huruf besar/kecil, angka, dan simbol). Akibatnya, sistem menerima kata sandi yang sangat lemah bahkan hanya 1 karakter (`1`) untuk membuat akun aktif.

### 3. Langkah Reproduksi (Steps to Reproduce)

1. Buka halaman pendaftaran pada `http://localhost:4000/signup`.
2. Isi formulir pendaftaran pengguna baru dengan password 1 karakter (`1`) pada kolom **Password** dan **Verify Password**.
3. Klik **Submit** dan amati bahwa pendaftaran langsung berhasil tanpa peringatan kompleksitas password serta otomatis masuk ke halaman `/dashboard`.

### 4. Bukti Eksploitasi (Proof of Concept / PoC)

![Bukti Eksploitasi Weak Password Policy](assets/poc-9-weakpass.png)

### 5. Dampak (Impact)

Akun pengguna yang dibuat dengan kata sandi lemah sangat rentan terhadap serangan tebakan kata sandi (_password guessing_) maupun _brute-force_, yang dapat berujung pada pengambilalihan akun (_account takeover_).

### 6. Rekomendasi Perbaikan (Remediation)

Terapkan validasi panjang dan kompleksitas password di sisi server pada `app/routes/session.js` (minimal 8 karakter dengan kombinasi huruf besar, huruf kecil, dan angka) sebelum proses pembuatan akun dijalankan.

```javascript
// Perbaikan pada app/routes/session.js
const passwordRegex = /^(?=.*[a-z])(?=.*[A-Z])(?=.*\d).{8,}$/;
if (!passwordRegex.test(password)) {
  return res.render("signup", {
    passwordError:
      "Password must be at least 8 characters and include uppercase, lowercase, and a number.",
  });
}
```

---

## Temuan #10: Sensitive Data Exposure (Unmasked SSN & Date of Birth)

### 1. Informasi Kerentanan

- **Kategori OWASP:** A02:2021 - Cryptographic Failures
- **Severity:** Medium
- **Endpoint / Lokasi:** `GET /profile` (`app/views/profile.html` / `app/routes/profile.js`)

### 2. Deskripsi

Halaman profil pengguna (`GET /profile`) menampilkan data pribadi sensitif berupa **Social Security Number (SSN)** (`123-45-6789`) dan **Date of Birth** (`12/30/1999`) secara penuh dalam bentuk teks biasa (_cleartext_) tanpa penyamaran (_masking_) maupun mekanisme otentikasi ulang.

### 3. Langkah Reproduksi (Steps to Reproduce)

1. Login ke aplikasi OWASP NodeGoat dan buka menu **Profile** (`http://localhost:4000/profile`).
2. Periksa kolom input **SSN** dan **Date of Birth** pada formulir profil.
3. Amati bahwa seluruh nomor SSN (`123-45-6789`) dan tanggal lahir (`12/30/1999`) tampil terbuka secara utuh tanpa penyamaran karakter (`***-**-6789`).

### 4. Bukti Eksploitasi (Proof of Concept / PoC)

![Bukti Eksploitasi Sensitive Data Exposure](assets/poc-10-sensitive.png)

### 5. Dampak (Impact)

Jika sesi pengguna ditinggalkan tanpa pengawasan (_shoulder surfing_) atau terjadi kebocoran konten halaman melalui celah XSS, data identitas sensitif seperti SSN dan tanggal lahir dapat langsung terbaca secara penuh dan disalahgunakan untuk pencurian identitas (_identity theft_).

### 6. Rekomendasi Perbaikan (Remediation)

Terapkan penyamaran (_data masking_) pada nilai SSN sebelum dikirimkan ke tampilan antarmuka sehingga hanya 4 digit terakhir yang terlihat (`***-**-6789`), serta enkripsi kolom sensitif saat disimpan di database.

```javascript
// Perbaikan pada app/routes/profile.js
const maskSSN = (ssn) => {
  if (!ssn || ssn.length < 4) return "***-**-****";
  return `***-**-${ssn.slice(-4)}`;
};
```
