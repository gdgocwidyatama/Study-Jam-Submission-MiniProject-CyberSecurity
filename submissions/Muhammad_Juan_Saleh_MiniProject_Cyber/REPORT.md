# Laporan Bug Bounty — OWASP NodeGoat

- **Nama Lengkap:** Muhammad Juan Saleh
    
- **Email Terdaftar:** muhammadjuansaleh01@gmail.com
    
- **Tanggal Pengujian:** 11/12/2026
    
- **Target:** OWASP NodeGoat
    
- **Lingkungan Pengujian:** Localhost (`http://localhost:4000`)
    

---

## Ringkasan Eksekutif (Executive Summary)

|No|Judul Kerentanan|Kategori OWASP|Severity|Endpoint / Fitur Terdampak|
|---|---|---|---|---|
|1|NoSQL Injection pada Halaman Allocations|A03:2021 - Injection|High*|`/allocations`|
|2|Stored Cross-Site Scripting (XSS) pada Profile|A03:2021 - Injection|Medium*|`/profile`|
|3|Insecure Direct Object Reference (IDOR) pada Allocations|A01:2021 - Broken Access Control|High*|`/allocations/:userId`|

_Severity merupakan penilaian awal berdasarkan dampak yang berhasil diamati pada lingkungan praktikum, bukan hasil perhitungan CVSS._

---

## Temuan #1: NoSQL Injection pada Halaman Allocations

### 1. Informasi Kerentanan

- **Kategori OWASP:** A03:2021 - Injection
    
- **Severity:** High (Penilaian awal)
    
- **Endpoint / Lokasi:** `/allocations`
    

### 2. Deskripsi

Ditemukan kerentanan NoSQL Injection pada fitur Allocations di aplikasi OWASP NodeGoat. Kerentanan terjadi karena input pengguna digunakan dalam pembentukan query MongoDB tanpa penanganan yang aman.

Dengan memanfaatkan input yang telah dimodifikasi, pengujian berhasil membuat kondisi query selalu bernilai benar sehingga data alokasi yang seharusnya dibatasi dapat ditampilkan.

### 3. Langkah Reproduksi (Steps to Reproduce)

1. Jalankan aplikasi OWASP NodeGoat secara lokal.
    
2. Login menggunakan akun demo.
    
3. Buka menu Allocations.
    
4. Masukkan nilai normal `5` pada kolom Stocks Threshold dan jalankan pencarian.
    
5. Ubah nilai Stocks Threshold menggunakan payload berikut:
    
    ```
    1'; return 1 == '1
    ```
    
6. Jalankan kembali pencarian.
    
7. Amati perubahan hasil alokasi yang ditampilkan.
    

### 4. Bukti Eksploitasi (Proof of Concept / PoC)

**Kondisi normal:**

<img width="960" height="540" alt="A1-01-normal" src="https://github.com/user-attachments/assets/70c6ffd8-2fb0-4032-98b3-0350eb89882b" />

**Hasil pengujian NoSQL Injection:**

<img width="960" height="540" alt="A1-02-nosql-injection" src="https://github.com/user-attachments/assets/f18fb92b-adf1-4a33-a3f2-915e0ca3aa27" />

### 5. Dampak (Impact)

Kerentanan ini dapat menyebabkan pembatasan query tidak berjalan sebagaimana mestinya. Penyerang berpotensi mengakses informasi alokasi yang seharusnya tidak ditampilkan kepada pengguna tersebut.

### 6. Rekomendasi Perbaikan (Remediation)

- Hindari penggunaan input pengguna secara langsung dalam query MongoDB.
    
- Gunakan query terstruktur dengan parameter yang sesuai.
    
- Lakukan validasi tipe data dan batas nilai input.
    
- Hindari penggunaan operator `$where` dengan ekspresi JavaScript yang dibentuk dari input pengguna.
    
- Terapkan prinsip least privilege pada akses database.
    

---

## Temuan #2: Stored Cross-Site Scripting (XSS) pada Profile

### 1. Informasi Kerentanan

- **Kategori OWASP:** A03:2021 - Injection
    
- **Severity:** Medium (Penilaian awal)
    
- **Endpoint / Lokasi:** `/profile`
    

### 2. Deskripsi

Ditemukan kerentanan Stored Cross-Site Scripting (XSS) pada formulir Profile. Kerentanan terjadi ketika input pengguna disimpan dan kemudian ditampilkan kembali pada halaman web tanpa output encoding yang sesuai.

Pengujian dilakukan dengan memasukkan script JavaScript sederhana pada kolom First Name. Setelah formulir berhasil disimpan, browser menampilkan pop-up sebagai bukti bahwa JavaScript berhasil dieksekusi.

### 3. Langkah Reproduksi (Steps to Reproduce)

1. Login ke aplikasi OWASP NodeGoat.
    
2. Buka menu Profile.
    
3. Masukkan payload berikut pada kolom First Name:
    
    ```
    <script>alert('XSS Test')</script>
    ```
    
4. Isi kolom lain sesuai kebutuhan validasi formulir.
    
5. Klik tombol Submit.
    
6. Amati apakah browser menampilkan pop-up bertuliskan `XSS Test`.
    

### 4. Bukti Eksploitasi (Proof of Concept / PoC)

**Kondisi formulir sebelum pengujian:**

<img width="960" height="540" alt="A3-01-profile-normal" src="https://github.com/user-attachments/assets/c4ba5d06-eb27-4831-93ab-ab531ca5851d" />

**Hasil pengujian Stored XSS:**

<img width="960" height="540" alt="A3-02-stored-xss" src="https://github.com/user-attachments/assets/73368edb-0477-4535-99f3-974c05b4e961" />

### 5. Dampak (Impact)

Stored XSS dapat memungkinkan script berbahaya dijalankan pada browser pengguna yang membuka halaman terdampak. Dalam kondisi tertentu, hal ini dapat dimanfaatkan untuk melakukan phishing, manipulasi tampilan halaman, atau tindakan lain dalam konteks sesi pengguna.

### 6. Rekomendasi Perbaikan (Remediation)

- Terapkan context-sensitive output encoding pada seluruh data yang ditampilkan kembali ke browser.
    
- Aktifkan HTML auto-escaping pada template engine.
    
- Lakukan validasi dan sanitasi input sesuai kebutuhan aplikasi.
    
- Terapkan Content Security Policy (CSP) sebagai lapisan pertahanan tambahan.
    
- Gunakan atribut HttpOnly pada cookie sesi untuk mengurangi risiko pencurian cookie melalui JavaScript.
    

Contoh konfigurasi template engine:

```
swig.init({
    root: __dirname + '/app/views',
    autoescape: true
});
```

---

## Temuan #3: Insecure Direct Object Reference (IDOR) pada Allocations

### 1. Informasi Kerentanan

- **Kategori OWASP:** A01:2021 - Broken Access Control
    
- **Severity:** High (Penilaian awal)
    
- **Endpoint / Lokasi:** `/allocations/:userId`
    

### 2. Deskripsi

Ditemukan indikasi kerentanan Insecure Direct Object Reference (IDOR) pada halaman Allocations. Kerentanan terjadi ketika aplikasi menggunakan identifier pengguna pada URL untuk mengambil data tanpa melakukan pemeriksaan otorisasi yang memadai.

Pengujian dilakukan dengan mengubah parameter userId pada URL dari ID pengguna yang sedang digunakan menjadi ID pengguna lain. Hasil pengujian menunjukkan bahwa halaman dapat menampilkan data alokasi milik pengguna lain.

### 3. Langkah Reproduksi (Steps to Reproduce)

1. Login ke aplikasi OWASP NodeGoat menggunakan akun demo.
    
2. Buka halaman Allocations.
    
3. Akses URL berikut:
    
    ```
    http://localhost:4000/allocations/1
    ```
    
4. Amati data alokasi yang ditampilkan.
    
5. Ubah angka identifier pada URL menjadi:
    
    ```
    http://localhost:4000/allocations/2
    ```
    
6. Tekan Enter.
    
7. Amati apakah aplikasi menampilkan data alokasi pengguna lain tanpa menolak akses.
    

### 4. Bukti Eksploitasi (Proof of Concept / PoC)

**Kondisi awal pada ID pengguna 1:**

<img width="960" height="540" alt="A4-01-allocations-normal" src="https://github.com/user-attachments/assets/fc7d2953-5617-4b89-a6e5-b284e4b13ac7" />

**Hasil manipulasi ID menjadi 2:**

<img width="1918" height="1078" alt="A4-02-idor-test" src="https://github.com/user-attachments/assets/e95529ca-9942-441d-8e4a-b153b2d371dc" />

**Hasil manipulasi ID menjadi 3:**

<img width="1918" height="1078" alt="A4-03-idor-additional" src="https://github.com/user-attachments/assets/d9277e9f-8813-4eee-aad9-1a7ac2112787" />

### 5. Dampak (Impact)

Kerentanan ini dapat menyebabkan pengguna mengakses informasi milik pengguna lain tanpa izin. Dalam aplikasi yang menyimpan informasi sensitif, kondisi tersebut dapat mengakibatkan kebocoran data dan pelanggaran privasi pengguna.

### 6. Rekomendasi Perbaikan (Remediation)

- Terapkan pemeriksaan otorisasi pada setiap permintaan yang mengakses data berdasarkan identifier.
    
- Jangan mengandalkan identifier dari URL sebagai satu-satunya mekanisme kontrol akses.
    
- Pastikan pengguna hanya dapat mengakses data yang memang menjadi haknya.
    
- Terapkan prinsip deny by default.
    
- Lakukan pengujian otorisasi pada setiap endpoint yang menerima parameter userId.
    

Contoh pemeriksaan otorisasi pada Express:

```
app.get('/allocations/:userId', async (req, res) => {
    const requestedUserId = req.params.userId;
    const authenticatedUserId = req.user.id;

    if (requestedUserId !== authenticatedUserId) {
        return res.status(403).send('Forbidden');
    }

    // Ambil data alokasi setelah otorisasi berhasil.
});
```

---

## Kesimpulan

Berdasarkan pengujian keamanan pada aplikasi OWASP NodeGoat yang dijalankan secara lokal, ditemukan tiga jenis kerentanan, yaitu NoSQL Injection, Stored Cross-Site Scripting (XSS), dan Insecure Direct Object Reference (IDOR).

Ketiga pengujian menunjukkan adanya kelemahan pada penanganan input, output encoding, dan kontrol akses aplikasi. Rekomendasi perbaikan diberikan untuk membantu meningkatkan keamanan aplikasi serta mencegah eksploitasi serupa pada lingkungan produksi.
