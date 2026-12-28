# VERISAKA — Verifiable Integrity System & AI AuditWatch

Web app prototipe untuk audit data publik (studi kasus: penyaluran Dana Desa) yang menggabungkan dua lapisan pengamanan:

1. **AI Anomaly Watchdog (pra-commit)** — Hukum Benford (uji chi-square), Isolation Forest, dan aturan audit (mark-up, duplikasi penerima, input tengah malam, nominal bulat besar).
2. **Hash-Chain + Merkle Tree (pasca-commit)** — kanonikalisasi JSON, SHA-256 per record, hash-chain antar-record, Merkle Root 32 byte yang di-anchor, dan Merkle Proof untuk verifikasi inklusi O(log n).

> Semua data, nama desa, kecamatan, penerima, dan transaksi adalah **fiktif / sintetis** untuk demonstrasi riset. Prototipe ini bukan sistem produksi. Anchor kini ditandatangani ECDSA P-256 dan dicatat di buletin append-only, tetapi untuk jaminan penuh root tetap perlu dipublikasikan ke kanal independen (lihat variabel lingkungan di bawah).

## Menjalankan

```bash
python3 -m venv .venv
.venv/bin/pip install -r requirements.txt
VERISAKA_DEMO_MODE=1 .venv/bin/python -m uvicorn app.main:app --host 0.0.0.0 --port 3005
```

Buka `http://localhost:3005`. Saat pertama kali dijalankan, server membuat database `data/verisaka.db` dan meng-anchor dataset sintetis default (1.250 transaksi, seed 42, 7% anomali terkontrol).

Dokumentasi API interaktif tersedia di `http://localhost:3005/api/docs`.

### Mode demo & keamanan endpoint

- `VERISAKA_DEMO_MODE=1` mengaktifkan aksi ubah data: **Simulasi Tampering**, **Generate Data**, **Impor CSV**, dan **Pulihkan Data Bersih**. Tanpa flag ini, endpoint tersebut menjawab `403` dan tombolnya dinonaktifkan di UI dengan pemberitahuan.
- `VERISAKA_ADMIN_TOKEN` (opsional) mewajibkan header `X-Admin-Token` untuk aksi ubah data.
- `VERISAKA_REVIEW_TOKEN` (opsional) mewajibkan header `X-Review-Token` untuk mengubah tindak lanjut temuan. Token dapat dimasukkan lewat dialog saat menyimpan review di UI.
- Endpoint ubah data dibatasi 30 permintaan per menit per alamat IP.
- `GET /api/config` memberi tahu UI apakah mode demo aktif, token admin diperlukan, dan token review diperlukan.
- Tindak lanjut temuan (`PUT /api/reviews/{id}`) tetap boleh dipakai saat mode demo nonaktif karena tidak mengubah data ledger.

### Kanal independen, witness, dan monitor

- `VERISAKA_DATA_DIR` — lokasi data (default `./data`). Kunci ECDSA dibuat di `data/keys/` dan buletin append-only di `data/bulletin.jsonl`.
- `VERISAKA_WITNESS_URL` (opsional) — URL witness eksternal. Server mengirim payload anchor dan menerima balasan `{signature, public_key, ...}`. Tanpa ini, demo memakai kunci witness terpisah di server yang sama dan menandainya `demo-witness`.
- `VERISAKA_BULLETIN_WEBHOOK` (opsional) — URL webhook untuk meneruskan setiap entri buletin ke kanal publik eksternal.
- `VERISAKA_ALERT_WEBHOOK` (opsional) — URL webhook yang menerima peringatan saat monitor integritas menemukan ledger rusak atau pulih.
- `VERISAKA_MONITOR_INTERVAL` — interval monitor integritas dalam detik (default `60`; `0` menonaktifkan).

## Antarmuka Glass Horizon

- Tema kaca transparan dengan panel blur, latar aurora bergerak, aksen mint–emas, dan ikon garis baru.
- Grafik muncul dengan animasi saat masuk layar (Benford, komposisi risiko, kategori, latensi, ablation, recall anomali, dan Benford eksperimen).
- Tooltip kaca mengikuti kursor pada grafik Benford dan grafik latensi.
- Grafik latensi dapat digeser ke samping di layar kecil; tabel menampilkan petunjuk geser kolom.
- Navigasi mobile memakai sidebar geser dengan overlay kaca.
- **Mode hemat efek** (tombol di sidebar atau palet perintah) mematikan blur dan animasi berat; preferensi `prefers-reduced-motion` dihormati otomatis.
- **Tur demo 6 langkah** memandu dari ringkasan audit sampai eksperimen, dengan sorotan elemen dan tombol lewati.
- Tautan lewati ke konten dan gaya fokus keyboard tersedia untuk aksesibilitas.

### Palet perintah & pintasan

| Pintasan | Fungsi |
| --- | --- |
| `Ctrl+K` / `⌘K` | Buka atau tutup palet perintah |
| `/` | Fokus ke pencarian tabel transaksi |
| `Esc` | Tutup palet perintah, modal, tur demo, atau sidebar mobile |

Palet perintah memuat 17 aksi: pindah tab, cari transaksi, verifikasi record contoh, ekspor CSV, unduh laporan audit HTML, verifikasi proof JSON luring, unduh receipt anchor, salin Merkle Root, ukur ulang benchmark latensi, generate data, impor CSV, ubah mode hemat efek, mulai tur demo, dan kembali ke atas.

## Fitur

### 1. Audit AI
- Ringkasan total penyaluran, jumlah risiko Kritis/Sedang, dan hasil uji Benford.
- Grafik distribusi digit pertama (observasi vs ekspektasi Benford).
- Donut komposisi risiko dan distribusi per kategori.
- Tabel transaksi dengan filter risiko, filter kategori, pencarian, sortir, dan paginasi.
- Sortir tabel: **Urutan ledger**, **Risiko tertinggi**, **Nominal terbesar**, dan **Terbaru**.
- Pilihan baris per halaman 12 / 24 / 50 serta tombol **Reset filter** yang muncul saat filter atau pencarian aktif.
- **Simulator Ambang Risiko** — dua slider (Kritis dan Sedang) yang menghitung ulang jumlah temuan, nilai, presisi, recall, dan F1 lewat `GET /api/threshold-sim?critical=&medium=` tanpa mengubah data. Untuk dataset tanpa label ground truth, hanya jumlah temuan yang ditampilkan.
- **Tindak lanjut temuan** — status per record (`Baru`, `Ditinjau`, `Tindak lanjut`, `False positive`) dan catatan auditor, disimpan di SQLite lewat `PUT /api/reviews/{id}`. Tersedia filter tindak lanjut di tabel dan badge status pada baris.
- **Ekspor CSV** dan **Laporan audit HTML** siap cetak sesuai filter, pencarian, sortir, dan tindak lanjut yang sedang aktif. Laporan memuat ringkasan, anchor root, komposisi risiko, riwayat anchor, temuan teratas, serta **QR code dan tautan verifikasi** untuk setiap temuan (plus QR utama untuk record teratas). QR dibuat sebagai SVG tertanam agar laporan tetap mandiri saat dibuka atau dicetak.
- Klik baris untuk melihat alasan lengkap, komponen skor (Isolation Forest, Benford, aturan), status tindak lanjut, serta tombol buka bukti Merkle / verifikasi publik.
- **Impor CSV** (maks. 8 MB / 25.000 baris) dengan pratinjau, pemetaan kolom, dan daftar baris bermasalah sebelum data menggantikan dataset. **Generate Data** sintetis (1.250 / 5.000 / 20.000 baris, seed dan proporsi anomali dapat diatur).

#### Ekspor hasil audit (CSV)

- Tombol **Ekspor CSV** di tabel atau aksi ekspor di palet perintah mengunduh `verisaka_audit.csv`.
- Endpoint: `GET /api/transactions/export.csv?risk=&search=&category=&review=&sort=`.
- Kolom: `id, desa, kecamatan, kategori, penerima, metode, nominal, waktu_input, risiko, skor_risiko, alasan, tindak_lanjut, catatan_tindak_lanjut`.
- File memakai UTF-8 dengan BOM agar rapi dibuka di Excel. Ekspor dibatasi 25.000 baris; jika terpotong, respons menyertakan header `X-Export-Truncated: true`.
- Laporan HTML diunduh lewat tombol **Laporan** atau palet perintah; endpoint datanya `GET /api/report?risk=&search=&category=&review=&sort=&base=`. Parameter `base` (opsional, hanya `http`/`https`) mengisi `verify_url` dan `qr_svg` pada setiap temuan.

### 2. Merkle Inspector
- Status integritas ledger, anchor root, jumlah record, tinggi pohon, dan jumlah langkah proof.
- Navigasi record (sebelumnya/berikutnya atau cari ID).
- Visualisasi proof path langkah demi langkah: leaf saat ini, sibling hash, hash induk, hingga perbandingan root hasil hitung ulang dengan anchor.
- **Simulasi Tampering** langsung ke SQLite:
  - *Ubah nominal (senyap)* — hanya nominal berubah.
  - *Ubah nominal + hash ulang lokal* — hash baris diperbarui, anchor tetap.
- **Diagnosis kerusakan** membandingkan data saat ini dengan salinan bersih dan menampilkan record serta field yang berubah (nilai lama → nilai baru) lewat `GET /api/ledger/diagnose`.
- **Bukti anchor & riwayat** — tombol **Unduh receipt anchor** menghasilkan JSON berisi root, waktu anchor, jumlah record, dan aturan hash lewat `GET /api/anchor/receipt`. Riwayat anchor (alasan, waktu, root) tersimpan di tabel `anchor_history` dan tampil di Inspector.
- Tombol **Pulihkan Data Bersih** mengembalikan salinan bersih dari `data/snapshot.json` dan meng-anchor ulang.

### 3. Verifier Publik
- Masukkan ID record dan (opsional) hash leaf; atau isi otomatis hash dari ledger.
- Hasil **VALID / DIMANIPULASI** dalam milidetik, lengkap dengan leaf saat ini vs leaf yang dikomit, anchor root, jumlah langkah proof, dan JSON bukti yang dapat disalin atau diunduh.
- **Verifikasi lokal di browser** — setelah server menjawab, browser menghitung ulang SHA-256, leaf, dan proof path memakai Web Crypto, lalu menampilkan badge cocok/tidak cocok tanpa memanggil API verifikasi lagi.
- **Verifikasi proof luring** — modal khusus menerima proof JSON (dari Inspector atau Verifier) dan root pembanding opsional dari receipt anchor. Perhitungan berjalan sepenuhnya di browser.
- Tombol **Salin tautan** membuat tautan `?record=ID` yang langsung membuka Verifier dan menjalankan verifikasi.
- Riwayat verifikasi disimpan di `localStorage` perangkat.

### 4. Bukti & Eksperimen
- **Kompleksitas & Latensi** — benchmark nyata build Merkle Tree O(n), verifikasi proof O(log n), dan full-scan hash-chain O(n) untuk 100–100.000 record (grafik log-log). Tombol **Ukur ulang** memaksa pengukuran baru dengan `GET /api/experiments/latency?max_n=100000&fresh=true`, melewati cache hasil sebelumnya.
- **Matriks Uji Tamper** — 10 skenario perubahan data (ubah nominal, ubah field, hapus baris, tukar urutan, sisipkan baris palsu, duplikasi) terhadap salinan bersih; setiap skenario dibandingkan dengan anchor.
- **Evaluasi AI Watchdog** — ablation study Benford saja vs Isolation Forest saja vs hibrida (precision, recall, F1, confusion matrix) terhadap label ground truth sintetis.
- **Benford: Normal vs Manipulasi** dan **Recall per Jenis Anomali**.

> Untuk dataset unggahan pengguna (tanpa label ground truth), ablation study dan grafik Benford normal/manipulasi tidak tersedia; matriks tamper dan benchmark latensi tetap berjalan.

### 5. Kepercayaan, riwayat, dan tindak lanjut lanjutan
- **Tanda tangan anchor** — setiap anchor ditandatangani ECDSA P-256 (SHA-256) oleh kunci server dan di-cosign witness. Receipt anchor, laporan, dan buletin memuat tanda tangan yang bisa diperiksa di server (`POST /api/trust/verify-signature`) atau di browser pada verifier luring. Kunci publik dan sidik jari tersedia di `GET /api/trust`.
- **Buletin append-only & publikasi** — anchor masuk ke `data/bulletin.jsonl` berurutan dengan `previous_root` dan `bulletin_seq`. `GET /api/anchor/bulletin` mengembalikan entri, `GET /api/anchor/bulletin/verify` memeriksa urutan, rantai root, tanda tangan server, dan cosign witness. Webhook eksternal dan witness eksternal dapat diatur lewat variabel lingkungan.
- **Versi ledger append-only** — mengganti dataset (generate/impor/reset) tidak menghapus versi lama. Versi lama diarsipkan di `archive_transactions`, setiap versi punya `root` dan `previous_root`, dan verifikasi bisa memakai `version` (mis. `POST /api/verify` dengan `{"record_id": "...", "version": "v1"}` atau `?v=v1` pada tautan QR). Daftar versi di `GET /api/versions` dan tampil di Merkle Inspector.
- **Verifier luring mandiri & PWA** — halaman `/verifier-offline` memeriksa proof Merkle dan tanda tangan ECDSA sepenuhnya di browser tanpa server. Service worker (`/sw.js`) dan manifest menyimpan shell aplikasi agar halaman verifier tetap bisa dibuka luring; permintaan API tidak pernah di-cache.
- **Jejak review bertanda tangan** — setiap perubahan tindak lanjut dicatat append-only di `review_log` dengan hash-chain dan tanda tangan. `GET /api/reviews/log` menampilkan riwayat, `GET /api/reviews/verify` memeriksa keutuhan rantai dan tanda tangannya.
- **Kalibrasi ambang adaptif & model card** — `GET /api/calibration` memakai label dari review auditor (`tindak_lanjut` = positif, `false_positive` = negatif); bila belum cukup, memakai ground truth dataset sintetis. Endpoint menyarankan ambang Kritis/Sedang terbaik (F1), menghitung baseline nominal per kategori (median, P95, rata-rata skor), dan menyertakan model card beserta keterbatasannya. Tombol **Terapkan** mengisi simulator tanpa mengubah data tersimpan.
- **Monitor integritas berkala + notifikasi** — thread latar memeriksa integritas sesuai interval, mencatat event perubahan di `integrity_events`, dan mengirim peringatan ke `VERISAKA_ALERT_WEBHOOK`. Status dan riwayat ada di `GET /api/monitor/status`; `POST /api/monitor/check` menjalankan pemeriksaan manual. UI menampilkan status monitor di Merkle Inspector.
- **Verifikasi massal & badge sematan** — `POST /api/verify/batch` memeriksa hingga 200 ID sekaligus (opsional per versi) dan UI punya panel verifikasi massal. `GET /api/badge/{id}.svg` menghasilkan badge status VALID/DIMANIPULASI yang bisa disematkan; tombol **Salin kode sematan** di hasil verifikasi menyalin Markdown badge + tautan.
- **Tampilan warga per desa** — halaman `/warga` dan API `GET /api/public/villages` + `GET /api/public/villages/{nama}` menampilkan ringkasan per desa dengan bahasa sederhana: total dana, jumlah transaksi ditandai AI, status tindak lanjut, dan rincian temuan.
- **Deteksi pola kolusi** — `GET /api/patterns` dan panel di Audit AI mendeteksi tiga pola: pembayaran terpecah (penerima + kategori sama, banyak transaksi dalam 45 hari), jaringan penerima (satu penerima di beberapa desa/kategori), dan konsentrasi vendor (porsi tinggi dalam satu desa). Pola juga masuk ke laporan HTML sebagai petunjuk audit manusia.

## Format CSV

```csv
id,desa,kecamatan,kategori,penerima,metode,nominal,waktu
DD-2026-900001,Desa Sukamaju,Kec. Cendana,Infrastruktur Desa,CV Karya Mandiri,Transfer Bank,245600000,2026-07-02 09:15:00
```

- Kolom wajib: `desa`, `kategori`, `penerima`, `nominal`, `waktu`.
- Kolom opsional: `id`, `kecamatan`, `metode`. Jika `id` kosong, sistem membuat ID `UP-2026-xxxxxx`.
- Pemisah koma, titik koma, atau tab didukung. Nominal boleh memakai format Indonesia (`1.250.000` atau `Rp 1.250.000`). Waktu menerima `YYYY-MM-DD HH:MM[:SS]` atau `DD/MM/YYYY HH:MM[:SS]`.
- Template dapat diunduh dari tombol **Unduh template CSV** di modal impor atau `GET /api/template.csv`.
- Sebelum impor, modal menampilkan **pratinjau dan pemetaan kolom** lewat `POST /api/import/preview`. Pengguna dapat memetakan header yang berbeda ke field VERISAKA, melihat contoh baris, dan memperbaiki baris bermasalah sebelum menekan **Proses & Anchor**.

## Struktur proyek

```
app/
  main.py           FastAPI entry point & routes
  ledger.py         SQLite, ingestion, hash-chain, Merkle cache, integrity, tamper, verify
  crypto.py         kanonikalisasi, SHA-256, Merkle tree/proof/verification
  ai.py             Benford chi-square, Isolation Forest, aturan audit, skor hibrida
  data_gen.py       generator data sintetis + injeksi anomali terkontrol
  evaluation.py     metrik evaluasi & ablation study
  experiments.py    benchmark latensi, matriks tamper, ringkasan eksperimen
  csv_import.py     parser CSV upload
  trust.py          kunci ECDSA, tanda tangan, buletin append-only, witness cosign
  insights.py       versi ledger, kalibrasi ambang, tampilan warga, verifikasi massal
  patterns.py       deteksi pola kolusi (split payment, jaringan, konsentrasi)
  monitor.py        monitor integritas berkala + webhook peringatan
  static/           index.html, styles.css, glass.css, app.js, favicon.svg,
                    warga.html, verifier-offline.html, sw.js, manifest.webmanifest
data/               dibuat saat runtime: verisaka.db, snapshot.json
requirements.txt
```

## Ringkasan model kriptografis

- **Kanonikalisasi**: JSON stabil dengan urutan field tetap (`id, village, district, category, recipient, channel, amount, submitted_at`), UTF-8, tanpa spasi.
- **record_hash** = `SHA256(canonical_json)`
- **leaf / chain_hash** = `SHA256(prev_chain + "|" + record_hash)`, dengan `prev_chain = "GENESIS"` untuk record pertama.
- **Merkle parent** = `SHA256(left_hash + right_hash)`; node ganjil terakhir diduplikasi.
- **Verifikasi publik**: leaf dihitung ulang dari isi record saat ini + chain hash sebelumnya, lalu digabung dengan sibling hash sepanjang proof path. Valid jika hasil akhir sama dengan anchor root.

## Catatan keterbatasan

- Data ledger dan buletin lokal berada di server demo yang sama. Tanda tangan memakai kunci di `data/keys/`, cosign witness bawaan adalah kunci terpisah di server yang sama (`demo-witness`). Untuk jaminan penuh, atur `VERISAKA_WITNESS_URL` ke pihak independen dan teruskan buletin ke kanal publik lewat `VERISAKA_BULLETIN_WEBHOOK`; buletin dapat diunduh dan diverifikasi luring.
- Bila dataset diganti, versi lama tersimpan di arsip dan tetap dapat diverifikasi lewat parameter `version`. Arsip ini tumbuh seiring jumlah penggantian dataset; untuk produksi, arsip perlu kebijakan retensi dan penyimpanan terpisah.
- Aturan audit dan ambang risiko dikalibrasi untuk dataset sintetis demo. Dataset nyata memerlukan validasi dan penyesuaian ambang.
- `POST /api/ledger/tamper` adalah endpoint demonstrasi untuk mengubah data langsung di SQLite. Endpoint ini, bersama generate, impor, dan reset, terkunci secara default dan hanya aktif dengan `VERISAKA_DEMO_MODE=1`; jangan aktifkan di lingkungan produksi.
- Waktu benchmark bergantung pada perangkat server dan merupakan hasil pengukuran langsung, bukan angka tetap.
