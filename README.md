# VERISAKA — Verifiable Integrity System & AI AuditWatch

Web app prototipe untuk audit data publik (studi kasus: penyaluran Dana Desa) yang menggabungkan dua lapisan pengamanan:

1. **AI Anomaly Watchdog (pra-commit)** — Hukum Benford (uji chi-square), Isolation Forest, dan aturan audit (mark-up, duplikasi penerima, input tengah malam, nominal bulat besar).
2. **Hash-Chain + Merkle Tree (pasca-commit)** — kanonikalisasi JSON, SHA-256 per record, hash-chain antar-record, Merkle Root 32 byte yang di-anchor, dan Merkle Proof untuk verifikasi inklusi O(log n).

> Semua data, nama desa, kecamatan, penerima, dan transaksi adalah **fiktif / sintetis** untuk demonstrasi riset. Prototipe ini bukan sistem produksi: anchor disimpan di SQLite yang sama dan endpoint simulasi tampering sengaja mengubah database secara langsung.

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
- Endpoint ubah data dibatasi 30 permintaan per menit per alamat IP.
- `GET /api/config` memberi tahu UI apakah mode demo aktif dan apakah token admin diperlukan.
- Tindak lanjut temuan (`PUT /api/reviews/{id}`) tetap boleh dipakai saat mode demo nonaktif karena tidak mengubah data ledger.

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
  static/           index.html, styles.css, glass.css, app.js, favicon.svg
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

- Anchor dan data berada di database SQLite yang sama. Receipt anchor dan verifikasi luring membantu mendeteksi perubahan bila root disimpan di luar server, tetapi publikasi root ke kanal independen (buletin, situs resmi, atau multi-pihak) tetap diperlukan untuk jaminan penuh.
- Aturan audit dan ambang risiko dikalibrasi untuk dataset sintetis demo. Dataset nyata memerlukan validasi dan penyesuaian ambang.
- `POST /api/ledger/tamper` adalah endpoint demonstrasi untuk mengubah data langsung di SQLite. Endpoint ini, bersama generate, impor, dan reset, terkunci secara default dan hanya aktif dengan `VERISAKA_DEMO_MODE=1`; jangan aktifkan di lingkungan produksi.
- Waktu benchmark bergantung pada perangkat server dan merupakan hasil pengukuran langsung, bukan angka tetap.
