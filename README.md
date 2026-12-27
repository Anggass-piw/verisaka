# VERISAKA — Verifiable Integrity System & AI AuditWatch

Web app prototipe untuk audit data publik (studi kasus: penyaluran Dana Desa) yang menggabungkan dua lapisan pengamanan:

1. **AI Anomaly Watchdog (pra-commit)** — Hukum Benford (uji chi-square), Isolation Forest, dan aturan audit (mark-up, duplikasi penerima, input tengah malam, nominal bulat besar).
2. **Hash-Chain + Merkle Tree (pasca-commit)** — kanonikalisasi JSON, SHA-256 per record, hash-chain antar-record, Merkle Root 32 byte yang di-anchor, dan Merkle Proof untuk verifikasi inklusi O(log n).

> Semua data, nama desa, kecamatan, penerima, dan transaksi adalah **fiktif / sintetis** untuk demonstrasi riset. Prototipe ini bukan sistem produksi: anchor disimpan di SQLite yang sama dan endpoint simulasi tampering sengaja mengubah database secara langsung.

## Menjalankan

```bash
python3 -m venv .venv
.venv/bin/pip install -r requirements.txt
.venv/bin/python -m uvicorn app.main:app --host 0.0.0.0 --port 3005
```

Buka `http://localhost:3005`. Saat pertama kali dijalankan, server membuat database `data/verisaka.db` dan meng-anchor dataset sintetis default (1.250 transaksi, seed 42, 7% anomali terkontrol).

Dokumentasi API interaktif tersedia di `http://localhost:3005/api/docs`.

## Fitur

### 1. Audit AI
- Ringkasan total penyaluran, jumlah risiko Kritis/Sedang, dan hasil uji Benford.
- Grafik distribusi digit pertama (observasi vs ekspektasi Benford).
- Donut komposisi risiko dan distribusi per kategori.
- Tabel transaksi dengan filter risiko, filter kategori, pencarian, dan paginasi.
- Klik baris untuk melihat alasan lengkap, komponen skor (Isolation Forest, Benford, aturan), serta tombol buka bukti Merkle / verifikasi publik.
- **Impor CSV** (maks. 8 MB / 25.000 baris) dan **Generate Data** sintetis (1.250 / 5.000 / 20.000 baris, seed dan proporsi anomali dapat diatur).

### 2. Merkle Inspector
- Status integritas ledger, anchor root, jumlah record, tinggi pohon, dan jumlah langkah proof.
- Navigasi record (sebelumnya/berikutnya atau cari ID).
- Visualisasi proof path langkah demi langkah: leaf saat ini, sibling hash, hash induk, hingga perbandingan root hasil hitung ulang dengan anchor.
- **Simulasi Tampering** langsung ke SQLite:
  - *Ubah nominal (senyap)* — hanya nominal berubah.
  - *Ubah nominal + hash ulang lokal* — hash baris diperbarui, anchor tetap.
- Tombol **Pulihkan Data Bersih** mengembalikan salinan bersih dari `data/snapshot.json` dan meng-anchor ulang.

### 3. Verifier Publik
- Masukkan ID record dan (opsional) hash leaf; atau isi otomatis hash dari ledger.
- Hasil **VALID / DIMANIPULASI** dalam milidetik, lengkap dengan leaf saat ini vs leaf yang dikomit, anchor root, jumlah langkah proof, dan JSON bukti yang dapat disalin.
- Riwayat verifikasi disimpan di `localStorage` perangkat.

### 4. Bukti & Eksperimen
- **Kompleksitas & Latensi** — benchmark nyata build Merkle Tree O(n), verifikasi proof O(log n), dan full-scan hash-chain O(n) untuk 100–100.000 record (grafik log-log).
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
  static/           index.html, styles.css, app.js, favicon.svg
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

- Anchor dan data berada di database SQLite yang sama. Pada sistem nyata, anchor root harus dipublikasikan ke kanal independen (buletin, situs resmi, atau multi-pihak) agar tidak dapat diubah bersama database.
- Aturan audit dan ambang risiko dikalibrasi untuk dataset sintetis demo. Dataset nyata memerlukan validasi dan penyesuaian ambang.
- `POST /api/ledger/tamper` adalah endpoint demonstrasi untuk mengubah data langsung di SQLite. Jangan diekspos di lingkungan produksi.
- Waktu benchmark bergantung pada perangkat server dan merupakan hasil pengukuran langsung, bukan angka tetap.
