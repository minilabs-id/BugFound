# Aturan UI/UX BugFound (berlaku untuk semua perubahan)

Dua aturan utama, tanpa pengecualian diam-diam:

1. **Minimalis dan flat.** Permukaan aplikasi hanya menampilkan apa yang
   dibutuhkan operator untuk mengambil keputusan. Tanpa paragraf penjelas,
   tanpa tagline/claim, tanpa kartu diagnostik di layar utama. Hierarki
   dibangun dengan spasi, ukuran, dan ikon — bukan garis, badge, dan teks.
2. **Tanpa redundansi.** Satu fakta hanya tampil di satu tempat. Informasi yang
   sudah ada di Settings tidak diulang di composer/rail. Fungsi yang bisa
   digabung digabung (Kirim/Stop adalah satu toggle). Elemen yang tidak
   mengubah keputusan operator dihapus, bukan disembunyikan.

## Daftar larangan

- Empty state dengan kalimat promosi/claim ("A supervision console for…",
  "Scaffolding is ready…"). Kosong ya kosong.
- Feed event di bawah composer yang mengulang isi timeline.
- Chip status yang hanya berguna di Settings (sumber API key, workspace,
  versi, path storage, limit budget).
- Panel diagnostik permanen di rail. Status koneksi cukup satu pill di header.
- Teks instruksi panjang. Gunakan `title`/`aria-label` atau tooltip singkat.
- Dua tombol untuk satu aksi (Kirim + Stop, buka + tutup).

## Yang boleh tampil

- Daftar sesi (judul + status), percakapan, composer, temuan, persetujuan.
- Status koneksi (satu pill), mode agen, model aktif.
- Error saat terjadi, diringkas; detail bisa disalin.
- Ikon untuk setiap aksi, dengan label aksesibel.

## Checklist sebelum merge

- [ ] Apakah teks ini mengubah keputusan operator? Jika tidak, hapus.
- [ ] Apakah fakta ini sudah muncul di tempat lain? Jika iya, hapus duplikatnya.
- [ ] Apakah dua kontrol melakukan hal yang sama? Jika iya, gabung.
- [ ] Apakah permukaan tetap datar (tanpa kartu bertingkat) dan rapi pada
      lebar jendela minimum?
- [ ] Setiap perubahan UI di-build, dipasang, dan dijalankan sebelum selesai.
