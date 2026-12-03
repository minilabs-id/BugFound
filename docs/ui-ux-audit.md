# Audit UI/UX — Frontend Desktop BugFound

> **Tanggal audit:** 2026-11-30 · **Lingkup:** `frontend/src/*` dan jalur backend
> `bugfound-app`/`bugfound-desktop-core` yang melayani UI.
> **Status verifikasi:** `npm run typecheck` hijau; tidak ada test/visual run
> dijalankan dalam audit ini (audit berbasis inspeksi kode).
> **Konvensi prioritas:** P0 = menghalangi / berbahaya · P1 = memperbaiki UX
> inti · P2 = polish.

---

## 0. Ringkasan

UI baru (Tauri 2 + React) sudah jauh di atas shell egui lama: theme light/dark
dengan `prefers-color-scheme`, keyboard shortcut, approval inline, sidebar
session, rail findings, dan redaksi secret di sisi Rust. Fondasi desain-nya
konsisten (tokens, spacing, radius, aksesibilitas ikon). Namun ada beberapa
kesenjangan yang masih menahan target "supervision console" di
`docs/roadmap/DESKTOP_UI_OVERHAUL.md` §4: welcome/empty state belum menjelaskan
cara mulai, jalur error/retry lemah, dan dialog belum aksesibel penuh.

**Nilai cepat:** struktur & visual 8/10 · UX flow 6/10 · aksesibilitas 5/10.

---

## 1. Temuan prioritas

### P0 — Menghalangi atau berisiko

| ID | Temuan | Bukti | Rekomendasi |
| --- | --- | --- | --- |
| P0-1 | **Koneksi core gagal = dead end.** `initialize()` dipanggil sekali di mount (`App.tsx:56`) dan setelah beberapa aksi saja; saat `connection==="error"` UI menampilkan layar mati permanen tanpa tombol retry. Jika proses core crash/slow-start, tidak ada cara pulih tanpa restart. | `App.tsx:56,457-464`; `appStore.ts:29-38` | Tambah tombol "Retry" di error state yang memanggil `initialize()`; tambah backoff retry otomatis (mis. 2–5 detik) dengan batas. Jadikan poll status memicu re-init saat `connection==="error"`. |
| P0-2 | **API key opsional tapi terlihat wajib & kesannya error.** `settings_save` gagal dengan pesan *berbahasa Indonesia* saat key kosong (`lib.rs:241-244`), sementara seluruh copy UI berbahasa Inggris. Pengguna dengan config `env:OPENAI_API_KEY` yang sah akan melihat error palsu saat menekan Save. | `crates/bugfound-app/src/lib.rs:241-244`; `SettingsDialog.tsx:46-58` | Izinkan key kosong saat `apiKeySource !== "missing"` (env sudah tersedia), atau pisahkan pesan: "No API key configured (optional if env:VAR is set)". Standarisasi semua pesan backend ke English. |

### P1 — UX inti

| ID | Temuan | Bukti | Rekomendasi |
| --- | --- | --- | --- |
| P1-1 | **Dialog tidak aksesibel penuh.** Tidak ada `autoFocus` pada field pertama / close button, tidak ada focus trap (Tab bisa keluar ke halaman belakang), tidak ada penutupan dengan `Esc`, tidak ada pemulihan fokus. Backdrop `onClick` menutup walau klik-drag, dan tanpa konfirmasi. | `SettingsDialog.tsx:60-77`; `ShortcutsOverlay.tsx:15-30` (keduanya tanpa focus handling) | Implementasikan fokus trap + `Esc`-to-close + `autoFocus` + restore fokus saat tutup (komponen `Dialog` bersama). Backdrop close sebaiknya memerlukan klik presisi (check `event.target === event.currentTarget`). |
| P1-2 | **Kehilangan data saat beralih session dengan turn aktif.** `pendingNew`/`selectedSession` berubah bebas tanpa menghentikan turn yang sedang berjalan; `handleEvent` menulis stream ke `turnSessionRef` (salah satu), tapi UI pindah ke session lain sementara status `busy` global. Pengguna bisa salah pikir stream milik session baru. | `App.tsx:92-95,191-204`; `Sidebar onSelect` di `App.tsx:395` | Kunci navigasi / tampilkan banner "running in session X" saat `busy`, atau izinkan pindah tapi dengan indikasi jelas (badge per-session, bukan satu `activeSession` global). |
| P1-3 | **Ketidakjelasan aksi composer (ikon tanpa label).** "Start engagement" hanya ikon target + `aria-label`; tanpa teks tidak jelas itu tombol utama welcome yang direncanakan (§4.2 "satu aksi utama"). Juga tidak ada penanda bahwa Enter saat busy = **steer**. | `Composer.tsx:81-105`; `ControlRow.tsx` | Beri label teks/label tooltip yang deskriptif (`title` sudah ada, tapi visible label lebih baik). Pertimbangkan teks "Start" di samping ikon. |
| P1-4 | **Delete session tanpa konfirmasi.** Klik trash pertama langsung meng-arm (is-armed), lalu klik kedua menghapus. Tidak ada dialog konfirmasi, tidak ada "undo"; mudah salah klik. | `App.tsx:298-316`; `Sidebar.tsx:94-102` | Tambah konfirmasi eksplisit (dialog kecil atau "click again to confirm" dengan timer/timeout arm) + notifikasi undo (toast) jika store mendukung. |
| P1-5 | **Empty state tidak informatif.** Saat tidak ada message dan tidak busy, hanya logo di tengah (`Timeline.tsx:59-63`). Kontras dengan target §4.2: welcome harus menjelaskan 9 fase engagement + satu aksi utama. | `Timeline.tsx:59-63`; `DESKTOP_UI_OVERHAUL.md` §4.2 | Tambah teks ringkas ("Masukkan URL program untuk mulai engagement, atau ketik pertanyaan") + tombol primary Start engagement. |

### P2 — Polish & konsistensi

| ID | Temuan | Bukti | Rekomendasi |
| --- | --- | --- | --- |
| P2-1 | **Locale angka hardcode `en-US`.** `Intl.NumberFormat("en-US")` di `format.ts` dan duplication di `ControlRow.tsx:21`; ini duplikasi (dua fungsi sama). | `ControlRow.tsx:15-22`; `format.ts:1-8` | Pakai `undefined` (ikuti locale sistem) atau shared util; hapus duplikasi. |
| P2-2 | **Budget pill hanya menampilkan `steps`.** Detail lengkap (tools/network/tokens/rpm) hanya di `title` tooltip; tidak ada visual meter, dan `/ 0` tampil sebagai "unlimited" yang samar. | `ControlRow.tsx:33-37,73-75`; `formatBudget` | Tampilkan ringkasan visual (meter kecil) saat space; tooltip tetap. Clarify "0 = unlimited" dengan `∞`. |
| P2-3 | **Copy bahasa campur (backend).** Pesan error Rust di `lib.rs:243` berbahasa Indonesia; pesan lain (dari core) mungkin juga. `README` §A14 lama mencatat hal sama. Frontend English semua. | `lib.rs:243` | Audit semua string user-facing di backend; pindah ke English (keputusan §14.1: English). |
| P2-4 | **Tool failure detection rapuh.** `isToolFailure` hanya match prefiks "Gagal tool" (Indonesia) atau "Tool failed/error" — ini hardcode string dan tidak robust terhadap lokalisasi/pesan backend. | `Timeline.tsx:20-22` | Gunakan `kind`/role dari DTO (jika ada) atau sentralkan katalog string di satu tempat. |
| P2-5 | **Tidak ada copy/export laporan dari UI rail.** `rail` menampilkan findings tapi tidak ada tombol "Report ▸" seperti wireframe §4.1 (meski command `report_read` sudah ada di `ipc.ts:81-83`). | `Rail.tsx:31-50`; `ipc.ts:81-83` | Wire `report_read` ke tombol "Report" di rail/header (P1 di roadmap). |

---

## 2. Hal yang sudah bagus (dipertahankan)

- **Theme & contrast**: dark/light penuh, `prefers-reduced-motion` global,
  `focus-visible` outline, `color-scheme` sync. Sangat baik.
- **Redaksi secret**: webview hanya lihat `apiKeySource`/`apiKeyHint`, tidak ada
  nilai key mentah; `Icon` semua `aria-hidden` + `focusable=false`.
- **Keyboard shortcut overlay + implementasi** (`Ctrl+B/N/J//`, `Ctrl+Shift+M`),
  dan Enter=Escape behavior di composer (busy → steer/stop) rapi.
- **State dari store**: persist `railOpen/sidebarOpen/viewMode/theme` via
  localStorage; session history diambil ulang dari backend (bukan memori).
- **Error notice** punya aksi copy + dismiss, `role="alert"`.
- **Aksesibilitas dasar**: `aria-label` pada literal buttons, `aria-current` pada
  session aktif, `aria-live` pada timeline, `role="group"` pada segmented.
- **`aria-live="polite"`** di timeline, typing indicator.

---

## 3. Kontras & metrik (catatan)

- Tokens light: `--text:#18181b` di `--bg:#fafafa` (≈15.85:1, AA AAA lolos);
  `--muted:#71717a` di `--bg:#fafafa` (≈4.6:1, AA lolos untuk normal text).
  Dark: `--text:#f4f4f5` di `--bg:#0d0f12` (≥15:1); `--muted:#a1a1aa`
  (≈7:1). Warna sampingan (`--success/--warning/--danger`) dipakai untuk pill
  warna, teks tetap memakai `--text`/`--muted` — aman. **Satu catatan**: pill
  koneksi memakai warna penuh (`pill-ok` hijau dst.); itu status-only, bukan
  teks, jadi OK di WCAG 1.4.1.
- Button primary text putih di atas `--accent` biru: `#fff` di `#2563eb` ≈ 4.5:1
  (light, tepat di batas AA); di dark `#fff` di `#60a5fa` ≈ 2.9:1 — **di bawah AA
  untuk teks normal**. Pertimbangkan `--accent` dark yang lebih gelap atau teks
  `--surface`.
- Fokus: pakai `outline` accent — memadai.

---

## 4. Rekomendasi urutan kerja

1. (P0-1) Tombol retry + auto-reinit saat koneksi error.
2. (P0-2) Izinkan API key kosong saat env tersedia; standardisasi pesan backend
   ke English.
3. (P1-1) Komponen dialog bersama dengan focus trap/Esc/restore fokus.
4. (P1-2) Indikasi session aktif saat turn berjalan (badge, kunci navigasi).
5. (P1-5) Empty state informatif + aksi utama start.
6. (P1-3/P1-4) Label teks composer + konfirmasi delete.
7. (P2) Polish: budget meter, locale, report viewer, single source string tool
   failure.

---

## 5. Metode

Audit statis inspeksi kode. Tidak menjalankan app (butuh runtime webview/LLM
key). File yang diperiksa: seluruh `frontend/src/**`, `crates/bugfound-app/src/lib.rs`
(settings_save), `docs/roadmap/DESKTOP_UI_OVERHAUL.md`, `frontend/index.html`,
`package.json`. Typecheck `npm run typecheck` hijau.
