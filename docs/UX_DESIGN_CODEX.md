# Desain UI/UX — BugFound Console (Dark-only, Flat)

> Status: menggantikan codex light/dark sebelumnya (2026-12-12). Implementasi
> ada di `frontend/src/styles/tokens.css`, `frontend/src/styles/global.css`,
> dan komponen `frontend/src/**`. Tidak ada tema terang, toggle tema, zoom,
> skin, atau variasi tema.

## 1. Konsep

UI **dark-only yang tenang, flat, minimalis, dan content-first** tanpa bingkai
dekoratif. Prioritasnya kejelasan percakapan, status, dan aksi — bukan dekorasi.
Tidak ada glassmorphism, neon, gradient hias, kartu bertumpuk, atau aksen
ungu/lavender.

Hierarki: konten utama dan aksi primer dulu; chrome (titlebar, sidebar, footer,
toolbar) setipis mungkin. Informasi sekunder memakai `--muted`/`--faint`.

## 2. Token (sumber kebenaran: `tokens.css`)

- Permukaan: `--bg #171613`, `--surface-inset #12110f`,
  `--bg-elevated #1d1b18`, `--surface #25231f`, `--surface-focus #2b2924`,
  `--surface-2 #302d28`, `--surface-3 #3a3630`.
- Teks: `--text-strong #f2eee7`, `--text #ded9cf`, `--text-prompt #fbf3d2`,
  `--muted #aaa497`, `--faint #928c81`.
- Semantik: `--accent #7cc7c0` (identitas/aktif/terpilih), `--info #7cb7f2`
  (aksi primer/link), `--ok #68cf93`, `--warn #eab85b`, `--err #eb7878`.
- Font: sans `"Inter Variable"`/system-ui; mono `"Cascadia Code"`/
  `"JetBrains Mono"`/monospace.
- Tipografi: 13px (`xs`), 14px (`sm`, default), 16px (`md`), 18px (`lg`);
  line-height 1.55 untuk teks panjang, 1.3 untuk heading.
- Spacing: 4, 8, 12, 16, 24px. Radius: 6, 8, 12px, pill.
- Motion: 90–200ms `ease-out`; tekan tombol `scale(0.98)`; selalu menghormati
  `prefers-reduced-motion` (CSS + smooth-scroll Timeline).

## 3. Aturan visual yang mengikat

1. **Flat tanpa chrome dekoratif.** Tidak ada `border`, divider, outline, focus
   ring, shadow dekoratif, atau gradient pada komponen. Pemisahan lewat ruang,
   kontras warna, bobot huruf, dan permukaan.
2. **Warna punya arti.** Aksen hanya identitas/aktif/terpilih; `info`/`ok`/
   `warn`/`err` hanya untuk status semantiknya dan tidak diubah menjadi putih
   saat hover.
3. **Tombol adalah teks/ikon.** Latar transparan, tanpa border, tanpa bingkai.
   Varian dibedakan lewat warna dan bobot: default `--text`, primary `--info`,
   danger `--err`, aktif/terpilih `--accent` + weight 600. Hover/pressed/focus
   menguatkan teks ke `--text-strong` tanpa menambah latar atau bingkai.
4. **Wadah adalah satu-satunya pengecualian.** Permukaan hanya untuk modal,
   backdrop, popover, input box, kartu status (approval/scope/notice), atau
   panel detail (drawer/rail/code/evidence). Tidak membungkus semua section
   menjadi kartu; timeline, sidebar, header, dan isi drawer tanpa bingkai.
5. **Fokus keyboard tanpa ring.** Tombol/tautan menguatkan warna teks ke
   `--text-strong`; input/textarea/select berubah ke `--surface-focus` dengan
   teks `--text-strong`; switch memakai perubahan permukaan/thumb. Placeholder
   `--faint`, teks input `--text-strong`.
6. **Konfirmasi destruktif inline di tempat aksi**, bukan modal baru. Fokus
   awal di Cancel, `Esc` membatalkan, `Enter` hanya mengonfirmasi jika fokus ada
   di tombol konfirmasi (hapus sesi di Sidebar, hapus provider di Settings).
7. **Hierarki & overflow.** Chrome setipis mungkin; teks panjang memakai
   ellipsis (`session-title`, `session-header-title`, `evidence-url`, dll.) atau
   `overflow-wrap: anywhere`, tidak terpotong tanpa kendali.

## 4. State yang dicakup

Default, hover, focus-visible, active/pressed, selected/pinned, disabled,
loading (`…`/typing dots/caret), empty (welcome starter, rail/drawer/report
kosong), dan error (`notice-error`, `form-status.err`, `error-state`). Animasi
hanya untuk umpan balik (caret, typing dots, transisi warna 90–140ms).

## 5. Aksesibilitas & keyboard

- Semua tombol ikon punya `aria-label`; dialog memakai focus trap, `Esc`, dan
  mengembalikan fokus (lihat `components/Dialog.tsx`).
- Tab order wajar: sidebar → header → timeline → composer → drawer/dialog.
- `role="tab"`/`aria-selected` pada tab Settings dan drawer; switch memakai
  `role="switch"`/`aria-checked`.
- Target sentuh tombol ikon 32px; area klik baris sesi/model/evidence memakai
  padding 8–12px.
- `prefers-reduced-motion` menonaktifkan animasi/transisi dan smooth scroll.

## 6. Peta implementasi

- Token: `frontend/src/styles/tokens.css` (satu-satunya sumber palet).
- Stylesheet: `frontend/src/styles/global.css` (semua kelas dari TSX wajib ada;
  dijaga `node scripts/check-classes.mjs`).
- Shell: `App.tsx` + `features/sidebar`, `features/timeline` (termasuk
  `MessageText`), `features/composer`.
- Panel/detail: `features/rail`, `features/drawer`, `features/report`,
  `features/approvals`, `features/harness/ScopeProposalCard`.
- Modal: `components/Dialog` + `features/settings/SettingsDialog`.
- CSP: tidak ada inline script tema; `crates/bugfound-app/tauri.conf.json`
  memakai `script-src 'self'`; `scripts/csp-hash.mjs` melaporkan bahwa tidak ada
  hash yang dibutuhkan.
