# Desain UI/UX Kelas Codex — BugFound Console

> Status: terimplementasi (Fase A–F selesai 2026-12-07). Baseline:
> HEAD `a81960d`, frontend/src setelah konsolidasi UI + pass UX Codex.
> Acuan kelas: OpenAI Codex (web/desktop agent console): satu fokus percakapan,
> composer sebagai pusat kendali, status line yang hidup, artefak sebagai kartu,
> keyboard-first, dan ketenangan visual (satu palet, tanpa dekorasi).

## 1. Audit UX singkat (baseline saat ini)

Kekuatan yang wajib dipertahankan:

1. Alur event→UI sudah benar: delta terikat sesi, echo antre di `mergeEchoes`,
   poll tidak menimpa turn optimistik (`turnActiveRef`).
2. Approval inline di timeline + `decidedRef` anti-kartu-zombi.
3. Markdown renderer sendiri, aman XSS (link = span inert).
4. Token warna sistematis (light/dark/system), tanpa border, WCAG AA.
5. Tiga dialog konfirmasi untuk aksi destruktif/diriwayatkan jelas.

Celah utama (prioritas):

| # | Temuan | Bukti | Dampak UX |
| - | ------ | ----- | --------- |
| U1 | Status line agent tidak hidup: hanya teks busy + hitung detik; tidak ada fase (thinking/reading tool/writing), tidak ada token/k biaya berjalan | App.tsx (status line), Composer props `busy` | Operator tidak tahu apa yang sedang dikerjakan; kepercayaan rendah |
| U2 | Polling 1.5 s untuk approvals/budget; tidak ada push event → kartu approval muncul hingga 1.5 s terlambat, elapsed hanya update per render | App.tsx poll interval | Terasa lambat dibanding Codex yang realtime |
| U3 | Tidak ada riwayat aktivitas tool terlihat di timeline (tool run hanya hasil akhir/stream teks) | Timeline items: user/assistant saja | Codex menampilkan langkah tool sebagai baris collapsible; BugFound butuh ini karena produk = supervisi tool berisiko |
| U4 | Rail (findings) dan sidebar tampilannya mirip; hierarki informasi findings = list flat, tidak ada severity chip/filter | Rail.tsx | Temuan penting tenggelam |
| U5 | Tidak ada command palette / keyboard-first navigation ( hanya overlay shortcut) | ShortcutsOverlay | Codex: ⌘K untuk semuanya |
| U6 | Empty state "New session" minim panduan (satu teks + logo) | Timeline empty | Codex memberi contoh aksi pertama yang bisa diklik |
| U7 | Composer satu textarea tanpa indikasi mode/target yang kuat: mode full_auto/ask hanya dropdown kecil; target URL "terdeteksi" diam-diam jadi engagement | Composer.tsx | Aksi berisiko perlu tampil eksplisit sebelum Enter |
| U8 | Budget tampil tapi tidak ada visualisasi (angka polos) | budget di Composer | Batas biaya = fitur keamanan utama, harus terlihat sekilas |
| U9 | Timeline tidak ada penanda visual per-ubah-status (turn selesai, dihentikan, gagal) selain teks | Timeline.tsx | Pemindaian visual lambat pada sesi panjang |
| U10 | Aksesibilitas: fokus ring ada (box-shadow), tapi tabel/tab-index shortcut overlay & rail belum di-audit; contrast ok | global.css | Perlu pass fokus khusus |

## 2. Konsep desain: "Calm Supervision Console"

Satu kalimat: **operator melihat apa yang sedang dilakukan agent, dapat
mengintervensi dalam ≤1 detik, dan tidak pernah kehilangan konteks bukti.**

Tiga prinsip:

1. **Thread is the product.** Kolom tengah = satu percakapan + langkah tool
   collapsible + approval card. Sisanya menutup/menyusut.
2. **Status is alive.** Satu baris status di atas composer: fase + durasi +
   token + biaya + tombol berhenti. Update per event, bukan per menit.
3. **Danger is explicit.** Semua aksi berisiko (engagement start, full_auto,
   approval) tampil sebagai keadaan, bukan pilihan tersembunyi.

### 2.1 Layout (tetap 3 kolom, tapi proporsional baru)

```
┌──────────┬──────────────────────────────┬─────────────┐
│ Sidebar  │ Thread                       │ Rail        │
│ sesi     │  timeline + tool steps       │ findings +  │
│ + budget │  + approvals                 │ bukti       │
│ ringkas  ├──────────────────────────────┤ (overlay di │
│          │ Status line (fase/durasi/⏎)  │ <1100px)    │
│          │ Composer (⌘K hint, mode chip)│             │
└──────────┴──────────────────────────────┴─────────────┘
```

- Sidebar menyusut ke ikon+judul (64px) saat `sidebarOpen=false`; hover memperluas.
- Rail jadi overlay di lebar <1100px (saat ini selalu kolom).
- Semua lebar dari token baru `--shell-*`, tetap bisa dihitung ulang.

### 2.2 Status line (baru, komponen `StatusLine.tsx`)

Format satu baris (mono untuk angka):

```
● Reading target         42s   18.2k tok   $0.31        Esc stop
```

- Fase dari event runtime: `thinking | tool:<name> | steering | waiting-approval |
  stopping`. Warna titik: accent (jalan), warning (menunggu approval, berkedip
  pelan 2s), muted (idle → baris hilang).
- Sumber data: RuntimeEvent yang SUDAH ada (started/delta/finished/error) +
  event baru `tool_started/tool_finished` (lihat §4 backend).
- Elapsed pakai satu interval 1 s yang hidup saat turn aktif (sekarang hanya
  update saat render).

### 2.3 Langkah tool di timeline (baru, `ToolStep.tsx`)

Setiap pemanggilan tool = baris collapsible:

```
▸ http_request  GET https://target/api/user   200 · 1.2s
```

- Dibuka: argumen (mono, truncated) + hasil ringkas + link ke capture di Rail.
- Baris berjalan: spinner 12px + nama tool.
- Ini menjawab U3 tanpa menampilkan seluruh output mentah (tetap redacted).

### 2.4 Approval card (perbaikan kecil)

- Tambah "apa yang terjadi kalau saya setuju/abaikan" satu kalimat + risk chip.
- Timer kedaluwarsa approval tampil (backend punya expiry).
- Keyboard: `a` approve, `d` deny saat kartu fokus (dicegah saat mengetik).

### 2.5 Composer

- Susunan: `[mode chip] [input textarea] [⏎ send / Esc stop]`.
- Mode chip eksplisit: `ASK` (muted), `FULL AUTO` (tint `--warning-soft`,
  flat, tanpa outline).
- Deteksi URL target: tampilkan chip `↳ engagement on {host}` di atas input +
  ubah tombol jadi `Start engagement`. Tidak pernah start diam-diam (U7).
- Budget: satu baris mini-meter (progress 4px accent→danger) + angka, hanya
  saat budget diset.

### 2.6 Empty state (U6)

"Mulai dari sini" dengan tiga kartu aksi nyata (klik → isi input):

1. Tempel URL target untuk memulai engagement ter-supervisi.
2. Tanyakan sesuatu tentang sesi/temuan sebelumnya.
3. Buka Settings untuk menghubungkan model.

### 2.7 Command palette (U5)

`⌘K / Ctrl+K`: navigasi sesi, toggle rail/sidebar/theme, buka settings,
"stop current turn", "start engagement with URL di clipboard". Implementasi
tanpa dependensi (satu komponen + filter substring), daftar aksi dari satu
array agar mudah dikurasi.

### 2.8 Findings rail (U4)

- Header: filter chip severity (C/H/M/L, dari severity yang sudah ada).
- Tiap item: severity chip warna + judul + status verifikasi (proven/open/
  disproven) + waktu. Klik → expand detail + link capture.
- Urut: proven dulu, lalu severity.

### 2.9 Motion & rasa

- Satu kurva: `--duration: 160ms` untuk semua; panel slide 200ms.
- Spinner: 3-dot pulse (bukan ring berputar) — sama seperti status Codex.
- Tidak ada animasi masuk timeline (tenang); hanya fade 120ms untuk kartu baru.
- `prefers-reduced-motion` mematikan pulse/slide (token `--duration: 0ms`).

### 2.10 Aksesibilitas (U10)

- Semua kontrol ikonik butuh `aria-label` (sudah sebagian besar ada).
- Focus ring 2px `--accent` tetap; tabindex order: composer → status → rail.
- Shortcut overlay jadi modal sungguhan dengan `role="dialog"` + focus trap.
- Kontras: tetap WCAG AA; chip severity diuji ulang tiap tema.

## 3. Design tokens tambahan (tokens.css)

```css
--font-status: var(--font-mono);          /* angka durasi/biaya */
--accent-pulse: 2s;                        /* siklus titik status */
--speed-fast: 120ms; --speed: 160ms; --speed-slow: 200ms;
--toolstep-h: 32px;                        /* baris tool di timeline */
--chip-h: 22px;
--elev-1: 0 1px 2px rgb(0 0 0 / 0.06);     /* hanya untuk overlay/palette */
--overlay: rgb(0 0 0 / 0.32);
```

Dark: `--elev-1: 0 1px 2px rgb(0 0 0 / 0.4)`.

## 4. Kebutuhan backend (kecil, terpisah dari UI)

1. Event `tool_started {call_id, tool, summary}` / `tool_finished {call_id,
   status, ms}` di RuntimeEvent (runtime.rs + commands.rs sudah meneruskan
   event; tambah dua varian). Tanpa ini StatusLine hanya bisa menampilkan fase
   generik — sudah cukup untuk fase 1.
2. Event `budget_update` opsional; sementara Composer tetap poll budget.

## 5. Fase implementasi (urut, tiap fase bisa di-commit)

| Fase | Isi | File baru/ubah | Berdiri sendiri? |
| ---- | --- | -------------- | ---------------- |
| A | StatusLine + fase + elapsed hidup + Esc | StatusLine.tsx, App.tsx, global.css | SELESAI (0f3df8d) |
| B | ToolStep collapsible di Timeline | ToolStep.tsx, Timeline.tsx (+ backend event §4.1) | SELESAI (a81960d) |
| C | Composer: mode chip + engagement chip + budget meter | Composer.tsx | SELESAI (0f3df8d) |
| D | Command palette ⌘K + fokus/aria pass | CommandPalette.tsx, uiStore | SELESAI (a81960d) |
| E | Findings rail: chip + filter + expand | Rail.tsx | SELESAI (a81960d) — filter + sortir; expand detail menunggu field deskripsi di FindingSummary |
| F | Empty state kartu aksi + motion pass + reduced-motion | Timeline.tsx, global.css | SELESAI (0f3df8d) |

Ukuran kasar: A ~1 sesi; B terbesar (backend event + komponen) ~1-2 sesi;
C-F masing-masing <1 sesi. Total ~5-7 sesi kerja.

## 6. Kriteria "sekelas Codex"

1. Dari event terjadi → UI berubah < 200 ms (event-driven untuk fase/status,
   poll hanya fallback).
2. Operator bisa stop dalam 1 klik / 1 tombol dari keadaan mana pun.
3. Setiap tool call terlihat, bisa dibuka, dan redacted.
4. Semua aksi berisiko menuntut keputusan eksplisit di permukaan yang benar.
5. Keyboard: 90% alur operasi harian tanpa mouse (⌘K, ⏎, Esc, a/d).
6. Satu palet, satu kurva durasi, nol border kecuali chip risiko.
