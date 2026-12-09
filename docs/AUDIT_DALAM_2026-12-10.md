# Audit Dalam BugFound — 2026-12-10 (putaran 2)

> Read-only audit lanjutan di atas `docs/AUDIT_TOTAL_2026-12-10.md`.
> Baseline: `feat/desktop-only` setelah 7 wave perbaikan + UX pass.
> Metode: 3 auditor paralel (alur approval, keamanan runtime Tauri,
> integritas data) + verifikasi manual klaim terberat.

## 1. Ringkasan

Postur fondasi tetap kuat (tidak ada Critical baru yang terkonfirmasi di
runtime Tauri: capabilities minimal, CSP produksi ketat, tanpa plugin
shell/fs/http). Temuan terberat justru **regresi dari perbaikan terakhir**
dan lubang semantik pada alur approval:

1. **Anchor chain investigasi tidak pernah dibaca verifikasi** — tulis
   dijaga, baca tidak. Truncasi ekor lolos.
2. **Approval ID hilang di antrean worker** — keputusan bisa mengenai
   approval park berikutnya, bukan kartu yang diklik.
3. **Sesi `waiting_approval` dengan approval kedaluwarsa buntu permanen.**
4. **Backfill `open()` "menyembuhkan" tamper** — anchor/digest yang hilang
   dibuat ulang dari data yang mungkin sudah dipalsukan, tanpa verifikasi.

Semua butir di §2 sudah diperbaiki pada commit yang sama dengan laporan
ini kecuali batas model ancaman (§3) yang dinyatakan eksplisit.

## 2. Register perbaikan

| ID | Temuan | Perbaikan |
| -- | ------ | --------- |
| D1 | `verify_investigation_event_chain` tidak membaca `investigation_chain_anchor` (append menulisnya, verifikasi tidak) — truncasi ekor tak terdeteksi. | Verifikasi membaca anchor dan mencocokkan head+count; anchor hilang dengan event tersisa = gagal. |
| D2 | `RuntimeCommand::Approval` membuang `approval_id`; worker memanggil `resume_session` yang mengambil pending terbaru — keputusan basi bisa mengenai park berikutnya. IPC juga memperlakukan id sebagai opsional. | `approval_id` wajib di IPC, dibawa sampai worker; core `resume_session_for_approval` memvalidasi id pending == expected, selain itu keputusan dibuang dengan error. |
| D3 | Kartu approval yang gagal resume hilang permanen dari UI (`decidedRef` tak pernah dibersihkan saat error terminal; poll hanya membersihkan bila backend membuang). | Event error terminal dengan `deciding` aktif: hapus dari `decidedRef` + refetch — kartu muncul lagi. |
| D4 | Fokus otomatis ke tombol Approve mencuri dari operator yang mengetik; juga bisa fokus ke kartu sesi lain (query DOM pertama). | Fokus hanya bila target bukan input/textarea/select/contentEditable dan tidak ada dialog terbuka. |
| D5 | Sesi `waiting_approval` dengan approval expired tidak punya jalur keluar. | `expire_stale_approvals` memindahkan sesi terkait tanpa pending live ke `interrupted` (jalur resume snapshot yang sudah ada). |
| D6 | `audit_events` menerima `limit` tak terbatas dari webview (muat seluruh tabel). | Clamp 1..=500 di layer commands. |
| D7 | `startup_warnings` (path absolut + error OS mentah) lolos ke webview tanpa redaksi. | Dire-daksi saat snapshot dibangun. |
| D8 | `engagement_start` menerima URL arbitrer di IPC (validasi hanya di engine). | Diterima sebagai defense-in-depth: engine memvalidasi scheme+DNS pin+scope; tidak ada perubahan perilaku. Dicatat, bukan lubang langsung. |

## 3. Batas model ancaman (penting, jujur)

Hash-chain events/investigation, anchor, dan digest capture semuanya
tinggal **di dalam file SQLite yang sama** tanpa kunci eksternal (HMAC/
signing key/anchor di luar DB). Akibatnya, penyerang dengan akses tulis
SQL penuh masih bisa: menulis ulang suffix chain + memperbarui anchor
dalam DB yang sama, atau memalsukan chain dari genesis. Mekanisme ini
adalah **deteksi inkonsistensi internal** (edit baris tengah tunggal,
hapus baris, truncasi tanpa menyentuh anchor), bukan bukti keaslian
terhadap penyerang berakses tulis DB.

Backfill saat `open()` (anchor dari tail, digest dari bytes tersimpan)
juga berarti: DB yang sudah ditamper sebelum backfill pertama akan
"disahkan" — backfill adalah migrasi satu kali yang jujur untuk data
legacy, bukan gerbang keaslian. Menutup ini butuh jangkar eksternal
(mis. head hash berkala ke file terpisah dengan ACL berbeda, atau
HMAC dengan kunci di luar DB) — di luar cakupan putaran ini, tercatat
sebagai pekerjaan lanjutan.

Jalur legacy v1 (`hash_version<2`) menerima preimage lama yang tidak
mengikat id/engagement/created_at; downgrade baris v2→v1 dimungkinkan
karena kolom tanpa CHECK. Perbaikan penuh butuh migrasi rehash v1→v2
dengan verifikasi bertahap — tercatat sebagai lanjutan, bukan diubah
diam-diam di putaran ini.

## 4. Yang terverifikasi tetap benar

- Capabilities Tauri minimal; tidak ada shell/fs/http/opener plugin.
- CSP produksi: `default-src 'self'`, script-src dengan hash ketat,
  font-src 'self' (Bootstrap Icons lokal lolos), tanpa unsafe-inline
  untuk script.
- Redaksi sistematis di projection/commands (kecuali D7 yang kini
  ditutup); `argsRedacted` approval melewati redact sisi-Rust.
- `confined_workspace` mengkanonikalisasi kedua sisi (R5 sudah
  memperbaiki prefiks simlink; IPC menerima cwd dari webview tetapi
  selalu terkurung ke workspace terkonfigurasi).
- Guard chain dijalankan ulang saat resume; string keputusan selain
  "approve" jatuh ke deny (fail-closed).
- `resolve_approval` single-use dalam transaksi IMMEDIATE; expiry
  diparsing, bukan dibandingkan leksikal.

## 5. Batasan

Audit statis + test suite yang ada dijalankan. Model ancaman §3 berarti
klaim "integritas" di produk harus dibaca sebagai tamper-detection
internal, bukan non-repudiation. Nilai `api_key` T1 dari audit total
tetap tidak terbaca dari tool audit — rotasi manual tetap wajib bila
bersifat literal.
