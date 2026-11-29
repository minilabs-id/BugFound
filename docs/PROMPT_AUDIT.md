# Audit prompt sistem (2026-11-29)

## Inventaris

| Lokasi | Prompt | Peran |
| --- | --- | --- |
| `bugfound-core/src/lib.rs` | "You are BugFound, a universal agent core…" | Prompt sistem sesi chat |
| `bugfound-engagement/src/domain.rs` | scope + role addendum | Kontributor domain kernel |
| `bugfound-engagement/src/lib.rs` | prompt agent engagement + daftar tool | Prompt sesi engagement |
| `bugfound-engagement/src/planner.rs` | prompt planner JSON | Perencana V3 (opt-in) |
| `config/bugfound.example.toml` | `system_prompt` contoh | Prompt operator |

## Kritik

1. **Claim kosong.** "a universal agent core", "Be concise, factual, and
   safety-aware" tidak mengubah perilaku. Model tidak menerima definisi
   "universal" maupun ukuran "factual".
2. **Duplikasi scope.** Core, domain, dan engagement masing-masing mengulang
   "stay within scope". Fakta yang sama tiga kali membuat prompt lebih panjang
   tanpa menambah enforcement — boundary tetap di harness/policy.
3. **Prompt yang berbohong.** Prompt engagement menyebut tool "already
   registered" lalu mengakui itu "advisory only". Model tidak perlu tahu claim
   itu; daftar tool cukup.
4. **Instruksi usang.** Prompt planner melarang "approval bypass" padahal mode
   default sekarang `full_auto` + `auto_approve_all`. Kontradiksi ini bisa
   menurunkan kepatuhan format JSON.
5. **Tidak ada kondisi berhenti.** Tidak ada instruksi kapan menghentikan
   penyelidikan; hanya `stall_limit`internal. Untuk mode tanpa batas langkah,
   ini perlu disadari operator.
6. **Campur bahasa.** UI bahasa Indonesia, prompt bahasa Inggris. Tidak salah,
   tapi konsistensi perlu diputuskan, bukan dibiarkan.
7. **Prompt operator pendek tapi duplikat.** Contoh `system_prompt` mengulang
   "Stay within engagement scope" yang sudah disuntikkan runtime.

## Keputusan

- Prompt dipangkas jadi instruksi operasional: scope, tool yang tersedia,
  aksi langsung tanpa persetujuan, bukti lokal, laporan tidak dikirim ke pihak
  ketiga.
- Claim dan duplikasi dihapus. Daftar tool tetap dicantumkan karena
  mengubah pilihan model (walaupun enforcement ada di registry).
- Prompt planner dibersihkan dari instruksi approval yang sudah tidak relevan.
- `system_prompt` contoh dikosongkan; runtime yang menyediakan prompt default.
- Bahasa prompt tetap Inggris (model lebih stabil), UI tetap Indonesia.
- Enforcement tetap berada di `scope`, `policy`, ROE, dan registry — prompt
  hanya advisory. `auto_approve_all` menghapus prompt approval, bukan
  mematikan scope/ROE.

## Risiko yang disadari

Mode default `full_auto` + `auto_approve_all` + tanpa batas langkah/tool
berarti model dapat menjalankan semua tool terdaftar tanpa interupsi. Satu-satunya
pagar yang tersisa adalah `scope.in_scope` / `out_of_scope`, ROE, dan
`denied_tools`. Operator wajib mengisi scope sebelum menjalankan engagement dan
menetapkan `max_cost_usd` bila provider tidak unlimited.
