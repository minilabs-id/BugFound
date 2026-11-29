# Audit permukaan tool (2026-11-29)

## Inventaris
~32 tool bawaan + 6 alias + 0–4 adapter auto-detect + hingga 9 adapter perintah
dari config + `recon_pipeline` (≈39–50 nama tergantung konfigurasi).

Selengkapnya: `fs_read`, `fs_write`, `shell_exec`, `http_request`, `dns_lookup`,
`save_finding`, `validate_finding`, `record_asset`, `save_artifact`, `echo`,
`validate_poc`, `http_fuzz`, `http_probe`, `payload_forge`, `jwt_decode`,
`hash_util`, `knowledge_lookup`, `decode`, `enumerate_insertion_points`,
`http_diff`, `sequencer`, `collaborator`, `active_scan`, `report_writer`,
`task_put`, `clue_put`, `subdomain_enum`, `port_scan`, `content_discovery`,
`vuln_scan`, `browser`, `session_finish`, alias `read_file`/`read`/`write_file`/
`write`/`dns`/`dns_resolve`, adapter `nmap`/`naabu`/`nuclei`/`playwright`/
`chrome`/`chrome_mcp`/`ffuf`/`katana`/`agent-browser`/`subfinder`/`dnsx`.

## Temuan utama

| # | Masalah | Dampak |
| --- | --- | --- |
| T1 | Alias ganda (`fs_read`/`read_file`/`read`, dll) dan canonical `fs_write`/`dns_lookup` ditimpa wrapper alias | Model menebak nama yang tidak terdaftar |
| T2 | Daftar tool di goal prompt engagement di-hardcode | Peran Report/Verification diberi tool yang tidak mereka punya; penalaran `unknown_tool` berulang |
| T3 | `collaborator start/fetch`, `fetch`, `http`, `request`, `poc` disebut di teks tapi bukan tool terdaftar | Model memanggil tool tidak ada |
| T4 | `unknown_tool` hanya menampilkan 32 nama dari ~50 | Tool valid tidak pernah disebut ke model |
| T5 | `recon_pipeline` menyimpan snapshot registry sebelum tool lain didaftarkan | Step pipeline gagal `unknown pipeline step` |
| T6 | Risk label tidak konsisten (`nmap`/`ffuf`/`katana` = network, wrapper = intrusive; nuclei sebaliknya) | Filter ROE tidak memblokir tool yang seharusnya diblokir |
| T7 | `external_tools.enabled` tidak menggating adapter yang dikonfigurasi | Browser/nmap hidup walau flag false |
| T8 | Scope placeholder memasukkan `action`, `selector`, `script`, `key`, `value`, `text` | Aksi browser dianggap target → denied; atau sebaliknya lolos tanpa scope check |
| T9 | `memory_recall` dideklarasikan tapi tidak pernah diregistrasi | Model memanggil tool yang tidak ada |
| T10 | `role_result` hanya ada di child verification | Tidak tersedia di sesi utama |
| T11 | Deny ROE substring vs deny policy exact | Satu kata kunci menghapus banyak tool di satu jalur, tidak di jalur lain |
| T12 | `fs_write`/`save_artifact` bisa menimpa file workspace termasuk config | Risiko `write`, tidak terkena gate network-write |

## Keputusan saat ini
Operator secara eksplisit meminta mode `full_auto`, `auto_approve_all`, dan tanpa
batas langkah/tool. Karena itu T6/T7/T12 **sengaja tidak diperketat** pada rilis
ini — risikonya tercatat di sini, bukan disembunyikan.

## Perbaikan yang diterapkan
- Batas nama pada hint `unknown_tool` dinaikkan agar seluruh tool terdaftar
  disebutkan ke model.

## Rekomendasi tertunda
- Hasilkan daftar tool prompt dari `registry.specs()` **setelah** filter ROE dan
  role; hapus daftar statis di `engagement/src/lib.rs`.
- Satukan nama kanonik, sembunyikan alias dari spec yang dikirim ke provider.
- Daftarkan `recon_pipeline` paling akhir atau pakai registry live.
- Seragamkan risk label dan semantik deny (exact vs substring).
- Registrasi `memory_recall` atau hapus deklarasinya.
- Renovasi scope placeholder agar hanya URL/host yang di-scope-check.

Catatan: audit read-only; data sesi tidak diubah.
