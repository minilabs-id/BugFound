# Audit Total BugFound — 2026-12-10

> **Read-only audit.** Tidak ada kode yang diubah. Baseline: branch
> `feat/desktop-only`, HEAD `60def12`. Metode: 5 auditor paralel per
> subsistem + verifikasi manual temuan berat oleh auditor utama.
> Temuan CONFIRMED = diverifikasi dengan kutipan kode; LIKELY = benar
> secara kode tapi dampak runtime belum terbukti.

---

## 1. Ringkasan eksekutif

Fondasi keamanan dari pass B1–B14 terverifikasi utuh: verifier tetap satu-
satunya jalur promosi di engagement, guard injection tidak bisa dimatikan
auto-approve, scope fail-closed, redaksi satu implementasi. **Risiko baru
bergeser ke tiga lapisan:**

1. **Rahasia ter-commit** — `crates/bugfound-app/bugfound.toml` (commit
   `67982b0`) memuat baris `api_key` yang oleh tool pembaca file di-masking
   sebagai sekret, endpoint personal, dan `auto_approve_all = true` +
   `mode = "full_auto"` sebagai default aplikasi. Bila nilai `api_key` literal,
   wajib rotasi + cabut dari repo (hipotesis kuat, nilai tidak terbaca dari
   audit ini).
2. **Token OOB dapat diprediksi** — collaborator mint token dari
   `now_nanos() ^ counter` melalui xorshift (bukan CSPRNG). Siapa pun yang
   memperkirakan waktu mint dapat menebak token → memalsukan interaksi OOB.
3. **Fail-open diam-diam di lapisan bawah** — beberapa pembacaan flag
   keamanan mengembalikan nilai aman-semu saat store error
   (`stop_requested` → false, `target_changed` → false), dan beberapa
   verifikasi integritas menerima data legacy tanpa digest.

Baseline terverifikasi jalankan: `cargo test --workspace` hijau,
`cargo clippy --workspace --all-targets -D warnings` bersih, frontend
42 vitest hijau.

## 2. Register temuan baru

### KRITIS / TINGGI

| ID | Temuan & bukti | Dampak |
| -- | -------------- | ------ |
| T1 | **Kredensial ter-commit?** `crates/bugfound-app/bugfound.toml:29` `api_key` (termasking), `:30` endpoint personal, `:4` `auto_approve_all = true`, `:12` `mode = "full_auto"`. File di-commit `67982b0`. | Bila literal: kebocoran kredensial + default aplikasi paling longgar. **Tindakan: rotasi, hapus dari git (filter-repo), jadikan template `env:` saja.** |
| T2 | **Token OOB predictable**: `collaborator/main.rs:280-286` xorshift atas `now_nanos() ^ counter*konstanta`; counter mulai 0 per proses (`:226`). | Tebakan waktu mint → token → interaksi OOB palsu → finding proven palsu. Ganti dengan CSPRNG (getrandom/rand). |
| T3 | **LLM stream menerima EOF tanpa [DONE]**: `llm/lib.rs:524-562` — variabel `finished` tidak diverifikasi setelah loop; stream terputus rapi atau kosong menghasilkan `Ok`. Frame JSON invalid juga di-skip (`:431-434`). | Tool call terpotong diterima sebagai sukses; completion kosong tanpa error. |
| T4 | **LLM non-stream tanpa cap body**: `llm/lib.rs:690` `r.text()`, `:668-669` `r.json()` — jalur streaming sudah dibatasi `read_bounded_body(4096)` (`:847`), non-stream tidak. | Provider/MITM jahat → OOM proses. |
| T5 | **DB engagement bisa berbeda dari DB utama**: `desktop-core/runtime.rs:283` path mentah `config.storage.path` vs `resolve_db_path()` (`lib.rs:59`). Bila parent `.bugfound/` belum ada, store utama jatuh ke LOCALAPPDATA (`config.rs:367-377`), engagement buat DB relatif cwd. | Findings engagement tak terlihat UI; `stop` memeriksa DB yang salah → engagement yatim terus berjalan. |
| T6 | **`Started` tak pernah dipancarkan untuk chat**: hanya engagement (`runtime.rs:223-227`); delta chat pertama `sessionId` kosong (`:140`), `Finished` memakai `newest_session()` = `list_sessions(1)` (`:144`). Sesi kosong baru saat turn pertama jalan bisa merebut id. | Streaming chat pertama tak terlihat; baris Finished salah sesi (`App.tsx` guard). |
| T7 | **State machine revalidasi bisa dibalik**: `store/lib.rs:4198-4203` UPDATE tanpa syarat state awal & tanpa cek baris terpengaruh. `blocked` → `cleared` lolos; finish atas request fiktif tampak sukses. | Invariant safety D7 ditarik setengah: request mempertahankan blocked, finish membalikkannya. |
| T8 | **Capture legacy tanpa digest diterima**: `tool_captures.digest=''` lama tak di-backfill (`store/lib.rs:655-658,912`); `get_capture` verifikasi hanya bila digest non-kosong (`:2094-2099`). `finding_captures` & capture sesi tanpa kolom digest sama sekali (`:2107-2274`). | Tampering capture lama tak terdeteksi. |
| T9 | **Chain investigasi bisa dipotong dari ekor**: `verify_investigation_event_chain` (`store/lib.rs:8485-8568`) tak punya anchor jumlah/head; hapus event terakhir tetap `Ok`. Preimage legacy `hash_version<2` tak mengikat id/engagement/created_at (`:8557-8561`). | Audit log investigasi bisa dipangkas diam-diam. |
| T10 | **POST state-changing tak digerbang ROE read-only**: tools hanya `PUT\|DELETE\|PATCH` sebagai state-change (`tools/lib.rs:1745-1757`); `http_request` selalu risk `network` (`:1724`); `allow_state_change` terutama gerbang planner (`engagement:5413-5417`). | ROE "read-only" tetap mengizinkan POST yang mengubah state. |
| T11 | **Matcher path tak mendekode percent-encoding**: `policy/lib.rs:144-160`, `tools/lib.rs:855-868` hanya lowercase + `.`/`..`. | `/ %61dmin/...` lolos dari rule `/admin/*` di matcher, origin bisa menormalisasikannya sebagai path terlarang. |
| T12 | **Header & cookie eksplisit dikirim ulang tiap hop redirect**: header dibangun ulang & diterapkan penuh tiap iterasi (`tools/lib.rs:1898-1943`), loop `:2139-2143`; cookie jar host-matched, cookie eksplisit model tidak dibatasi host asal. | Kredensial bocor ke hop lintas-host; redirect terbuka jadi kanal eksfiltrasi. |
| T13 | **Proxy MITM DACL gagal = lanjut**: `proxy/main.rs:411-423` status `Unavailable` & gagal baca SID hanya WARNING lalu load; sama di `create_ca_dir` (`:320-324`) & `write_secret` (`:450-454`). Hanya `Weak` hard-error. | Klaim "explicit DACL" soft-fallback; CA key bergantung cek lokasi per-user saja. |
| T14 | **CI release tanpa gerbang test**: `release.yml:6-8` trigger tag independen dari `ci.yml`; `tauri-apps/tauri-action@v0` floating tanpa pin SHA (`:68`). | Tag bisa mem-package kode merah; supply-chain action tak terpin. |
| T15 | **Otoritas promosi konvensi, bukan enkapsulasi**: `store/lib.rs:2469-2484` `set_finding_validation` publik men-stamp validated; `bind_finding_oob_token` publik (`:2196-2202`). Verifier satu-satunya jalur *di engagement*, bukan satu-satunya kemampuan teknis workspace. | Crate lain bisa mempromosikan tanpa Verifier; perlu token capability atau feature-gate. |
| T16 | **Fail-open flag keamanan di core**: `stop_requested()` error→false (`core/lib.rs:1122`); `target_changed()` error→false (`:1548`). | Store error sesaat = stop diabaikan / re-approval target-change hilang. |

### SEDANG

| ID | Temuan & bukti |
| -- | -------------- |
| S1 | Event `status` tak punya permukaan UI: warning loopback (`runtime.rs:201-203`) & notifikasi finding (`:240-249`) hilang; `describeEvent` (`runtimeEvents.ts:66`) kode mati, sama `sessionsList` (`ipc.ts:35`). |
| S2 | Snapshot otorisasi: `INSERT OR IGNORE` UUID baru + unique `(engagement_id, content_hash)` (`store/lib.rs:732-738,4111-4131`) — versi baru konten sama diabaikan tapi `Ok(())`; baca `ORDER BY version DESC LIMIT 1` tanpa tie-breaker `observed_at` (`:4213-4216`) → pilihan tak deterministik. |
| S3 | `verify_evidence` hanya baca tabel `evidence`, bukan `tool_captures`/`finding_captures` (`store/lib.rs:3660-3733`); digest evidence konkatenasi tanpa separator/panjang (`:511-522`) → batas field bisa digeser. |
| S4 | Anchor event sesi hilang tetap `Ok(true)` (`store/lib.rs:1731-1736`). |
| S5 | Proxy: ACK sekali per tunnel (`main.rs:954` `ack_done: true`) menyimpang dari kontrak per-request; budget terhitung ganda CONNECT+inner (`:465,:945`); body chunked tak ditangani & header dibuang saat forward (`:765`) → body korup; cap body tak ditegakkan selama baca (`:536-542`); CA cert ditulis sebelum key (`:288-289`) tak atomik. |
| S6 | Confidence verifier terbalik: counterevidence kosong→Reasonable, terisi→Confirmed (`verification.rs:291`), argumen diisi `result.detail` yang hampir selalu non-kosong (`engagement:4593`). |
| S7 | Baris ROE Unknown/Noise (<3 token, `roe_classifier.rs:221`) tak pernah abortable — larangan di luar kosakata lolos diam-diam (`:314`). |
| S8 | `report_read` terima path absolut DB di mana saja tanpa allowlist direktori (hanya cek hash) (`commands.rs:331`); Rail menelan error integritas jadi "No report" (`Rail.tsx:84`). |
| S9 | `goal_lock_violation()`: `unwrap_or(true)` fail-closed (bagus) tapi menelan semua error sebagai violation permanen tanpa beda transient vs drift (`core/lib.rs:1196`). |
| S10 | Payload inbox rusak → `unwrap_or(Value::Null)` → teks `"null"` disuntikkan jadi pesan user (`core/lib.rs:871`). |
| S11 | `config save()` atas TOML rusak diam-diam overwrite (`unwrap_or ours`) + tulis non-atomik (`config.rs:404,412`), kontras load fail-loud. |
| S12 | Poll busy race: poll 1.5s bisa baca `busy=true` di jendela antara emit Finished dan `set_busy(false)` (`runtime.rs:148`, `App.tsx:254`) → busy UI hidup sesaat. |

### RENDAH

| ID | Temuan & bukti |
| -- | -------------- |
| R1 | `reload_history` parse korup → `.ok()` jadi `None`, tool-result yatim tanpa peringatan (`step.rs:48`). |
| R2 | PSL cookie hanya 15 entri hardcoded (`tools/lib.rs:1546`) — github.io dkk bisa disalahgunakan tenant jahat. |
| R3 | Handoff: error hitung child & parse depth ditelan `unwrap_or(0)` — batas delegasi bisa terlewati saat DB error (`handoff.rs:126`). |
| R4 | Target planner dari task/asset tanpa validasi `scope_in` (`investigation.rs:298`) — bergantung gerbang hilir. |
| R5 | `confined_workspace` fallback lexikal tak selesaikan symlink komponen tengah (`runtime.rs:454`). |
| R6 | Cabang busy→stop di `submit()` tampak mati vs Enter=steer (`App.tsx:422` vs `Composer.tsx:72`). |

## 3. Alur normal (versi kode sekarang)

**Chat goal**: `prepare_session` → goal-lock v2 (digest goal+scope) → claim
lease 120s → transisi running → run_loop per step (budget seed, stall check,
inbox drain ≤64, stop flag durabel, LLM di balik heartbeat 40s, guard chain
terpadu per tool-call: schema → scope-kosong deny → goal-lock → policy →
reapproval injection/target → duplicate/cooldown/budget → eksekusi → envelope
`<untrusted_tool_output>`). Ask/reapproval park atomik
(`park_with_approval`), resume menjalankan ulang guard chain.

**Engagement**: brief di-fetch dengan DNS pinning → scope ter-typed di-
intersect → planner memilih teknik dari katalog (precondition dievaluasi) →
tool jalan di balik scope gate → kandidat finding lewat `Verifier.decide`
(satu-satunya konstruksi `Verdict::Proven`) → capture otoritatif diikat via
`get_capture` → report memakai `finding.id`.

**Bukti**: write event dalam `BEGIN IMMEDIATE` (hash chain tak bercabang),
capture digest sha256 di binding, vocabulary terminal terkanonik.

## 4. Yang terverifikasi tetap benar (jangan regresi)

- Tidak ada jalur engagement mempromosikan ke `validated` tanpa Verifier.
- Guard injection hidup di semua mode termasuk `auto_approve_all`.
- Deny membatalkan tail batch; approve menghapus flag hanya setelah claim.
- Lease dicuri hanya bila kedaluwarsa ter-parse; heartbeat abort saat hilang.
- Redaksi fallback tidak pernah mengembalikan data mentah (D1 tetap utuh).
- Frontend: tanpa innerHTML, link inert, stream terikat sesi (kecuali T6).

## 5. Urutan perbaikan disarankan (tanpa implementasi)

1. **T1** — rotasi kredensial, cabut `bugfound.toml` dari git, default config
   aman (`ask`, `auto_approve_all=false`), tambahkan secret-scan di CI.
2. **T2, T3, T4** — CSPRNG token; stream wajib `[DONE]`/finish_reason;
   cap body non-stream.
3. **T5, T6** — satu resolver `db_path` untuk semua store; emit `Started`
   untuk chat & bawa session_id di delta pertama.
4. **T7, T9, S2, S4** — syarat state awal + cek baris di finish revalidasi;
   anchor count/head untuk chain investigasi; tie-breaker snapshot.
5. **T10, T11, T12** — POST masuk risk state-change saat ROE read-only;
   percent-decode di matcher (atau tolak encoded unreserved); rebuild
   header per-hop hanya header non-sensitif lintas host.
6. **T13, S5** — proxy fail-closed selain Weak; ACK per-request; satu slot
   budget per tunnel; chunked handled / tolak eksplisit.
7. **T14** — pin action SHA; `needs` ke CI sukses sebelum release packaging.
8. Batch sedang S1–S12 + rendah R1–R6.

## 6. Batasan

Audit statis; tidak ada binary dijalankan selain test/clippy workspace.
Nilai `api_key` T1 tidak terbaca dari tool audit (termasking) — verifikasi
manual wajib. Severity T6 bergantung timing sesi dibuat; dinyatakan HIGH
atas bukti urutan kode.
