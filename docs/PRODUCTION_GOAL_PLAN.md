# Plan: AI agent dengan harness bug bounty siap produksi

> Disusun 2026-12-11 dari audit langsung pada HEAD `ea30323`.
> Baseline terverifikasi di mesin ini: `cargo test --workspace` hijau,
> `cargo clippy --workspace --all-targets -D warnings` bersih, `cargo fmt --check`
> dan `cargo deny check` exit 0, Vitest 17/17, `tsc --noEmit` + `vite build`
> hijau, hash CSP cocok. Semua temuan berat audit 2026-12-10 (T1-T16) sudah
> ditutup di kode dengan test regresi; sisa risiko bergeser ke operasi rilis.

## 1. Definisi "siap produksi" untuk produk ini

Produk: agent AI otonom-supervisi yang menjalankan alur bug bounty profesional
(ingest brief program -> klasifikasi ROE -> perencanaan target -> eksekusi tool
di balik scope gate -> verifikasi finding -> laporan lokal).

**Produksi = distribusi eksternal ke operator berlisensi**, dengan arti:
- Artefak rilis ditandatangani dan diverifikasi checksum-nya.
- Tidak ada exception GA terbuka yang menyangkut keamanan pengguna.
- Metrik efektivitas dan biaya terukur pada run live, bukan asumsi.
- Migrasi data produksi sudah di-drill pada salinan.

GA saat ini hanya sah untuk **penggunaan internal supervised** (lihat
`docs/V3_STATUS.md §6a`), karena itu belum memenuhi definisi di atas.

## 1a. Status eksekusi 2026-12-11 (sesi lanjutan)

Ditemukan dan diperbaiki lewat run live + fixture deterministik:

1. **Target seed ber-port** (`bugfound-engagement`): planner tidak menyemai URL
   konkret dari scope, sehingga agent mem-probe `http://127.0.0.1` (port 80)
   dan tidak pernah mencapai listener di `:8098`. Sekarang `seeded_target_urls`
   menurunkan URL dari entri scope berskema/berport (dan `program_url` bila
   in-scope), menyimpannya sebagai asset engagement, dan menyertakannya di
   prompt tugas. Entri host telanjang tetap tidak ditebak skemanya.
2. **Target-drift di FullAuto** (`bugfound-engagement`): tiap URL baru dalam
   scope memarkir playbook untuk re-approval sehingga run unattended macet
   setelah satu request. Engagement FullAuto kini memakai opt-in sempit
   `auto_approve_target_change`; scope gate per panggilan dan re-approval
   karena injection tetap aktif. Mode Ask tidak berubah.
3. **Laporan selalu 0 finding** (`bugfound-store`): `verified_findings(id)`
   memakai `list_findings(id)` langsung, padahal finding tersimpan pada sesi
   runner (`engagement_id=<id>` di goal). Kini memakai
   `list_findings_for_engagement` (dengan fallback legacy). Tanpa ini, finding
   yang sudah `proven` tidak pernah masuk Markdown report.
4. **Advisory `validate_finding` tak bisa terpenuhi** (`bugfound-tools`):
   output `http_request` kini menyertakan `capture_ref` opaque
   (`bugfound-capture-<sha256>`) tanpa membocorkan canary, sehingga preflight
   `ready=true` dapat dicapai; verifikasi tetap memakai capture otoritatif.
5. **Resiliensi rate limit LLM** (`bugfound-llm`): HTTP 429 kini di-retry
   hingga 6 percobaan dengan backoff detik (2/4/8/10/10s, Retry-After dihormati
   s.d. 15s), bukan 3 percobaan 500ms/1s. Body JSON sukses di jalur streaming
   juga dibatasi (T4).

Bukti: harness deterministik baru (`eval/fixtures/mock-llm` + `eval/fixtures/
multitenant-lab`) menggerakkan loop penuh dari scope gate -> capture ->
verifier -> report: hasil `1 verified findings (0 candidates excluded)`,
`F-001` masuk laporan, artefak `evidence/*.bin` tertulis, `validate_finding
ready=true`. Gate penuh: `scripts/prod-gate.cmd` -> ALL GREEN.

## 1b. Status eksekusi lanjutan 2026-12-11 (audit arsitektur/harness/otonomi)

Temuan F1-F7 `docs/AUDIT_ARSITEKTUR_HARNESS_OTONOMI_2026-12-11.md` ditutup:

1. **F1 Ask mode** - `engage` fail-fast dengan pesan jelas (bukan stall diam); UI
   menawarkan dialog switch ke Full auto sebelum engagement dimulai.
2. **F2 budget default** - config baru dibatasi (`max_steps=40`,
   `max_tool_calls=200`, `max_network_calls=150`, `requests_per_minute=60`,
   `max_estimated_tokens=300000`); `0` tetap berarti unlimited bila operator
   mengosongkan field; Policy & Budgets menampilkan peringatan bila Full auto
   aktif dengan field unlimited.
3. **F3 stale recovery** - startup `settle_on_boot` + `reconcile_stale_engagements`
   menandai sesi/engagement basi `interrupted` dan task `needs-review`; tidak ada
   replay tool berdampak samping tanpa keputusan operator.
4. **F4 oracle** - `state_delta_probe` menyimpan capture before/action/after untuk
   tool allowlist; verifier mempromosikan hanya bila marker distinct, semua 2xx,
   body berubah setelah scrub, paired control lulus, dan ROE mengizinkan.
   `timing`/`browser_deferred` tetap open proof gap (didokumentasikan).
5. **F5 evaluasi** - `eval/results/multitenant-lab/` berisi manifest ground truth,
   finding map, report, replay gabungan, log, dan `score.json` (`recall=1.0`,
   `precision=1.0`, `tokens_per_finding=26`; FPR/reproducibility jujur
   `not_measured`). Scorer: `type` manifest dan `title` finding replay ikut
   matching; reproducibility dikelompokkan per `engagement_id`; exporter tidak
   lagi mengarang `run_start` per sub-session. `scripts/prod-gate.cmd` kini 10
   gate (termasuk self-test eval, `py_compile`, dan skor fixture ketat).
6. **F6 step cap** - `min(max_steps, profile.max_steps)` memetakan base 0 ke cap
   peran, plus test regresi.
7. **F7 drift** - dokumentasi V3_STATUS/evaluation/architecture/plan disinkronkan
   ke entry point desktop-only; drift pin toolchain `ci.yml` 1.95.0 vs
   `rust-toolchain.toml` 1.90.0 masih dilaporkan (permukaan evaluasi, tidak diubah).

Sisa GA eksternal tidak berubah: signing + clean-VM (GA-E1), OOB nyata (GA-E3),
tarif + 10 run live (GA-E4/E7), drill migrasi DB (GA-E8).

## 2. Kondisi fakta (gap) per area

| Area | Status | Bukti |
| --- | --- | --- |
| Invariant keamanan inti (verifier tunggal, scope fail-closed, guard injection, fail-closed store error) | Selesai | audit T7/T16, runner_integration 81/81 |
| Integritas bukti (hash chain + anchor, digest capture, revalidasi) | Selesai | audit T8/T9 |
| Trust boundary eksternal (SSRF/redirect, proxy DACL, OOB CSPRNG, LLM stream) | Selesai | audit T2/T3/T11/T12/T13 |
| Kredensial & default config | Selesai | `bugfound.toml` ask + termasking |
| Signing installer + clean-VM smoke (GA-E1) | Terbuka | unsigned draft release |
| Uji OOB dengan collaborator nyata (GA-E3) | Terbuka | hanya loopback |
| Biaya provider & 10 run live (GA-E4/E7) | Terbuka | rate 0 |
| Drill migrasi DB produksi (GA-E8) | Terbuka | hanya test otomatis |
| 8 advisory RUSTSEC diterima (GA-E5) | Diterima risiko | deny.toml |
| Drift dokumentasi/CI | Sebagian | toolchain ci.yml 1.95.0 vs rust-toolchain 1.90.0 masih terbuka; RUNBOOK kini mencatat prune = retensi startup, tetapi bagian CLI lama perlu dibaca sebagai historis pasca-ADR-010 |

## 3. Workstream

### W1 - Higiene repo & drift (lokal)

> Status 2026-12-11: RUNBOOK dikoreksi (prune = retensi startup, bukan
> subcommand). Drift toolchain ci.yml dilaporkan, tidak diubah (ci.yml =
> permukaan evaluasi). `target/` berisi binary CLI lama dari build sebelumnya;
> target/ tidak di-track git dan bisa dihapus kapan saja.
1. Samakan pin toolchain CI dengan `rust-toolchain.toml` (keputusan pemilik repo
   karena `ci.yml` dinilai sebagai permukaan evaluasi).
2. Perbarui `docs/RUNBOOK.md`: hapus `prune` atau tambahkan subcommand-nya.
3. Bersihkan artefak lama yang menyesatkan (`target/debug/bugfound.exe` dari crate CLI yang dihapus).
4. Gate: `docs` konsisten dengan CLI yang dibangun (`bugfound-app`).

### W2 - Gate kualitas otomatis (lokal)

> Status 2026-12-11: SELESAI. `scripts/prod-gate.cmd` menjalankan kedelapan
> gate; hasil terakhir: ALL GREEN (termasuk 44/44 self-test eval harness).
1. `cargo fmt --check`, `clippy -D warnings`, `test --workspace`, `deny check`.
2. Frontend: `tsc --noEmit`, `check-classes.mjs`, `vitest run`, `vite build`.
3. Eval harness self-test: `score.py --self-test`, `agent_eval.py --self-test`,
   `py_compile` semua skrip eval.
4. Gate: semua hijau dalam satu perintah skrip (`scripts/prod-gate.cmd`).

### W3 - Bukti live berbiaya terukur (GA-E4/E7)

> Status 2026-12-11: 4 run live selesai dengan provider gratis (3 model
> berbeda; exit 0, laporan tertulis, kunci tidak bocor). Rate limit 20 RPM
> teramati dan retry 429 sudah diperkuat. Butuh tarif nyata + 10 run penuh
> untuk menutup GA-E4/E7.
1. Set `cost_per_1k_input/output` dari tarif provider nyata + `max_cost_usd`.
2. Jalankan harness live (`eval/live`, bukan lagi `live_readiness.py`) 10 run
   dengan target loopback fixture.
3. Ukur M1 (relevansi plan), M7 (akurasi finding), M8 (nol forged finding), token/cost.
4. Gate: 10/10 selesai, biaya tercatat, M7/M8 memenuhi threshold, tanpa exception.

### W4 - OOB collaborator nyata (GA-E3)
1. Jalankan `bugfound-collaborator` + delegasi DNS publik di domain uji terkontrol.
2. Alur: mint token -> hit OOB -> verifikasi finding terikat token.
3. Gate: finding dengan OOB hit nyata dipromosikan hanya bila token cocok.

### W5 - Drill data produksi (GA-E8)
1. Salin DB produksi -> backup.
2. Jalankan migrasi v4->v5 + `relock_session` + verifikasi rantai pada salinan.
3. Gate: migrasi sukses, `verify-log` bersih, data tidak hilang.

### W6 - Rilis ditandatangani (GA-E1)
1. Konfigurasi code signing (mis. Azure Trusted Signing) + notarization macOS bila
   target macOS.
2. Build installer dari tag, verifikasi checksum, smoke di clean VM dengan provider nyata:
   app_ready, chat, steer, stop, approval card, engagement start, report read, OOB.
3. Gate: installer terpasang di VM bersih tanpa SmartScreen-block yang tidak bisa dilewati,
   tidak ada panic/secret leak.

### W7 - Sign-off
1. Semua gate W1-W6 hijau.
2. `docs/V3_STATUS.md` §6a diperbarui: exception ditutup atau diterima ulang dengan alasan.
3. Tag rilis stabil + catatan rilis.

## 4. Urutan kritis

W1 -> W2 (gate) -> W3 (butuh rate) -> W4 -> W5 -> W6 -> W7.
W1/W2 bisa dikerjakan sekarang tanpa kredensial eksternal.

## 5. Kriteria selesai (DoD)

- [ ] Semua gate W1-W6 hijau dengan bukti perintah tersimpan.
- [ ] Tidak ada exception GA terbuka yang menyangkut keamanan pengguna.
- [ ] Installer ditandatangani dan diuji pada VM bersih.
- [ ] Metrik live dan biaya per run tercatat.
- [ ] Drill migrasi DB produksi lulus pada salinan.
- [ ] Sign-off operator & maintainer.
