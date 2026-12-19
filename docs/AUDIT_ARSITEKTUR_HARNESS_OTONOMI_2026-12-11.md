# Audit arsitektur, harness, dan otonomi (2026-12-11)

Cakupan: kode di working tree HEAD `ea30323` + perubahan sesi ini (belum
di-commit). Metode: pembacaan source (`crates/`, `frontend/`, `docs/`, `eval/`),
bukti run mock/live di `eval/work/`, dan gate otomatis `scripts/prod-gate.cmd`.

## Verdict ringkas

| Sumbu | Nilai | Alasan |
| --- | --- | --- |
| Arsitektur | **Siap untuk supervised single-node** | Pemisahan crate bersih (0 cycle), boundary kernel/domain ditegakkan ADR-001, trust boundary model-output ketat (scope gate per panggilan, verifier baca bytes tersimpan, hash chain, redaksi, goal lock). Batasan single-process/single-worker/SQLite dan tanpa OS sandbox adalah keputusan desain terdokumentasi. |
| Harness | **Cukup untuk web/HTTP bounty, belum terbukti efektif** | Alur lengkap: brief -> ROE -> 9 playbook WSTG -> role-scoped session -> verifier -> report lokal. Terbukti end-to-end hanya dengan provider skrip (1 verified finding). 4 run live dengan provider nyata semuanya 0 finding. Oracle auto-promote hanya `canary_echo`, `differential`, `oob_hit`; tanpa browser engine; tool eksternal (nmap/nuclei/ffuf/subfinder) off by default. Belum ada benchmark berskor (`eval/results` hanya `example-synthetic`). |
| Otonomi | **Belum siap unattended out-of-the-box** | Mode default desktop `ask` membuat engagement gagal/berhenti di tool pertama (kini fail-fast dengan pesan jelas). Budget default desktop tak terbatas (token/biaya/RPM), tidak ada resume engagement setelah restart aplikasi, dan tidak ada approval channel di tengah engagement. |

Kesimpulan: **belum siap produksi eksternal**; cocok untuk **penggunaan internal
terawasi (FullAuto, scope jelas, operator memantau)**. Tiga sumbu di atas bukan
penghalang karena kode rapuh, melainkan karena otonomi penuh dan efektivitas
belum diukur/diuji.

## Status penutupan (sesi lanjutan 2026-12-11)

| Temuan | Status | Bukti implementasi |
| --- | --- | --- |
| F1 Ask mode | **FIXED** | `engage` fail-fast + test; dialog UI menawarkan switch ke Full auto sebelum start (`App.tsx`). Approval mid-engagement tetap tidak didukung (didokumentasikan). |
| F2 budget default | **FIXED** | Default config dibatasi (40 step / 200 tool / 150 network / 60 RPM / 300k token); `0` tetap unlimited eksplisit; peringatan di Policy & Budgets saat Full auto + field unlimited. |
| F3 stale recovery | **FIXED** | `settle_on_boot` + `reconcile_stale_engagements` di startup; sesi/engagement basi jadi `interrupted`, task `needs-review`, warning startup tampil di UI; tanpa replay otomatis. |
| F4 verifier oracle | **PARTIAL (by design)** | `state_delta_probe` + `state_delta_candidate` deterministik dengan marker distinct, 2xx, perubahan state, paired control, ROE; `timing`/`browser_deferred` tetap open proof gap dan didokumentasikan. |
| F5 evaluasi harness | **FIXED (fixture)** | `eval/results/multitenant-lab/` ter-skori `--strict` (recall/precision 1.0, token/finding 26, FPR/reproducibility jujur `not_measured`); scorer matching `type`/`title`, reproducibility per `engagement_id`, exporter dedupe. Benchmark Juice Shop/DVWA tetap pekerjaan lanjutan. |
| F6 step cap per peran | **FIXED** | Base `max_steps=0` kini turun ke `profile.max_steps`; test regresi. |
| F7 drift dokumen | **FIXED (dokumen utama)** | V3_STATUS, evaluation, architecture, plan, eval README disinkronkan; pin toolchain CI tetap dilaporkan terbuka. |

Verdict setelah penutupan: **siap untuk penggunaan internal terawasi dengan
FullAuto + scope jelas**; belum siap distribusi eksternal sampai GA-E1/E3/E4/E7/E8
ditutup.

## Keputusan desain yang diambil

1. **Engagement = Full auto**: approval mid-engagement tidak didukung oleh
   worker desktop saat ini. Daripada memalsukan dukungan, Ask mode ditolak
   fail-fast dan UI menawarkan switch eksplisit; scope gate per panggilan dan
   ROE tetap menjadi pertahanan utama.
2. **Default terbatas, `0` tetap berarti unlimited eksplisit**: config baru
   dibatasi agar Full auto tidak membakar token/request tanpa batas, tetapi
   operator yang sengaja mengosongkan field tetap mendapat perilaku tak terbatas
   dan UI menampilkan peringatan.
3. **Recovery konservatif**: startup hanya menandai pekerjaan basi dan task
   `needs-review`; tidak ada replay tool berdampak samping tanpa keputusan
   operator.
4. **Timing tidak dipaksakan**: `state_delta` cukup deterministik (capture
   before/action/after + marker distinct + paired control + ROE), sedangkan
   `timing` butuh desain sampel/threshold anti-flaky; lebih baik tetap open proof
   gap daripada menghasilkan false positive.
5. **Fixture skor jujur**: `multitenant-lab` memakai mock provider dan satu run;
   karena itu FPR dan reproducibility tetap `not_measured`, bukan angka karangan.
   Ground-truth memakai `finding-map.json` agar heading laporan terhubung ke
   finding id replay tanpa melemahkan aturan verdict eksplisit.

## Temuan terprioritas

### F1 (HIGH, otonomi) - Engagement di mode Ask tidak bisa berjalan
- Bukti: default `AgentCfg::mode = "ask"` (`config.rs:261`). Pada Ask mode,
  hanya tool `safe`/`read` yang auto-approved; tool jaringan (`http_probe`,
  `http_request`) dan `network-write` butuh approval (`auto_approvable_tools`,
  `engagement/src/lib.rs:4237-4265`). Saat approval dibutuhkan, runner
  mem-park sesi lalu `return Ok(waiting msg)` (`core/src/lib.rs:3125-3177`);
  loop engagement menganggap task selesai dan menandai playbook
  `needs-review` (`engagement/src/lib.rs:2325-2404`). Di desktop, seluruh
  engagement berjalan di satu worker thread yang memblokir antrean perintah,
  sehingga `RuntimeCommand::Approval` baru diproses setelah engagement
  selesai; approval watcher juga tidak dipasang pada `EngagementStart`
  (`desktop-core/src/runtime.rs:266-381`, `172/210/240`).
- Dampak: engagement default menghasilkan 0 finding tanpa error yang jelas.
- Tindakan (FIXED sesi ini): `engage_async` kini fail-fast dengan pesan
  "engagement requires agent mode 'full_auto' (or auto_approve_all=true)..."
  sebelum membuat workspace/DB (`engagement/src/lib.rs`), plus test
  `ask_mode_engagement_fails_fast_instead_of_stalling`.
- Sisa: UI belum menawarkan switch cepat ke FullAuto saat start engagement;
  approval mid-engagement tetap tidak didukung (by design saat ini).

### F2 (MEDIUM, otonomi) - Budget default desktop tak terbatas
- Bukti: `AgentCfg::default()` memakai 0 untuk `max_steps`, `max_tool_calls`,
  `max_network_calls`, `requests_per_minute`, `max_estimated_tokens`
  (`config.rs:256-281`); `effective_budgets()` memetakan 0 -> `usize::MAX`
  untuk max_steps (`config.rs:448-458`); `max_cost_usd` default 0.0 dan
  "zero ceiling is unlimited" (`core/src/lib.rs:3367`).
- Dampak: dalam FullAuto, satu engagement dibatasi hanya oleh step cap per
  peran (12-24), `stall_limit=6`, dan `max_rounds` (default 1, maks 10).
  Biaya token, jumlah tool call, dan RPM tool tak terbatas bila operator tidak
  mengisi konfigurasi.
- Rekomendasi: set default aman untuk mode FullAuto (mis. `max_estimated_tokens`,
  `max_cost_usd`, `requests_per_minute`), atau tampilkan peringatan keras di UI
  sebelum FullAuto dimulai tanpa ceiling.

### F3 (MEDIUM, otonomi) - Tidak ada pemulihan engagement setelah restart/crash
- Bukti: `RuntimeCommand::EngagementStart` menjalankan `engage_...` secara
  sinkron (`runtime.rs:362`). Pause/resume hanya membalik state durable dan
  membangunkan `wait_while_paused` di proses yang sama
  (`engagement/src/lib.rs:839-868, 979-1001`); `resume_at` menolak engagement
  yang sudah `finished`. Checkpoint resume opt-in (`resume_from_checkpoint`
  default false) dan butuh `BUGFOUND_CHECKPOINT_KEY` untuk lintas restart
  (`engagement/src/lib.rs:1951-1957`). Tidak ada IPC untuk melanjutkan
  engagement yang sama; hanya `engagement_start` yang membuat baru.
- Dampak: aplikasi ditutup/crash di tengah engagement -> kerja berhenti,
  playbook `running` basi, operator harus mulai engagement baru.

### F4 (MEDIUM, harness) - Cakupan verifikasi dan tool terbatas
- Oracle yang bisa auto-promote hanya `canary_echo`, `differential`, `oob_hit`
  (`verification.rs:76-79`); `state_delta`, `timing`, `browser_deferred`
  selalu inconclusive (`verification.rs:510-525`).
- Tidak ada browser engine; adapter browser eksternal gated/off by default
  (`docs/REMAINING_GAPS.md`). `shell_exec` hanya allowlist echo/whoami; tool
  recon eksternal (nmap/nuclei/ffuf/subfinder) butuh konfigurasi
  `external_commands` dan binary terpasang.
- OOB nyata belum diuji (hanya loopback collaborator); GA-E3.
- Dampak: temuan DOM XSS, alur ber-JS, dan banyak kelas logic/business tidak
  bisa dipromosikan otomatis tanpa ditambah oracle/adapter.

### F5 (MEDIUM, evaluasi harness) - Efektivitas belum terukur
- Bukti: `eval/results/` hanya berisi `example-synthetic` (data sintetis,
  tidak diskor). Laporan 4 run live provider nyata (`eval/work/live-*`,
  `live-openrouter`) semuanya "0 finding(s), 0 verified". Hanya run mock
  ter-skrip (`eval/work/mock5`) yang menghasilkan 1 verified finding.
- `docs/evaluation.md` dan `docs/V3_STATUS.md` masih merujuk driver/CLI yang
  sudah dihapus (`bugfound engage`, `run_benchmark.ps1/sh`, `agent_lab.py`,
  `live_readiness.py`, `adversarial_lab.py`).
- Dampak: klaim M1/M7/M8 hanya fixture-local; belum ada bukti recall/precision
  pada testbed seperti Juice Shop/DVWA.

### F6 (LOW, harness/budget) - Batas step per peran bisa hilang bila max_steps=0
- Bukti: `role_agent_config` memakai `min(max_steps, profile.max_steps)`
  (`engagement/src/lib.rs:2977-2986`). Nilai 0 ("unset") menghasilkan 0 lalu
  `resolve_max_steps(0, 0)` = 20 (`core/src/lib.rs:3344-3351`), sehingga
  Recon (12), Research (8), Verification (10), Report (4) semuanya dapat 20.
  Default desktop memakai `usize::MAX` sehingga tidak terkena; pemanggil
  library yang mengirim 0 terkena.
- Tindakan (FIXED sesi ini): 0 kini dipetakan ke `profile.max_steps`, plus test
  `role_agent_config_applies_profile_step_cap_when_base_is_zero`.

### F7 (LOW, arsitektur/operasi) - Batasan yang diterima dan drift kecil
- Single-node, single worker, tanpa parallel sessions, tanpa OS sandbox
  (dokumentasi `docs/REMAINING_GAPS.md`, `docs/architecture.md`).
- `ci.yml` mem-pin toolchain 1.95.0 sedangkan `rust-toolchain.toml` 1.90.0.
- Laporan lokal saja, tanpa submission otomatis (disengaja).
- `save_finding` saat ini memakai `auto_approve_all`/FullAuto policy;
  `net` write & intrusive tetap butuh opt-in eksplisit.

## Kekuatan yang terkonfirmasi

- Arsitektur: 0 cycle; kernel traits boundary (`bugfound-kernel-traits`);
  domain engagement tidak bocor ke kernel (ADR-001 dicek CI).
- Keamanan: scope fail-closed per panggilan; ROE tak terpetakan menghentikan
  run; model output diperlakukan untrusted di semua jalur; verifier memakai
  bytes capture tersimpan (bukan klaim model); event hash chain; redaksi
  secret; SSRF/DNS-rebinding guard; body caps; token OOB CSPRNG; T1-T16
  tertutup dengan test regresi.
- E2E deterministik: mock provider + lab multi-tenant membuktikan loop penuh
  (seed target -> capture -> validate_finding ready=true -> verifier uphold ->
  report F-001 + artifact SHA-256).
- Gate: `scripts/prod-gate.cmd` ALL GREEN (fmt, clippy -D warnings, seluruh
  test workspace, cargo deny, tsc, check-classes, vitest 17/17, vite build).

## Rekomendasi urutan menuju produksi

1. Tetapkan default FullAuto yang aman (budget token/biaya/RPM) dan tampilkan
   peringatan mode di UI; pertimbangkan approval mid-engagement atau
   dokumentasikan resmi bahwa engagement = FullAuto.
2. Tambahkan mekanisme lanjutkan engagement setelah restart (re-entry task
   queue + checkpoint key operator) atau minimal tandai engagement basi saat
   startup dan tawarkan restart bersih.
3. Jalankan benchmark berskor pada Juice Shop/DVWA lokal (minimal N=2) untuk
   mengukur recall/precision/FPR serta token per finding; perbarui
   `docs/evaluation.md` agar sesuai harness saat ini.
4. Perluas oracle auto-promote (state_delta/timing/OOB nyata) dan adapter
   browser untuk kelas DOM-XSS/JS.
5. Tutup GA-E1/E3/E4/E7/E8 (signing + clean-VM, OOB nyata, tarif + 10 run,
   drill migrasi DB) sebelum distribusi eksternal.
