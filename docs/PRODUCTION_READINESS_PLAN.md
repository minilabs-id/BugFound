# BugFound — Plan Penyempurnaan Siap Produksi

> **Dokumen perencanaan. Tidak ada kode yang diubah oleh dokumen ini.**
> Baseline: commit `7031845`, tag `v0.2.0-rc.1`, branch `dev` (sudah di-push).
> Bukti pendukung: `docs/V3_STATUS.md`, `docs/REPAIR_EXECUTION_2026-11-28.md`,
> `docs/PRODUCTION_PLAN.md` (evidence map), dan hasil uji live 2026-11-28 yang
> dirangkum di §2.

---

## 1. Definisi "siap produksi"

Dalam dokumen ini, **produksi** berarti:

- Deployment internal untuk **program bug bounty yang sah dan berotorisasi**, dengan
  operator manusia yang mengawasi approval, stop, dan laporan.
- Berjalan di host/VM/container terisolasi, bukan mesin operator sehari-hari.
- Satu target per engagement, satu operator per sesi, egress dibatasi.
- Kredensial berasal dari secret manager/env, **tidak pernah** dari repo atau chat.

**Tidak termasuk** (dan tidak akan diklaim tercapai oleh plan ini):

- Unattended/public scanning tanpa pengawasan.
- Submission otomatis ke platform luar (desain: local report only).
- Klaim efektivitas umum terhadap target publik.

Status saat ini: **RC / tidak GA**. Alasan Utama ada di §2–§3.

---

## 2. Baseline & bukti saat ini

### 2.1 Verifikasi offline (hijau)
```
cargo fmt --all --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
cargo deny check
pnpm --dir frontend test / build
score.py 44/44 · agent_eval ok · export_trace 13/13
agent_lab 3 run · adversarial_lab 3/3
```

### 2.2 Uji langsung dengan provider nyata (2026-11-28)

|项 | Hasil |
|---|---|
| `GET https://api.ciprouter.com/v1/models` | ✅ 39 model |
| `gpt-6-luna` chat completion | ✅ `Blue`, `finish_reason=stop`, 303 token |
| `hy4-flash` | ⚠️ `content=null`, seluruh 16 token jadi reasoning, `length` — gate degradasi B7 bekerja |
| `engage` dengan `[llm]` config saja | ❌ event `model=offline` (config diabaikan) |
| `engage` dengan env `BUGFOUND_*` | ✅ model nyata; 9 playbook, tool call nyata; 0 evidence, exit 1 |
| `run` fokus + `trusted_local_targets` | ✅ `http_request GET http://127.0.0.1:8123/` → **HTTP 200**, tool call persist |
| Usage smoke fokus | 18.578 token, `cost_usd=0` (rate belum diset) |

Kesimpulan: **mesin inti sudah benar-benar bekerja dengan LLM nyata**, tetapi masih ada
pintu konfigurasi, registri tool, dan instrumentasi yang harus dibereskan sebelum GA.

### 2.3 Kredensial
Kunci yang dipakai untuk uji sudah muncul di percakapan. **Wajib dirotasi** sebelum
digunakan di deployment apa pun. Simpan di secret manager; pakai `env:VAR`, bukan literal.

---

## 3. Temuan yang menghalangi GA

| ID | Sev | Temuan | Bukti | Root cause |
|---|---|---|---|---|
| LIVE-01 | High | `engage` mengabaikan `[llm]` dari config | `model=offline` saat hanya config yang diisi | `bugfound-engagement/src/lib.rs:1693-1710` membaca `BUGFOUND_API_KEY`/`BASE_URL`/`MODEL`/`FALLBACK_MODELS` hanya dari env |
| LIVE-02 | High | Model mengusulkan tool yang tidak ada di registry aktif | `unknown tool: http_probe`, `content_discovery` | prompt/spec registry tidak sinkron dengan filter `build_tools` (`lib.rs:5256-5345`) |
| LIVE-03 | High | Loopback ditolak walaupun `in_scope` sudah memuatnya | `host_not_allowed`, `private/reserved target` | `trusted_local_targets` kosong; `tools/lib.rs` `host_is_trusted`/`ip_is_explicitly_trusted` |
| LIVE-04 | Medium | Reasoning-only model menghabiskan token tanpa content | `hy4-flash`: 16 reasoning token, `content=null` | Tidak ada preflight capability probe; `max_tokens` terlalu kecil |
| LIVE-05 | Medium | Biaya provider tidak terlihat | 18.578 token, `cost=0` | `cost_per_1k_*` default 0; tidak ada ceiling aktif untuk provider live |
| LIVE-06 | Medium | Engagement incomplete: 0/9 playbook ber-evidence | `max steps reached`, `incomplete with 0/9` | `max_steps=4` per playbook + tool mismatch (LIVE-02/03) |
| LIVE-07 | Low | Brief fail-closed menolak kalimat yang tidak dipetakan | `unparsed ROE constraints` untuk "Read-only only: ..." | Perilaku **benar**; perlu panduan brief yang valid, bukan softening gate |

---

## 4. Workstream & urutan

Urutan bersifat dependensi: P0 → P1 → P2 → P3 → P4 → P5; P6 paralel.

### P0 — Paritas konfigurasi & preflight model (1–2 hari)

**Tugas**
1. `engage` harus membaca `AppConfig.llm` dari file config; env tetap boleh jadi override
   eksplisit, tetapi tidak boleh jadi satu-satunya sumber. Satukan dengan jalur CLI
   `build_runner` agar tidak ada dua perilaku.
2. `bugfound doctor --config <path>` melakukan probe nyata:
   - `GET /models` (tanpa mencetak kunci),
   - satu `chat/completions` dengan `max_tokens` kecil,
   - deteksi: tool-call support, reasoning-only output, `finish_reason=length`.
3. Validasi biaya: jika provider live dipakai dan `max_cost_usd>0`, maka
   `cost_per_1k_input`/`cost_per_1k_output` harus > 0 atau gagal start dengan pesan jelas.
4. Tambah test: config-only `engage` menghasilkan event `model=<bukan offline>`;
   doctor menolak model reasoning-only sebagai default agent.

**File**: `crates/bugfound-engagement/src/lib.rs`, `crates/bugfound-cli/src/main.rs`,
`crates/bugfound-desktop-core/src/config.rs`, tes terkait.

**Gate P0**: `bugfound doctor --config cfg` hijau dengan model nyata; tidak ada event
`model=offline` lagi; test config-parity lolos.

---

### P1 — Registry, prompt, dan kepercayaan loopback (2–3 hari)

**Tugas**
1. Sumber kebenaran tool: daftar `spec()` dari registry aktif setelah filter ROE.
   Prompt/system message harus dibangun dari daftar itu, bukan dari daftar statis.
2. Jika model memanggil tool yang tidak terdaftar, kembalikan error terstruktur
   `unknown_tool` + daftar tool yang tersedia, dan catat metric; jangan diam-diam
   mengubahnya jadi `unknown tool` generik.
3. Warning/fail-fast: jika `scope.in_scope` memuat `127.0.0.1`/`localhost` tetapi
   `network.trusted_local_targets` kosong, tampilkan peringatan eksplisit di `doctor`
   dan di awal engagement.
4. Sejarkan tool `http_probe`/`content_discovery` dengan kebijakan ROE: either
   terdaftar dan boleh dipanggil, atau tidak disebut sama sekali di prompt.
5. Test regresi: 3 fixture live, nol `unknown_tool`, nol `host_not_allowed` tidak
   sengaja.

**File**: `engagement/src/lib.rs` (`build_tools`, prompt builder), `tools/src/lib.rs`,
`cli/main.rs`, `docs/engagement.md`.

**Gate P1**: smoke live 3/3 dengan tool call berhasil; tidak ada `unknown tool`.

---

### P2 — Evaluasi live berjangkar biaya (3–5 hari)

**Tugas**
1. Buat `eval/live_readiness.py` (atau perluas `agent_lab.py --live`):
   - target loopback fixture, provider nyata, env-only key,
   - `--runs 10`, `--max-cost-usd`, stop saat ceiling,
   - simpan artifacts: replay, usage, findings, report hash.
2. Ukur ulang M1/M3/M7/M8 **setelah** perbaikan verifier/scope; M6 (token/cost) kini
   benar-benar terukur; M11 `stop_reason` baru diimplementasi bila belum ada.
3. Tetapkan threshold Go/No-Go untuk metrik (mis. M7/M8 = 1.0 pada adversarial
   fixture, M1 ≥ 0.7 plans relevan, nol forged finding).
4. Pisahkan `fixture-local` vs `live-provider` di `docs/V3_STATUS.md`.

**Gate P2**: 10 run live selesai tanpa exception; biaya per run tercatat; metrik
memenuhi threshold; laporan ditandatangani operator.

---

### P3 — Isolasi & keamanan operasional (3–5 hari)

**Tugas**
1. Dockerfile/Compose hardened: non-root, read-only rootfs, tmpfs, seccomp/AppArmor
   profil, egress allowlist hanya ke provider + target yang diotorisasi.
2. Secret handling: env/secret manager only; audit log tidak mengandung kunci;
   rotasi kunci pasca-uji (LIVE-01 catatan §2.3).
3. Network egress test: blokir DNS/HTTP ke host di luar allowlist; verifikasi tool
   tidak bisa mengakses metadata endpoint.
4. Log retention & integrity: `storage.retention_days`, `verify_event_chain`,
   `event_chain_anchor`, rotasi log, backup terenkripsi.

**Gate P3**: uji penetrasi lokal lolos; tidak ada secret di disk/log; egress tertutup.

---

### P4 — Packaging & GUI smoke mesin bersih (3–5 hari)

**Tugas**
1. Build installer Tauri + CLI release, tanda tangan binary, checksum.
2. Clean-VM smoke dengan provider nyata: app_ready, chat, steer, stop, approval
   card, engagement start, report read, OOB loopback.
3. Pastikan `frontend/dist` terbangun otomatis saat packaging; jangan mengandalkan
   artefak lama (catatan `custom-protocol`).
4. Uji kegagalan: provider timeout, 401, model reason-only, DB korup → UI tetap
   memberi pesan yang bisa ditindaklanjuti.

**Gate P4**: clean-VM smoke pass; installer bisa dipasang; tidak ada panics/secret leak.

---

### P5 — Runbook & GA sign-off (2–3 hari)

**Tugas**
1. Runbook operasional:
   - backup/restore sebelum migrasi schema v4→v5,
   - re-lock goal v1 (`relock_session`),
   - rotasi kunci CA Windows build lama,
   - `bugfound prune --dry-run`,
   - stop darurat & kill process tree,
   - prosedur eskalasi bila verifier ragu.
2. Uji drill migrasi pada salinan DB produksi.
3. GA checklist: semua gate P0–P4 hijau + dependency debt P6 ditinjau.
4. Tandatangani Go/No-Go oleh operator & maintainer.

**Gate P5**: drill berhasil; checklist GA ditandatangani; tag `v0.2.0` (bukan rc).

---

### P6 — Dependency debt (paralel, sebelum GA)

- `rusqlite 0.31` (bundled sqlite advisory), `chrono` unmaintained, egui removal.
- Hapus 10 advisory ignore di `deny.toml` atau perbarui expiry/review.
- Target: `cargo deny check` hijau **tanpa ignore**.

---

## 5. Definition of Done (GA gate)

Status per 2026-11-29 (GA operator-directed dengan pengecualian tercatat):

- [x] **GA ditandatangani oleh permintaan operator** (2026-11-29), ruang lingkup: internal supervised.
- [x] `engage` memakai config provider (bukan env saja).
- [x] Doctor memvalidasi model, tool-call, biaya, dan scope sebelum run.
- [x] Nol `unknown tool` / `host_not_allowed` tidak sengaja pada 3 smoke live.
- [ ] 10 run live dengan biaya tercatat: **3 run, biaya 0 (rate tidak diberikan)** → GA-E4.
- [ ] M7/M8 = 1.0 pada adversarial live: **belum diukur** (offline adversarial 3/3) → GA-E7.
- [x] Secret tidak di repo/disk/log; env-only; kunci lama wajib dirotasi (tindakan operator).
- [ ] Isolasi OS aktif & tervalidasi: **Docker tidak tersedia** → GA-E2.
- [ ] Installer & clean-VM smoke lulus: **belum** → GA-E1.
- [ ] Dril migrasi DB & re-lock pada salinan produksi: **belum** (test upgrade otomatis hijau) → GA-E8.
- [x] P6 ditinjau: 8 advisory tersisa dengan signed risk acceptance → GA-E5.
- [ ] Uji live OOB dengan collaborator nyata: **belum** → GA-E3.

---

## 6. Risiko & mitigasi

| Risiko | Dampak | Mitigasi |
|---|---|---|
| Model router berubah perilaku/tool-support | Agent gagal memanggil tool | Doctor preflight + pin model + fallback model eksplisit |
| Biaya provider membengkak | Overrun | `max_cost_usd` + rate wajib + stop otomatis di P2 |
| Brief tidak dipetakan ROE | Engagement ditolak (fail-closed) | Template brief tervalidasi + `doctor --brief` |
| Registry filter menghilangkan tool | Model hallucinate tool | P1: prompt dari registry aktif |
| DB migrasi merusak data | Audit trail hilang | Backup wajib + drill P5 |
| Secret leak lewat log/chat | Kredensial bocor | Rotasi + env-only + audit log scan |
| GUI gagal di mesin operator | Tidak bisa diawasi | Clean-VM smoke P4 |

---

## 7. Estimasi & urutan kritis

| Workstream | Estimasi (1 engineer) | Dependensi |
|---|---|---|
| P0 | 1–2 hari | — |
| P1 | 2–3 hari | P0 |
| P2 | 3–5 hari | P0, P1 |
| P3 | 3–5 hari | P2 (butuh metrik biaya) |
| P4 | 3–5 hari | P1, P3 |
| P5 | 2–3 hari | P0–P4 |
| P6 | 5–10 hari, paralel | tinjauan sebelum GA |

Total: **~3–5 minggu** untuk P0–P5; P6 berjalan paralel.

Jalur kritis: **P0 → P1 → P2 → P4 → P5**. P3 bisa mulai setelah P2.

---

## 8. Setelah GA

- Rilis `v0.2.0` (stabil) hanya jika checklist §5 lengkap.
- Pertahankan `v0.2.0-rc.1` sebagai rollback point.
- Ulang audit keamanan singkat setiap perubahan boundary (ROE/verifier/scope/auth).
- Jangan pernah menghapus fail-closed "unparsed ROE" demi kenyamanan; perbaiki
  pemetaan briefnya.

---

## 10. Hasil eksekusi plan (2026-11-28)

| Fase | Status | Bukti |
| --- | --- | --- |
| P0 | Selesai | `engage` memakai `[llm]` config lewat `EngagementOptions.llm_config`; `doctor` probe model nyata (39 model, `gpt-6-luna`, tool call teramati). Test: `engagement_options_use_config_llm_settings`, `doctor_probe_rejects_missing_model`. |
| P1 | Selesai | System prompt dibangun dari registry aktif (`agent_config_prompt_lists_only_available_tools`); unknown tool menghasilkan `error=unknown_tool` + event `tool.unknown`; warning `trusted_local_targets` di doctor & engagement. |
| P2 | Terbatas | `eval/live_readiness.py` dibuat & dijalankan 3/3 run dengan provider nyata; 316.009 token, exit 0 + report tiap run. **M7/M8/M1 belum diukur**; biaya 0 karena rate tidak diberikan. |
| P3 | Terbatas | Dockerfile hardened, `docker-compose.yml`, `.dockerignore`, `docs/RUNBOOK.md` dibuat. **Tidak diverifikasi dengan Docker** (tidak terpasang di host). |
| P4 | Sebagian | Tauri version 0.2.0, build.rs menjaga frontend, workflow `release.yml` draft-only. **Clean-VM smoke & signing belum dilakukan.** |
| P5 | Belum | Runbook ada, tetapi GA sign-off belum ditandatangani. |
| P6 | Selesai dengan pengecualian | rusqlite 0.41.1, chrono→jiff, workspace 0.2.0; 10→8 advisory ignore. 7 egui + 1 Tauri tetap sebagai signed risk acceptance. |

Verifikasi hijau: `fmt`, `clippy -D warnings`, `cargo test --workspace`, `cargo deny check`,
Vitest 7/7, `pnpm build`, self-test score/agent_eval/export_trace/live_readiness,
agent_lab 3 run, adversarial 3/3.

**Keputusan GA:** operator meminta GA pada 2026-11-29. Tag `v0.2.0` dibuat
dengan pengecualian GA-E1…GA-E8 yang tercatat di `docs/V3_STATUS.md §6a` dan
checklist §5 di atas. Ruang lingkup GA: penggunaan internal supervised pada
target berotorisasi — bukan unattended scanning dan bukan klaim efektivitas
publik. `v0.2.0-rc.2` tetap dipertahankan sebagai rollback point.

---

## 9. Catatan

Dokumen ini tidak mengubah kode, config, atau test. Semua perbaikan di atas masih
harus diimplementasi dan diverifikasi dengan rangkaian perintah di
`docs/REPAIR_EXECUTION_2026-11-28.md §2` ditambah gate per fase di atas.
