# 20 — Riset & Usulan Rombak Desktop UI BugFound (2026-11-30)

> Status: **research + proposal**. Tidak ada kode yang diubah oleh dokumen ini.
> Melengkapi dan mengoreksi `19_desktop_ui_ux_benchmark.md` (2026-11-26) dengan
> dokumentasi Codex/ChatGPT per 2026-11-30. Pembaca: operator + implementor
> `frontend/`, `bugfound-desktop-core`, `bugfound-app`.
> Keputusan yang masih perlu disetujui ada di §9.

---

## 1. Kenapa dokumen ini ada

Ada kontradiksi arah yang sudah berjalan di repo:

- `docs/research/19`, `ADR-009`, dan `docs/roadmap/DESKTOP_UI_OVERHAUL.md`
  menargetkan *supervision console* ala Codex: control row di bawah composer,
  permission mode terlihat, approval per kartu, budget/coverage, evidence rail,
  report viewer, keyboard map.
- `docs/UI_UX_RULES.md` (commit `2df1c2a`) kemudian menghapus sebagian besar
  permukaan itu: mode chip dibuang, budget tidak ditampilkan (`formatBudget`
  masih di-import tetapi tidak dipakai), empty state sengaja dikosongkan.

Hasilnya adalah UI yang rapi dan minimalis, tetapi **bukan** konsol supervise
yang dijanjikan ADR-009. Pertanyaan yang dijawab dokumen ini bukan "bagaimana
menyetel ulang UI saat ini", melainkan "kalau memang mau sekelas Codex,
bangunan apa yang harus dirombak dan apa buktinya".

## 2. Sumber (diakses 2026-11-30)

| # | Sumber | Yang dipakai |
| --- | --- | --- |
| N1 | <https://developers.openai.com/codex/app.md> | Desktop app sekarang = ChatGPT desktop dengan mode Chat / Work / Codex; projects, parallel work, folder, files/artifacts, quick chat. |
| N2 | <https://developers.openai.com/codex/permission-modes.md> | Permissions control **di bawah composer**; sandbox dan approvals adalah dua kontrol terpisah; mode bisa dinonaktifkan oleh kebijakan dan UI harus degrade gracefully. |
| N3 | <https://learn.chatgpt.com/docs/reference/commands.md> | Peta shortcut aktual: `Ctrl+N`, `Ctrl+/`, `Ctrl+B`, `Ctrl+J`, `Ctrl+\``, `Ctrl+Tab`, `Ctrl+Alt+A` (chat needing attention), `Enter`=approve, `Esc`=decline, `Ctrl+Shift+M` model picker, `Ctrl+F` find in chat. |
| N4 | <https://learn.chatgpt.com/docs/long-running-work.md> | `/goal` + goal progress row **di atas composer**: pause/resume/edit/clear; follow-up message = steering; side chat untuk status tanpa mengganggu; notifikasi saat butuh input; worktree untuk parallel. |
| N5 | <https://learn.chatgpt.com/docs/agent-approvals-security.md> | Sandbox = batas teknis; approval policy = kapan bertanya; jaringan default off; auto-review punya status Reviewing/Approved/Denied/Aborted/Timed out + risk level; task bisa di-pause oleh safety monitoring dan butuh review sebelum resume. |
| N6 | <https://learn.chatgpt.com/docs/codex/cli.md> | `codex resume`, `codex --image`, `/permissions`, `/status`, `/goal`, aktivitas web search terlihat di transcript. |
| N7 | <https://code.claude.com/docs/en/desktop.md> (pembanding) | Control row: environment / folder / mode / model; **ketik koreksi + Enter = steer tanpa menghentikan**, Esc = stop; view mode Normal/Thinking/Verbose; permission card Allow once/Always/Deny; context ring; session rail cards; notifikasi. |
| L1 | `docs/research/19_desktop_ui_ux_benchmark.md`, `docs/adr/ADR-009…`, `docs/roadmap/DESKTOP_UI_OVERHAUL.md` | Target lama yang masih berlaku kecuali dibantah N1–N7. |
| L2 | `docs/UI_UX_RULES.md` | Aturan yang sedang dipakai dan perlu direvisi (§9). |
| L3 | `frontend/src/App.tsx`, `lib/{ipc,types,runtimeEvents}.ts`, `crates/bugfound-desktop-core/src/{dto,commands,runtime}.rs` | Fakta implementasi BugFound hari ini. |

Catatan koreksi terhadap riset 19: "Codex desktop" sekarang adalah mode di dalam
ChatGPT desktop app (N1), bukan produk desktop terpisah. Pola intinya tidak
berubah — jendela/workspace, sesi paralel, panel bawah, approval, goal — tetapi
istilah dan shortcut-nya perlu mengikuti N3.

## 3. Apa yang sebenarnya dilakukan Codex (2026)

| Pola | Bukti | Terjemahan untuk BugFound |
| --- | --- | --- |
| **Satu engine, tiga surface** (app / CLI / IDE) berbagi sesi & konfigurasi | N1, N6 | Rust tetap satu-satunya owner state; webview hanya proyeksi (sudah sesuai ADR-009). |
| **Sidebar sesi + grup + pencarian + "yang butuh perhatian"** | N1, N3 (`Ctrl+Alt+A`) | Sidebar: Recents + **Needs you**, badge approval, search, archive/rename. |
| **Control row di bawah composer**: mode, model, folder/proyek, effort | N2, N7 | Baris tipis: `Ask / Full auto`, model, workspace (read-only), **budget usage**. Bukan chip diagnostik. |
| **Sandbox ≠ approvals**; mode bisa disabled by policy | N2, N5 | Policy `ask` vs `full_auto` adalah approval policy; scope gate + blocked ranges adalah sandbox. Tampilkan keduanya terpisah, jangan satukan. |
| **Approval: Enter approve, Esc decline**, reason/risk/status, "always allow" sesi ini | N3, N5, N7 | Kartu approval per `approval.id`, dengan `reason`, `expiresAt`, aturan policy yang aktif, dan tombol Izinkan / Selamanya (sesi ini) / Tolak. |
| **Goal row di atas composer**: pause / resume / edit / clear; follow-up = steer | N4 | Untuk engagement: baris fase + goal, tombol pause/lanjut, dan input yang tetap bisa dipakai untuk steer. |
| **Transcript bertingkat**: tool call terlipat, bisa dibuka; view Normal/Verbose; context usage | N4, N7 | Activity row `tool · ok · durasi` → expand ke args/bytes; toggle Normal/Verbose; budget/context meter. |
| **Session rail berisi kartu**: context, changes, findings, status | N7 | Rail tetap (toggle eksplisit), bukan muncul-hilang: Context/Budget, Findings+evidence, Coverage, Report. |
| **Side chat untuk status** tanpa mengganggu sesi | N4, N7 | Bisa ditunda (P2/P3); jangan campur dengan steering. |
| **Keyboard-first + notifikasi saat butuh input** | N3, N4, N7 | `Ctrl+N`, `Ctrl+/`, `Ctrl+B`, `Esc`, `Enter`=approve, `Ctrl+Tab`; notifikasi OS saat approval/finish. |

Yang **tidak** ditiru: auto-submit/submit ke platform, auto-review berbasis
reviewer agent (tidak ada di BugFound), computer use/browser engine, parallel
worktree (P3), dan "bypass permissions" sebagai default.

## 4. Gap matrix: Codex vs BugFound hari ini

| Pola Codex | Kondisi BugFound | Bukti (L3) | Keputusan |
| --- | --- | --- | --- |
| Streaming teks tampil live | Delta diterima tetapi hanya masuk `runtime.events`; timeline menunggu `finished` | `App.tsx:107-124,505-511`; `runtimeEvents.ts:16` | **Rombak** state timeline |
| Approval per request, bisa ditarget | `runtimeDecide(session, decision)`, `approval.id` dibuang; `resume_session(&session, &decision)` | `App.tsx:332-343`, `lib.rs:137-151`, `runtime.rs:160-175` | **Rombak** kontrak IPC |
| Reason / expiry / always-allow | Field ada di DTO, tidak dirender; tidak ada "always" | `dto.rs:99-107`, `App.tsx:572-590` | **Rombak** kartu + command |
| Enter = steer, Esc = stop/decline | Enter saat busy = stop; steer via ikon kecil; tanpa hotkey global | `App.tsx:531-552` | **Rombak** input handling |
| Goal progress row | Tidak ada; `startEngagement()` langsung kirim URL, tanpa ROE gate | `App.tsx:288-300` | **Rombak** onboarding + goal |
| Control row mode/model/budget | Hanya chip model; mode tidak terlihat; budget tidak dipakai | `App.tsx:521-525`, `dto.rs:64-87` | **Rombak** composer area |
| Activity expandable + view mode | Teks dipotong 240 char / diganti `Gagal tool · x (×n)`; tidak bisa dibuka | `App.tsx:724-754` | **Rombak** timeline item |
| Finding/evidence/report rail | Rail hanya judul + verdict·confidence + TLP; `reportRead`, `investigationView`, `auditEvents` tidak pernah dipanggil UI | `App.tsx:557-592`, `ipc.ts:58-68` | **Rombak** rail + viewer |
| Rail stabil, toggle eksplisit | `showRail` mengubah grid saat finding pertama muncul | `App.tsx:95,385`; `global.css:40-49` | **Rombak** layout |
| Sidebar grouping/search/badge | Flat list + state dot + delete | `App.tsx:397-436` | Perpanjang (P2) |
| Event-driven update | Poll `runtimeStatus` + `pendingApprovals` tiap 1,5 s | `App.tsx:153-176` | Perpanjang (P2) |
| Shortcut map + help overlay | Satu `onKeyDown` untuk Enter | `App.tsx:531-533` | Perpanjang (P1) |

Kesimpulan: ini bukan masalah styling. **Delapan dari dua belas pola inti
membutuhkan perubahan kontrak/struktur**, bukan penyesuaian CSS.

## 5. Blueprint rombak

### 5.1 Information architecture

```
┌──────────────┬──────────────────────────────────────────┬────────────────────┐
│ BugFound     │ acme / Recon-Auth        ● running       │ Session rail  [×]  │
│ [+ New]      │ phase 3/9 · 1 finding · coverage 62%     │ GOAL / PHASE        │
│ ──────────── │ GOAL ROW: [pause] [edit goal] [clear]    │ 3/9 tasks           │
│ Pinned       │ ──────────────────────────────────────── │ hypotheses 2        │
│ Recents      │ YOU    cek apakah /api/v1/orders ...     │ coverage 18         │
│ Needs you ④  │ BF     membaca 3 file, 2 hipotesis  ▾    │ ─────────────────── │
│ ──────────── │   action · http.get 200 · canary    ▾    │ FINDINGS            │
│ Settings     │   APPROVAL: http.post /orders             │ [HIGH] validated    │
│ Shortcuts    │   reason · risk · expires      [I][A][D]  │ evidence → drawer   │
│              │ ──────────────────────────────────────── │ ─────────────────── │
│              │ CONTROL: [Ask ▾] [model ▾] [18/20 steps] │ REPORT (read-only)  │
│              │ composer (multiline + attach brief/URL)  │ draft · review req. │
│              │ [send/steer ⏎] [stop ⎋] [engagement]     │                    │
└──────────────┴──────────────────────────────────────────┴────────────────────┘
```

### 5.2 Struktur frontend (ganti `App.tsx` monolit 823 baris)

```
frontend/src/
  app/{App.tsx,hotkeys.ts,sessionRouter.ts}
  features/
    sidebar/{SessionList,SessionGroup,NeedsYou,SearchSessions}
    timeline/{Timeline,MessageBubble,ActivityRow,GoalRow,ViewModeToggle}
    approvals/{ApprovalCard,ApprovalQueue,DecisionBar}
    composer/{Composer,ControlRow,ModePicker,ModelPicker,BudgetMeter,EngagementLauncher}
    rail/{SessionRail,FindingsPanel,EvidenceDrawer,CoveragePanel,ReportViewer}
    onboarding/{Welcome,RoeGate}
    settings/{SettingsDialog,ProviderForm,PolicyForm,BudgetForm}
  components/ui/{Button,IconButton,Pill,Kbd,Tooltip,EmptyState,Markdown,Drawer,Dialog}
  state/{appStore,sessionStore,runtimeStore,uiStore}.ts
  lib/{ipc,events,types,format}.ts
  styles/{tokens,layout,components}.css
```

State tetap milik Rust. Zustand hanya menyimpan proyeksi + UI state (theme,
rail visibility, draft, view mode). Tidak ada SQLite/Web API dari webview.

### 5.3 Kontrak backend yang harus ditambah

| Perubahan | Tujuan | Catatan |
| --- | --- | --- |
| `TimelineItem` → `{id, kind, role, text, ts, status, expandable, rawRef}` | Timeline typed + expandable | `kind`: user/assistant/activity/approval/finding/goal/system. Raw bytes tetap di Rust, kirim path/ID. |
| `runtime_decide(session, approvalId, decision, always?)` | Kartu menyasar approval yang diklik | `resume_session` harus menerima approval id; "always" hanya untuk sesi ini. |
| `budget_status(sessionId)` → used/max untuk steps, tools, network, RPM, tokens | Control row + peringatan | Data sudah ada di `session_budgets`/`token_usage`; hanya butuh proyeksi. |
| `mode_get/set(sessionId, mode)` | Mode terlihat & bisa diganti saat run | `ask` / `full_auto` saja; tidak ada "bypass". |
| `finding_detail(id)` + `finding_evidence(id)` | Rail menampilkan status verifier + bukti | `verifiedBy`, `status` (`validated|ruled_out|open_proof_gap|blocked`), `evidenceRefs` (path), `confidence` ber-label **advisory**. |
| `investigation_detail(id)` | Goal row + coverage panel | Isi `plan.steps` (state per step), hypotheses, coverage + rationale — sekarang hanya jumlah. |
| `session_rename/archive/search` | Sidebar setara Codex | P2. |
| Event typed: `approval.new/resolved`, `finding.new`, `status.changed`, `budget.warn` | Hilangkan poll 1,5 s | Tetap melalui Channel/event Rust → frontend. |

`report_read` sudah ada dan sudah memverifikasi SHA-256 sebelum redaksi
(`commands.rs:199-227`) — tinggal dipasang ke viewer read-only.

### 5.4 Fase eksekusi (rombak bertahap, bukan big-bang)

| Fase | Deliverable | Definition of done |
| --- | --- | --- |
| **A — Kontrak & kerangka** | DTO/IPC baru, component tree, state stores, routing sesi | `pnpm typecheck/test/build`, `cargo check -p bugfound-app`, tes Rust hijau; UI lama masih jalan di belakang flag. |
| **B — Supervisi inti** | Timeline typed + streaming render + activity expand; control row; approval per-id + explainer; Enter=steer, Esc=stop | Delta tampil <200 ms; dua approval dari satu sesi bisa diputuskan satu per satu; keyboard-only loop send→steer→stop lolos. |
| **C — Domain BugFound** | ROE gate, goal row, findings/evidence rail, coverage, report viewer | Command yang sudah ada (`reportRead`, `investigationView`, `auditEvents`) benar-benar dipanggil; status finding berasal dari verifier; tidak ada tombol submit. |
| **D — Daya & kualitas** | Hotkey map + overlay, sidebar grouping/search/archive, view mode Normal/Verbose, notifikasi, a11y | `Ctrl+N/Ctrl+/ /Ctrl+B/Esc/Enter` bekerja; kontras AA; reduced-motion; smoke test delapan langkah roadmap §4.3. |
| **E — Hardening & clean-up** | Hapus `App.tsx` lama, revisi `UI_UX_RULES.md`, audit ACL/CSP, keputusan bahasa | Satu surface aktif; tidak ada secret di DOM/localStorage; ADR-001 boundary check lolos. |

Urutan ini sengaja menaruh perubahan kontrak (A) sebelum visual (B–D), supaya
tidak terjadi "UI bagus tapi datanya tidak ada".

## 6. Kriteria penerimaan

1. Operator bisa menjelaskan status engagement (fase, budget, apa yang butuh
   keputusan) dalam <10 detik hanya dari sidebar + rail, tanpa membuka log.
2. Streaming delta tampil sebagai teks, bukan titik-titik; `stop` menghentikan
   sesi yang tepat; `steer` masuk di boundary berikutnya.
3. Approval: kartu menyasar `approval.id`; `reason`, `expiresAt`, aturan policy
   aktif, dan cakupan "always" terlihat; Enter=approve, Esc=decline.
4. Finding menampilkan status verifier, bukan sekadar confidence model;
   `open_proof_gap` mencegah finalisasi; bukti dibuka dari path, bukan inline
   bytes di IPC.
5. Laporan read-only + hash terverifikasi, berlabel `draft — operator review
   required`; tidak ada aksi kirim ke platform.
6. Alur dasar bisa diselesaikan keyboard-only; theme + reduced motion + ARIA
   sesuai ADR-009 compliance check.
7. Regresi: `cargo fmt/clippy/test/build`, `pnpm typecheck/test/build`,
   `cargo deny check`, ADR-001 boundary check.

## 7. Risiko & guardrail

- **Redaction boundary**: setiap field baru harus melewati `projection.rs` +
  `redact()`; DTO tidak boleh membawa payload tool mentah.
- **IPC payload besar**: kirim path/ID, baca bytes di Rust saat diminta.
- **Jangan meniru auto-review / safety-pause Codex**: tidak ada reviewer agent
  di BugFound; yang ada adalah approval deterministik + policy.
- **Jangan meniru skip-permission**: default tetap policy-bounded.
- **Parallel session & worktree tetap P3** sesuai ADR-009.
- **Konflik dokumen harus ditutup di fase E**: `UI_UX_RULES.md` diperbarui
  menjadi "satu fakta di satu tempat, tetapi kontrol yang mengubah keputusan
  operator boleh berada dekat aksi" — kalau tidak, rombak akan dibatalkan
  oleh checklist lama.

## 8. Ringkasan keputusan rombak vs tuning

| Aspek | Tuning cukup? | Rombak diperlukan? |
| --- | --- | --- |
| Warna, radius, spacing, typography | ✅ | — |
| Refresh approval, collapse error | ✅ | — |
| Streaming, approval per-id, mode/budget, ROE gate, evidence, report, hotkey, typed timeline | — | ✅ |

Jadi: **tidak perlu membuang Tauri/React/design token** — fondasi ADR-009 sudah
benar. Yang dibongkar adalah *view model + information architecture + kontrak
IPC*, bukan seluruh stack.

## 9. Keputusan yang diminta operator

1. Setujui revisi `docs/UI_UX_RULES.md` agar tidak bertentangan dengan ADR-009
   dan riset ini? (Rekomendasi: ya, di fase E.)
2. Bahasa copy: tetap **English** sesuai ADR-009 §14, atau izinkan bahasa
   Indonesia? (Rekomendasi: English, konsisten dengan CLI/docs.)
3. Rail default: tampil dengan toggle eksplisit, atau tersembunyi sampai ada
   finding? (Rekomendasi: tampil + toggle, menghindari layout shift.)
4. Apakah phase A–D dikerjakan sebelum menghapus `App.tsx` lama?
   (Rekomendasi: ya, parity gate di fase E.)

## 10. Status implementasi (2026-11-30)

Fase **A + B** dari §5.4 sudah dikerjakan. Keputusan operator: copy bahasa
Inggris, rail tampil dengan toggle eksplisit. Yang berubah:

- `dto.rs`: `TimelineItem` bertipe (`kind`/`ts`/`meta`), `BudgetStatus` baru.
- `commands.rs`: `session_history` menggabungkan pesan + event; `budget_status`,
  `mode_set`, `model_set`, dan guard `assert_pending_approval`.
- `bugfound-app`: command `budget_status`, `mode_set`, `model_set`;
  `runtime_decide` menerima `approvalId` opsional dan menolak approval yang
  sudah tidak pending.
- `frontend/`: `App.tsx` dipecah jadi `features/{sidebar,timeline,approvals,
  composer,rail,settings,shortcuts}` + `state/uiStore.ts`. Streaming delta
  tampil live; Enter = steer saat busy, Esc = stop; view mode Normal/Verbose;
  approval inline + rail dengan reason/expiry; rail stabil dan bisa ditutup.

Masih **belum** dikerjakan (fase C–E): ROE gate, goal row, evidence drawer,
report viewer, coverage panel, always-allow, sidebar search/archive/rename,
notifikasi OS, penghapusan `App.tsx` lama sudah terjadi oleh karena rewrite,
dan revisi final `UI_UX_RULES.md`.

Verifikasi (2026-11-30): `pnpm --dir frontend typecheck/test/build` (7 tes
Vitest) dan `cargo clippy -p bugfound-desktop-core -p bugfound-app --all-targets
-- -D warnings` lolos; `cargo fmt --all --check` bersih setelah format.
`cargo test --workspace`: **674 test lulus, 0 gagal** (termasuk 80 integration
test runner, 128 unit + 30 integration engagement, 98 store, 132 tools, 41
core). Tidak ada perubahan pada agent core, policy, budget, atau report.

## Referensi

- N1–N7 dan L1–L3 seperti pada §2.
- `docs/roadmap/DESKTOP_UI_OVERHAUL.md` §4.3, §8, §9, §13 (journey, UX domain,
  acceptance criteria, metrik sukses) tetap dipakai sebagai kontrak produk.
