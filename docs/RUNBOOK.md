# BugFound — Runbook Operator

Prosedur untuk operator yang menjalankan BugFound di host/VM terisolasi.
Baca dulu `docs/deployment.md` dan `docs/AUDIT_ARSITEKTUR_HARNESS_OTONOMI_2026-12-11.md`.

> Status 2026-12-11 (ADR-010): aplikasi Tauri (`crates/bugfound-app` + `frontend/`)
> adalah **satu-satunya entry point**. CLI `bugfound ...`, shell egui,
> Dockerfile/docker-compose, dan driver Python lama sudah dihapus; semua
> perintah di bawah memakai aplikasi desktop atau skrip eval yang masih ada.
> **BugFound bukan sandbox**; satu operator, satu sesi aktif, satu DB.

## 0. Lokasi file

| File | Windows | Linux | macOS |
| --- | --- | --- | --- |
| Config | `%APPDATA%\BugFound\bugfound.toml` (fallback `./bugfound.toml`) | `$XDG_CONFIG_HOME/bugfound/bugfound.toml` atau `~/.config/bugfound/bugfound.toml` | `~/Library/Application Support/BugFound/bugfound.toml` |
| DB default | `%LOCALAPPDATA%\BugFound\bugfound.db` | `~/.local/share/bugfound/bugfound.db` | `~/Library/Application Support/BugFound/bugfound.db` |
| Report/evidence | workspace engagement yang dipilih (default `./engagement`) | sama | sama |

Config yang rusak atau DB yang tidak bisa dibuka **tidak membuat aplikasi panic**:
aplikasi turun ke default/memory dan menampilkan `startupWarnings` di UI. Jangan
memulai engagement bila warning menyebut DB memory.

---

## 1. Preflight

1. Verifikasi checksum artefak rilis (installer belum ditandatangani, GA-E1;
   Windows SmartScreen akan memperingatkan). Jangan pasang dari sumber tak dikenal.
2. Jalankan aplikasi dan periksa banner `startupWarnings`:
   - config rusak/fallback → perbaiki TOML atau pakai Settings;
   - DB gagal dibuka/memory → hentikan, periksa path/izin DB;
   - sesi/engagement `interrupted` dari proses sebelumnya → tinjau sebelum
     memulai kerja baru (tidak ada replay tool otomatis).
3. Settings:
   - **Provider**: base URL + API key (`env:VAR` diutamakan; kunci literal
     jangan disimpan bila memungkinkan) dan model default.
   - **Policy & Budgets**: pilih `Full auto` hanya untuk engagement dengan scope
     dan ROE yang sudah jelas. Default config sudah dibatasi (`max_steps=40`,
     `max_tool_calls=200`, `max_network_calls=150`, `requests_per_minute=60`,
     `max_estimated_tokens=300000`). Field `0` berarti unlimited; jika Full auto
     aktif dengan field unlimited, UI menampilkan peringatan keras — isi ceiling
     sebelum run unattended. `LLM-assisted planning` tetap opt-in.
   - **Network & Proxy**: proxy mati (kecuali proxy lokal tepercaya), network
     writes dan intrusive checks mati kecuali brief secara eksplisit mengizinkan.
   - **Tools & Adapters**: adapter browser/scanner eksternal mati kecuali
     diperlukan dan sudah diuji pada target.
4. Pastikan egress host default-deny/terisolasi dan hanya target yang
   diotorisasi yang dapat dijangkau.

---

## 2. Memulai engagement

- Tulis brief/program URL di composer lalu kirim. Prompt scope & ROE diparse
  fail-closed: baris ROE yang tak terpetakan menghentikan run kecuali ada
  acknowledgement operator yang terikat hash.
- Engagement berjalan sebagai sesi peran unattended dan **tidak bisa** memakai
  approval per panggilan. Jika mode masih `Ask`, UI menampilkan dialog
  "Engagement requires Full auto" dengan opsi switch cepat ke `Full auto`;
  scope gate per panggilan, ROE, dan tool berisiko yang butuh opt-in tetap
  berlaku.
- Planner menyemai URL target konkret dari scope (termasuk skema/port) sehingga
  tool tidak menebak port 80.
- Pantau timeline dan budget rail. Stop kapan saja bila target berperilaku di
  luar ekspektasi atau scope/ROE diragukan.

---

## 3. Approve / deny / stop / steer

### Mode Ask (chat/interaktif)
- Kartu approval menampilkan tool, argumen teredaksi, dan alasan. Klik
  **Approve** hanya setelah cocok dengan ROE/scope; **Deny** mencatat keputusan.
- Jangan menyetujui tool `network-write`/intrusive tanpa otorisasi brief.

### Mode Full auto
- Tool berisiko tetap di-withhold bila `allow_network_write`/`allow_intrusive`
  mati; jangan menyalakannya tanpa otorisasi brief.
- Perpindahan URL antar-target dalam scope di engagement Full auto memakai
  opt-in sempit `auto_approve_target_change`; scope gate per panggilan dan
  re-approval setelah konten untrusted mencoba mengubah target tetap aktif.

### Stop / steer / crash
- **Stop:** tombol Stop meminta stop durable dan membatalkan engagement terkait.
  Jika proses hang, hentikan process tree (§9).
- **Steer:** kirim pesan di composer saat turn berjalan; pesan masuk durable
  inbox dan dibaca pada step boundary berikutnya. Steer tidak melewati approval
  dan tidak mengubah scope/goal-lock.
- **Restart setelah crash:** saat startup, sesi `running` basi di-settle dan
  engagement basi ditandai `interrupted`, task-nya `needs-review`. Tidak ada
  tool berdampak samping yang direplay otomatis; tinjau timeline, lalu mulai
  engagement baru bila perlu.

---

## 4. Backup/restore & drill migrasi schema v5

Schema saat ini **v5** (migrasi v4→v5 atomik + kolom OOB-token dan tabel
`session_oob_tokens`, ledger `schema_migrations`). Migrasi berjalan otomatis
saat DB dibuka, tetapi **backup wajib** sebelum memindahkan DB ke versi baru.

### 4.1 Backup (aplikasi harus berhenti dulu)

```sh
# hentikan aplikasi (pastikan process tree berhenti)
mkdir -p backup
# Windows (jika sqlite3 tersedia), atau salin file DB setelah app berhenti:
sqlite3 "%LOCALAPPDATA%\BugFound\bugfound.db" ".backup backup\pre-v5-YYYY-MM-DD.db"
# POSIX:
sqlite3 "$HOME/.local/share/bugfound/bugfound.db" ".backup backup/pre-v5-$(date +%F).db"
sha256sum backup/pre-v5-*.db > backup/SHA256SUMS
```

Sertakan `report*.md`, folder `evidence/`, dan config (`bugfound.toml` tanpa
kunci literal) ke paket backup.

### 4.2 Restore drill pada salinan DB

1. Salin backup ke path DB pada host/VM terisolasi (atau arahkan
   `storage.path` config ke salinan tersebut).
2. Buka aplikasi pada salinan itu; migrasi yang diperlukan berjalan otomatis.
3. Periksa `startupWarnings`, daftar sesi/finding, dan report masih utuh;
   hash-chain event diverifikasi oleh store (`verify_event_chain`) saat
   operasi retensi/audit. Jika ada indikasi rusak, **jangan lanjutkan** dan
   pulihkan dari backup.
4. Catat hasil drill (jumlah sesi/finding, hash-chain, waktu migrasi) ke log
   sign-off. Jangan menjalankan drill langsung pada DB produksi.

---

## 5. Rotasi kunci API

Kunci dibaca saat proses start/provider dipakai, jadi rotasi = restart.

1. Terbitkan kunci baru di provider; simpan di env var host/secret store
   (mode ketat, mis. `0600` di POSIX) dan rujuk sebagai `env:VAR` di Settings.
2. Hentikan aplikasi, uji kunci baru dengan refresh daftar model/provider.
3. Tarik kunci lama di provider, lalu hapus dari secret store; simpan sebentar
   hanya untuk rollback. Anggap kunci yang pernah muncul di log/chat bocor.

---

## 6. Goal-lock v1 — re-lock

Goal-lock v2 mengikat digest ke authorization scope. Lock **v1 ditolak** dengan
event `goal_lock.migration_required`; jangan meng-edit DB langsung.

1. Stop eksekusi (tombol Stop / hentikan process tree).
2. Baca ulang brief & ROE; konfirmasi perubahan scope/goal dengan operator dan
   catat hash brief.
3. Re-lock lewat API library `Runner::relock_session(&session_id, "approve")`
   dari build maintenance yang berwenang; catat siapa/kapan/alasan.
4. Jalankan ulang sesi dengan `mode = "ask"` dan awasi; verifikasi tidak ada
   `goal_lock.violation` baru.

---

## 7. Windows — rotasi kunci CA setelah perubahan DACL

Proxy MITM lokal menyimpan CA di `%LOCALAPPDATA%\bugfound-proxy\ca`. Kunci
`ca-key.pem` wajib current-user-only dan tidak boleh symlink/junction keluar
dari direktori. `verify_ca_key` **hard-error** pada DACL lemah; setelah ACL
diubah (atau diduga bocor), lakukan rotasi, bukan pelonggaran ACL.

```powershell
$ca = Join-Path $env:LOCALAPPDATA 'bugfound-proxy\ca'
# 1. Hentikan proxy/desktop yang memakai CA
# 2. Arsipkan CA lama (jangan hapus sampai trust store baru terverifikasi)
$stamp = Get-Date -Format yyyyMMdd-HHmmss
Rename-Item $ca "$ca.old-$stamp"
# 3. Pastikan DACL hanya untuk user saat ini sebelum CA dibuat ulang
New-Item -ItemType Directory -Path $ca | Out-Null
icacls $ca /inheritance:r /grant:r "${env:USERDOMAIN}\${env:USERNAME}:(F)"
# 4. Start ulang proxy/desktop: CA baru dibuat dan diverifikasi
icacls (Join-Path $ca 'ca-key.pem')   # harus hanya current user:(F)
# 5. Install ca-cert.pem BARU ke trust store, cabut CA lama
# 6. Uji HTTPS lewat proxy, lalu hapus arsip CA lama dari trust store & disk
```

Jika verifikasi DACL `Unavailable` (mis. virtual filesystem), percayakan pada
pengecekan lokasi per-user dan catat alasannya.

---

## 8. Retensi / prune otomatis

Retensi ada di `storage.retention_days` (0 = mati, maks 36500). Prune berjalan
**otomatis saat aplikasi startup** dan **chain-guarded**: sesi dengan event
chain rusak tidak dipangkas, dan trace events hanya dipangkas setelah chain
audit terverifikasi ulang. Tidak ada subcommand CLI `prune`.

- Backup DB sebelum mengubah `retention_days`.
- Jangan mengurangi days agresif saat audit masih dibutuhkan; verifikasi
  jumlah sesi/finding setelah startup berikutnya.

---

## 9. Incident response — stop, revoke, preserve

1. Hentikan process tree:
   ```sh
   # Windows
   taskkill /PID <PID> /T /F
   # Linux/macOS
   kill -TERM -<PGID>        # lalu kill -KILL -<PGID> jika perlu
   ```
2. Revoke provider key di provider LLM segera (juga token platform bila
   terdampak); rotasi sesuai §5.
3. Preserve DB + report: salin DB (aplikasi berhenti), workspace
   `report*.md` + `evidence/`, dan `SHA256SUMS`; jangan menimpa backup lama.
4. Isolate & document: putus jaringan host, catat timeline, PID, session ID,
   tool call terakhir, dan log/aplikasi yang relevan. Eskalasi ke §10.

---

## 10. Eskalasi saat verifier ragu / inconclusive

- **Jangan** promosikan kandidat menjadi finding terverifikasi. Status tetap
  unverified/open; jangan cantumkan sebagai confirmed di report final.
- Kumpulkan bukti mentah yang bisa direplay: capture tool, hash, request/response,
  oracle (`canary_echo`, `differential`, `state_delta_probe`, `oob_hit`), dan
  log sesi.
- Minta verifikasi manusia kedua dengan ROE dan scope di tangan. Jika bukti
  tidak lengkap, jalankan ulang di sesi baru dengan scope sama — jangan
  melewati verifier dengan alasan `full_auto`.
- `timing` dan `browser_deferred` belum punya jalur auto-promote; tandai
  `needs-human-review` dan catat alasan di audit trail.

---

## 11. GA sign-off checklist (sebelum distribusi eksternal)

Rujukan: `docs/AUDIT_ARSITEKTUR_HARNESS_OTONOMI_2026-12-11.md` dan
`docs/PRODUCTION_GOAL_PLAN.md` §5.

- [ ] `scripts\prod-gate.cmd` hijau (fmt, clippy, test, deny, frontend, eval
      self-tests, skor fixture ketat).
- [ ] Installer ditandatangani + checksum terverifikasi (GA-E1).
- [ ] Smoke di VM bersih dengan provider nyata: app_ready, chat, steer, stop,
      approval card (Ask), engagement start (Full auto), report read, OOB.
- [ ] 10 run live dengan tarif nyata, biaya di bawah ceiling, M7/M8 terukur
      (GA-E4/E7).
- [ ] Uji OOB dengan collaborator nyata (GA-E3).
- [ ] Drill migrasi DB (§4) dan re-lock (§6) lulus pada salinan (GA-E8).
- [ ] Startup stale-work reconciliation terbukti di uji crash/restart.
- [ ] Secret tidak ada di repo/disk/log; kunci lama dirotasi; advisory debt
      (deny.toml) ditinjau ulang.

Tanda tangan: **Operator** ____________  **Maintainer** ____________  Tanggal __________
