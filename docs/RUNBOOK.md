# BugFound — Runbook Operator

Prosedur untuk operator yang menjalankan BugFound di host/container terisolasi.
Baca dulu `docs/deployment.md` (deployment & caveat) dan
`docs/PRODUCTION_READINESS_PLAN.md` (gate P0–P5). **BugFound bukan sandbox**;
semua perintah di bawah dijalankan oleh manusia yang mengawasi approval, stop,
dan laporan. Satu operator, satu sesi, satu DB aktif.

> Catatan perintah: bentuk CLI aktual adalah `bugfound doctor`, `bugfound
> verify-log`, `bugfound prune`, `bugfound engagement --id ...`. Tidak ada
> subcommand `bugfound verify` literal; yang dimaksud adalah `verify-log`
> (hash-chain) dan `doctor` (preflight). `relock_session` saat ini adalah API
> library, bukan flag CLI.

---

## 1. Preflight — `bugfound doctor`

Jalankan **sebelum** setiap engagement, dan ulangi setelah mengubah config,
model, scope, atau kunci. `--config` adalah argumen global; gunakan path eksplisit
(jangan biarkan typo jadi default).

```sh
bugfound --config /work/bugfound.toml doctor
# di container:
docker compose run --rm cli --config /work/bugfound.toml doctor
```

`doctor` memvalidasi config, membuka DB, mengecek kunci (tanpa mencetaknya),
dan melaporkan `in_scope`/`out_of_scope`, `proxy`, dan `external_tools`.
**Gate (blokir run jika gagal):**

- `config: ok`, `database: ok`, `api_key: ok` — kunci harus dari `env:VAR`.
- `in_scope` tidak kosong dan sesuai ROE; `out_of_scope` memuat kho proses
  produksi/admin. Jika `in_scope` memuat `127.0.0.1`/`localhost`, set
  `network.trusted_local_targets` secara eksplisit atau hentikan.
- `proxy=false` (proxy mem-bypass DNS pinning dan egress check).
- Model nyata terpilih, bukan `offline`; tool-call support dan biaya
  (`cost_per_1k_input`/`cost_per_1k_output` > 0 saat `max_cost_usd > 0`)
  sesuai gate P0. Catat versi model dan hasil doctor ke log engagement.

Jangan pernah menjalankan `doctor` dengan kunci literal di TOML. Kunci yang
pernah muncul di chat/log wajib dirotasi (§8).

---

## 2. Memulai engagement yang diawasi

```sh
# Container (disarankan): config read-only, DB di named volume
docker compose run --rm cli --config /work/bugfound.toml engage \
  --url https://example.com/program \
  --cwd /work/engagement
```

- Gunakan `mode = "ask"` di config (atau `--mode ask` untuk `run`). Jangan
  `full_auto`, `auto_approve_all = true`, atau `shell_exec` di `allowed_tools`.
- Simpan **SESSION_ID / engagement ID** dari output. Semua perintah lanjutan
  harus memakai `--cwd` yang sama dengan sesi awal.
- Cek status sebelum mengambil keputusan:

```sh
bugfound --config CFG status --session ID
bugfound --config CFG approvals --session ID
bugfound --config CFG logs --session ID --limit 50
bugfound --config CFG plan --session ID
bugfound --config CFG tokens --session ID
bugfound --config CFG engagement --id ID --status
```

- Hentikan jika egress/host firewall tidak aktif, scope tidak cocok dengan
  brief, atau `doctor` gagal. Engagement baru dimulai hanya setelah preflight
  hijau dan host firewall default-deny terpasang (deployment.md §6).

---

## 3. Approve / deny / stop / steer

### CLI

```sh
# Setiap tool call berisiko menunggu approval; tinjau dulu detailnya
bugfound --config CFG approvals --session ID
bugfound --config CFG approve --session ID --cwd CWD       # = resume --approve
bugfound --config CFG deny    --session ID --cwd CWD       # = resume --deny

# Resume dengan mode yang lebih ketat
bugfound --config CFG resume --session ID --cwd CWD --mode ask
```

`deny` mencatat penolakan di audit trail; jangan meng-`approve` ulang tool yang
sama tanpa memahami mengapa ditolak.

**Stop darurat (CLI):**

```sh
bugfound --config CFG engagement --id ID --abort
```

Flag stop bersifat durable; untuk engagement berjalan, abort juga diproses lewat
DB. Jika proses tidak merespon, lakukan §9 (kill process tree).

**Steer (CLI):** tidak ada subcommand `steer` pada rilis ini. Opsi yang aman:
hentikan (`--abort`), lalu mulai sesi baru dengan goal yang diperbaiki, atau
gunakan Tauri (di bawah) untuk steer ke sesi yang sudah berjalan.

### Tauri / desktop

- **Approve / deny:** kartu approval menampilkan tool, argumen (diredaksi), dan
  alasan; klik **Approve** hanya setelah mencocokkannya dengan ROE dan scope.
  Deny menutup kartu dan mencatat keputusan.
- **Stop:** tombol **Stop** memanggil `request_stop` (flag durable) dan
  meng-abort engagement yang terkait; UI tidak boleh menandai sesi `busy=false`
  sebelum Worker benar-benar berhenti.
- **Steer:** kolom chat/steer mengirim instruksi ke *durable inbox*; instruksi
  dibaca pada step boundary berikutnya. Steer **tidak** melewati approval dan
  **tidak** mengubah scope/goal-lock. Jika perubahan menyentuh scope, lakukan
  re-lock (§6).

---

## 4. Backup/restore & drill migrasi schema v4 → v5

Schema saat ini **v5** (migrasi v4 atomik + kolom OOB-token dan tabel
`session_oob_tokens`; ledger `schema_migrations`). Migrasi berjalan otomatis saat
DB dibuka, tetapi **backup wajib** sebelum memindahkan DB ke biner versi baru.

### 4.1 Backup (proses harus berhenti dulu)

```sh
docker compose down                       # atau hentikan proses pemakai DB
mkdir -p backup
docker run --rm \
  -v bugfound-db:/work/.bugfound \
  -v "$PWD/backup:/backup" \
  alpine:3.20 \
  sh -c 'apk add --no-cache sqlite >/dev/null && \
         sqlite3 /work/.bugfound/bugfound.db ".backup /backup/pre-v5-$(date +%F).db"'
sha256sum backup/pre-v5-*.db > backup/SHA256SUMS
```

Sertakan `report*.md` dan `runtime/bugfound.toml` ke paket backup; jangan
sertakan env file/kunci.

### 4.2 Restore drill pada salinan DB (jangan langsung produksi)

```sh
docker volume create bugfound-drill
docker run --rm \
  -v bugfound-drill:/work/.bugfound \
  -v "$PWD/backup:/backup:ro" \
  alpine:3.20 \
  sh -c 'apk add --no-cache sqlite >/dev/null && \
         sqlite3 /work/.bugfound/bugfound.db ".restore /backup/pre-v5-YYYY-MM-DD.db" && \
         sqlite3 /work/.bugfound/bugfound.db "PRAGMA integrity_check;"'
```

Jalankan biner pada volume drill (bukan produksi) agar migrasi v4→v5 berjalan:

```sh
docker run --rm \
  -e OPENAI_API_KEY \
  -v "$PWD/runtime/bugfound.toml:/work/bugfound.toml:ro" \
  -v bugfound-drill:/work/.bugfound \
  bugfound:TAG --config /work/bugfound.toml doctor
```

Verifikasi pasca-migrasi — ini yang dimaksud **`bugfound verify`** dalam
checklist P5 (perintah aktual: `verify-log`, `doctor`, `sessions`, `findings`):

```sh
bugfound --config CFG verify-log --session ID     # event_chain=valid (exit 0)
bugfound --config CFG doctor                       # config/db/key ok
bugfound --config CFG sessions --limit 20          # sesi & finding masih ada
bugfound --config CFG findings --session ID
```

`verify-log` mencetak `event_chain=TAMPERED` dan exit 1 jika hash-chain rusak —
**jangan lanjutkan**, pulihkan dari backup dan eskalasi (§10). Drill dianggap
lulus hanya jika integritas DB, jumlah sesi/finding, dan hash-chain sama dengan
sebelum migrasi. Catat hasil drill ke log sign-off.

---

## 5. Rotasi kunci API (env-only)

Kunci dibaca sekali saat proses start, jadi rotasi = restart.

```sh
# 1. Terbitkan kunci baru di provider; tulis env file di host (mode 0600)
printf 'OPENAI_API_KEY=%s\n' "$NEW_KEY" > runtime/bugfound.env
chmod 600 runtime/bugfound.env
# 2. Hentikan proses lama
docker compose down
# 3. Uji kunci baru
docker compose run --rm cli --config /work/bugfound.toml doctor
# 4. Tarik kunci lama di provider, lalu hapus dari secret store
```

Simpan kunci lama sebentar untuk rollback. Batasi akses ke Docker socket:
`docker inspect` menampilkan environment container.

---

## 6. Goal-lock v1 — prosedur re-lock

Goal-lock v2 mengikat digest ke authorization scope. Lock **v1 (lama) ditolak**
dengan event `goal_lock.migration_required` — **tidak auto-accept, tidak brick**.
Jangan menghapus baris lock atau memotong gate.

1. Hentikan eksekusi (`engagement --id ID --abort` / Stop di Tauri).
2. Baca ulang brief & ROE yang berlaku; konfirmasi scope/goal baru dengan
   operator. Pastikan perubahan scope sudah tercatat (content hash brief).
3. Re-lock secara eksplisit lewat API:
   `Runner::relock_session(&session_id, "approve")` — tindakan ini adalah
   keputusan operator, karena itu harus dicatat (siapa, kapan, alasan, hash brief).
   Rilis dengan flag CLI untuk re-lock harus menggantikan langkah manual ini.
4. Jalankan `doctor`, lalu resumes satu tool call dengan `mode = "ask"` dan
   awasi. Verifikasi tidak ada `goal_lock.violation` baru di `logs`.
5. Jika scope berubah lagi setelah re-lock, ulangi dari langkah 1.

> Belum ada subcommand CLI untuk re-lock pada revisi ini; gunakan build
> maintenance yang berwenang dan jangan pernah meng-edit DB langsung.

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

# 4. Start ulang proxy: load_or_create_ca() membuat ca-cert.pem + ca-key.pem
#    dan memanggil write_secret + verify_ca_key (create_new: tidak menimpa kunci lama)
icacls (Join-Path $ca 'ca-key.pem')   # harus hanya current user:(F)

# 5. Install ca-cert.pem BARU ke trust store, cabut CA lama
# 6. Uji HTTPS lewat proxy, lalu hapus arsip CA lama dari trust store & disk
```

Jika `ensure_private_ca_location` menolak direktori (bukan di
`LOCALAPPDATA`/`USERPROFILE`), pindahkan ke path per-user — jangan menonaktifkan
pemeriksaan. Jika verifikasi DACL `Unavailable` (mis. virtual filesystem),
percayakan pada pengecekan lokasi per-user dan catat alasannya.

---

## 8. Prune — dry-run dulu, baru eksekusi

Retensi ada di `storage.retention_days` (0 = mati, maks 36500). Prune bersifat
**chain-guarded**: sesi dengan event chain rusak tidak akan dipangkas.

```sh
# 1. Selalu preview dulu
bugfound --config CFG prune --dry-run
bugfound --config CFG prune --dry-run --session ID --days 30

# 2. Setelah output disetujui operator, jalankan nyata
bugfound --config CFG prune
bugfound --config CFG prune --session ID --days 30

# 3. Verifikasi ulang chain & backup
bugfound --config CFG verify-log --session ID
```

Backup DB (§4.1) sebelum prune nyata. Jangan mengurangi days secara agresif
saat audit masih dibutuhkan.

---

## 9. Incident response — stop, revoke, preserve

1. **Kill process tree** (jangan hanya menutup jendela):
   ```sh
   # Windows
   taskkill /PID <PID> /T /F
   # Linux/macOS — hentikan group proses
   kill -TERM -<PGID>        # lalu kill -KILL -<PGID> jika perlu
   # Container
   docker compose down       # atau docker stop/rm <CONTAINER>
   ```
   Cek tidak ada child process atau worker yang tersisa sebelum lanjut.
2. **Revoke provider key** di provider LLM segera (juga token platform
   `H1_API_TOKEN`/`BC_API_TOKEN`/`INTIGRITI_TOKEN` bila terdampak). Rotasi sesuai
   §5; anggap kunci yang terekspos sebagai bocor.
3. **Preserve DB + report:** salin volume `bugfound-db` memakai `sqlite3 .backup`
   (§4.1), salin `/work/engagement/report*.md`, dan simpan `SHA256SUMS`.
   Jangan menghapus DB/volume/log sampai investigasi selesai. Jangan menimpa
   backup sebelumnya.
4. **Isolate & document:** matikan jaringan container, catat timeline, PID,
   session ID, tool call terakhir, dan `logs --session ID`. Eskalasi ke §10.

---

## 10. Eskalasi saat verifier ragu / inconclusive

- **Jangan** mempromosikan kandidat finding menjadi finding terverifikasi.
  Status tetap `unverified`/open; jangan memasukkan ke report final sebagai
  confirmed.
- Kumpulkan bukti mentah yang bisa direplay: capture tool, hash, request/response,
  canary/differential oracle, dan `logs`/`verify-log` untuk sesi tersebut.
- Minta verifikasi manusia kedua (maintainer/operator lain) dengan ROE dan
  scope di tangan. Jika tool/evidence tidak lengkap, jalankan ulang di sesi
  baru dengan scope yang sama — **jangan** melewati verifier dengan alasan
  "maneh-only" atau `full_auto`.
- Jika oracle tidak auto-confirmable (bukan canary/differential), tandai
  `needs-human-review` dan tunggu keputusan tertulis. Catat alasan di audit
  trail; hindari `goal_lock` / scope change diam-diam (§6).

---

## 11. GA sign-off checklist

Rujukan: `docs/PRODUCTION_READINESS_PLAN.md` **§5 (Definition of Done)**.
Semua item harus **Ya** sebelum tag `v0.2.0` (non-rc) dan klaim "siap produksi":

- [ ] Tidak ada klaim "siap produksi" sebelum P5 ditandatangani.
- [ ] `engage` memakai config provider (bukan env saja).
- [ ] `doctor` memvalidasi model, tool-call, biaya, dan scope sebelum run.
- [ ] Nol `unknown tool` / `host_not_allowed` tidak sengaja pada 3 smoke live.
- [ ] 10 run live dengan biaya tercatat & di bawah ceiling.
- [ ] M7/M8 = 1.0 pada adversarial live; nol finding palsu terverifikasi.
- [ ] Isolasi OS aktif; secret tidak di repo/disk/log; kunci lama dirotasi.
- [ ] Installer & clean-VM smoke lulus.
- [ ] Drill migrasi DB (§4) & re-lock (§6) berhasil dan dicatat.
- [ ] P6 ditinjau: advisory debt ada keputusan tertulis.
- [ ] Uji live OOB dengan collaborator nyata (bukan mock) tercatat.

Tanda tangan: **Operator** ____________  **Maintainer** ____________  Tanggal __________
Rollback point: `v0.2.0-rc.1`. Ulang audit keamanan singkat setelah setiap
perubahan boundary (ROE/verifier/scope/auth).
