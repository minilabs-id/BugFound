# Deployment Container — BugFound

Dokumen ini menjelaskan cara menjalankan BugFound (CLI) sebagai container di
lingkungan self-hosted (single-operator / tim kecil). BugFound **bukan sandbox**:
isolasi OS, pembatasan egress, dan review approval manusia adalah bagian dari
desain deployment, bukan fitur yang dijamin oleh image.

Prosedur operasional harian ada di `docs/RUNBOOK.md`. Pemetaan perilaku ke call
site ada di `docs/PRODUCTION_PLAN.md` §2; kriteria GA ada di
`docs/PRODUCTION_READINESS_PLAN.md` §5. Jangan klaim "siap produksi" sebelum
checklist §5 ditandatangani.

> Ringkasan P3: image berjalan sebagai UID/GID 10001 non-root, rootfs read-only,
> `/work` sebagai satu-satunya path writable (volume), `/tmp` tmpfs,
> `cap_drop: ALL`, `no-new-privileges`, seccomp default runtime, healthcheck
> `bugfound --version`, dan secret **hanya** lewat environment/env_file —
> tidak pernah dibaking ke image.

## 1. Prasyarat

- Docker Engine 24+ (atau Podman dengan perintah `docker` di-alias).
- Akses ke endpoint LLM OpenAI-compatible dan kunci API.
- `bugfound.toml` hasil salinan `config/bugfound.example.toml`, dengan `scope.in_scope`
  diisi sesuai rules engagement.
- Host dengan firewall egress yang bisa dikonfigurasi (nftables/iptables).

## 2. Build image

Dari root workspace `bugfound/` (lokasi `Dockerfile` dan `Cargo.toml`):

```sh
cd bugfound
docker build -t bugfound:0.1.0 .
```

Verifikasi cepat tanpa kunci API:

```sh
docker run --rm bugfound:0.1.0 --help
```

Image memakai builder `rust:1.90-slim` dan runtime `debian:bookworm-slim`, berjalan
sebagai user non-root `bugfound` (UID/GID 10001), dengan binary di
`/usr/local/bin/bugfound`. Runtime hanya menambahkan `ca-certificates` (untuk
HTTPS ke provider); tidak ada compiler, curl/wget, atau cache package manager.
`--locked` tetap dipakai agar build reproducible. `BUGFOUND_VERSION` adalah build
arg untuk metadata OCI label, bukan untuk rahasia. Healthcheck memakai biner
sendiri (`bugfound --version`) dan `docker run <image>` tanpa argumen menampilkan
`--help`.

## 2a. Deploy dengan `docker-compose.yml` (disarankan)

`docker-compose.yml` di root workspace sudah menerapkan `read_only: true`, tmpfs,
`cap_drop: ALL`, `no-new-privileges`, seccomp default runtime, `env_file`, named
volume, dan batas log. Siapkan dulu file yang dibutuhkan:

```sh
mkdir -p runtime engagement
cp config/bugfound.example.toml runtime/bugfound.toml
$EDITOR runtime/bugfound.toml
printf 'OPENAI_API_KEY=%s\n' "$OPENAI_API_KEY" > runtime/bugfound.env
chmod 600 runtime/bugfound.env    # jangan pernah di-commit
```

```sh
BUGFOUND_VERSION=0.1.0 docker compose build cli
docker compose run --rm cli --config /work/bugfound.toml doctor
docker compose run --rm cli --config /work/bugfound.toml engage \
  --url https://example.com/program --cwd /work/engagement
docker compose down     # menghentikan network; volume DB tetap ada
```

Ganti subcommand setelah `cli` untuk operasi lain (`sessions`, `approve`,
`verify-log`, `prune`). `--config` adalah argumen global dan boleh ditaruh sebelum
atau sesudah subcommand. `docker compose run` tidak me-restart otomatis: satu
perintah = satu eksekusi (lihat `restart: "no"` di compose).

### Variabel lingkungan

| Variabel | Sumber | Catatan |
|---|---|---|
| `OPENAI_API_KEY` | `runtime/bugfound.env` | Kunci provider; config memakai `api_key = "env:OPENAI_API_KEY"`. Tidak pernah literal di TOML/image/log. |
| `BUGFOUND_API_KEY`, `BUGFOUND_BASE_URL`, `BUGFOUND_MODEL`, `BUGFOUND_FALLBACK_MODELS` | `runtime/bugfound.env` | Override engagement saat ini. Paritas config-vs-env adalah gate P0; cek dengan `doctor` sebelum run. |
| `H1_API_TOKEN`, `BC_API_TOKEN`, `INTIGRITI_TOKEN` | `runtime/bugfound.env` | CLI hanya menerima **nama** via `--api-key-env`; nilai tidak dibaca, ditulis, atau dicatat. |
| `RUST_LOG` | `environment` di compose | Default `info`. Batasi `debug`/`trace` pada environment dengan log sensitif. |
| `HTTP_PROXY`, `HTTPS_PROXY`, `ALL_PROXY` (+ huruf kecil) | `environment` di compose | Dikosongkan: proxy mem-bypass DNS pinning dan pemeriksaan egress aplikasi. |
| `BUGFOUND_VERSION` | build arg | Metadata label OCI saja, bukan rahasia. |

Env file harus berada di host, mode `0600`, dan masuk `.gitignore`. Kunci yang
pernah muncul di chat/percakapan wajib dirotasi sebelum deployment apa pun.

## 3. Konfigurasi

Siapkan config di host. Nilai `api_key = "env:OPENAI_API_KEY"` berarti BugFound
membaca kunci dari environment variable saat proses start.

```sh
mkdir -p ./runtime
cp config/bugfound.example.toml ./runtime/bugfound.toml
$EDITOR ./runtime/bugfound.toml
```

Contoh bagian yang relevan:

```toml
[llm]
base_url = "https://llm.internal.example.com/v1"
api_key = "env:OPENAI_API_KEY"
default_model = ""

[agent]
mode = "ask"

[storage]
path = ".bugfound/bugfound.db"

[scope]
engagement = "PROGRAM-2026"
in_scope = ["*.example.com"]
out_of_scope = ["prod-admin.example.com"]
```

## 4. API key via environment variable

Jangan menaruh kunci literal di `bugfound.toml` atau di image. Suntikkan lewat
environment saat `docker run`:

```sh
export OPENAI_API_KEY="$(cat /run/secrets/openai_api_key)"

docker run --rm \
  -e OPENAI_API_KEY \
  -v "$PWD/runtime/bugfound.toml:/work/bugfound.toml:ro" \
  bugfound:0.1.0 run --goal "cek scope" --cwd /work
```

Jika memakai file env, pastikan mode `0600` dan file tidak di-commit:

```sh
docker run --rm --env-file ./runtime/bugfound.env ...
```

> `RUST_LOG` dihormati (mis. `-e RUST_LOG=bugfound_core=debug`). Batasi level
> `debug`/`trace` pada lingkungan yang menghasilkan log sensitif.

## 5. Volume untuk SQLite dan workspace

`storage.path` bersifat relatif terhadap `WORKDIR` (`/work`), sehingga database
default berada di `/work/.bugfound/bugfound.db`. Gunakan **named volume** untuk DB
dan **bind mount** untuk workspace engagement:

```sh
docker volume create bugfound-db
mkdir -p ./engagement
```

Contoh sesi lengkap:

```sh
docker run --rm -it \
  --name bugfound \
  --read-only \
  --cap-drop ALL \
  --security-opt no-new-privileges \
  --network bugfound-egress \
  --log-driver json-file \
  --log-opt max-size=10m \
  --log-opt max-file=3 \
  -e OPENAI_API_KEY \
  -e RUST_LOG=info \
  -v "$PWD/runtime/bugfound.toml:/work/bugfound.toml:ro" \
  -v "bugfound-db:/work/.bugfound" \
  -v "$PWD/engagement:/work/engagement" \
  bugfound:0.1.0 \
  run --goal "enumerate in-scope hosts" --cwd /work/engagement
```

Perintah operasional lain memakai mount yang sama:

```sh
# Tinjau tool call sebelum approve
docker run --rm -it \
  -v "$PWD/runtime/bugfound.toml:/work/bugfound.toml:ro" \
  -v "bugfound-db:/work/.bugfound" \
  -v "$PWD/engagement:/work/engagement" \
  bugfound:0.1.0 approve --session <SESSION_ID> --cwd /work/engagement

docker run --rm \
  -v "$PWD/runtime/bugfound.toml:/work/bugfound.toml:ro" \
  -v "bugfound-db:/work/.bugfound" \
  -v "$PWD/engagement:/work/engagement" \
  bugfound:0.1.0 sessions

docker run --rm \
  -v "$PWD/runtime/bugfound.toml:/work/bugfound.toml:ro" \
  -v "bugfound-db:/work/.bugfound" \
  -v "$PWD/engagement:/work/engagement" \
  bugfound:0.1.0 report --session <SESSION_ID> --output /work/engagement/report.md
```

Catat **SESSION_ID** dari output `run`/`sessions`; semua perintah harus memakai
`--cwd` yang sama dengan sesi awal.

Dengan Compose, mount yang sama didefinisikan sekali di `docker-compose.yml`:
`bugfound-db:/work/.bugfound` untuk DB (termasuk `-wal`/`-shm`), bind mount
`./runtime/bugfound.toml:/work/bugfound.toml:ro` untuk config, dan
`./engagement:/work/engagement` untuk workspace/report. Karena rootfs read-only,
menulis ke path selain `/work` atau `/tmp` akan gagal — itu disengaja. Jangan
menjalankan dua proses `bugfound` yang memakai volume DB yang sama.

## 6. Egress firewall

Terapkan **default-deny egress** di host sebagai tambahan pembatasan di level
aplikasi. Contoh nftables di bawah menolak proxy environment dan alamat IPv6
6to4/Teredo; sesuaikan alamat LLM API dan target in-scope:

```sh
nft add table inet bugfound_egress
nft add chain inet bugfound_egress output '{ type filter hook output priority 0 ; policy drop ; }'

# Koneksi established dan loopback
nft add rule inet bugfound_egress output ct state established,related accept
nft add rule inet bugfound_egress output oif lo accept

# DNS ke resolver internal saja
nft add rule inet bugfound_egress output udp dport 53 ip daddr <RESOLVER_IP> accept

# Blokir RFC1918, link-local, metadata cloud, multicast (IPv4)
nft add rule inet bugfound_egress output ip daddr { 127.0.0.0/8, 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, 169.254.0.0/16, 100.64.0.0/10, 224.0.0.0/4, 240.0.0.0/4 } drop

# Blokir loopback/link-local/ULA/unique IPv6 (termasuk 6to4 2002::/16, Teredo 2001::/32)
nft add rule inet bugfound_egress output ip6 daddr { ::1/128, fc00::/7, fe80::/10, 2002::/16, 2001::/32, ff00::/8 } drop

# Izinkan endpoint LLM dan target in-scope
nft add rule inet bugfound_egress output ip daddr <LLM_API_IP> tcp dport 443 accept
nft add rule inet bugfound_egress output ip daddr <IN_SCOPE_CIDR> tcp dport { 80, 443 } accept

# Kosongkan proxy environment pada container
docker run ... \
  -e HTTP_PROXY= -e HTTPS_PROXY= -e ALL_PROXY= \
  -e http_proxy= -e https_proxy= -e all_proxy= \
  bugfound:0.1.0 ...
```

Jalankan container di network khusus (`--network bugfound-egress`). Untuk pembatasan
lebih ketat, arahkan semua egress lewat proxy allowlist dan blokir akses langsung ke
internet dari container.

## 7. Backup dan restore SQLite

Database memakai mode WAL. Jangan menyalin file `.db` saja saat proses aktif —
pakai perintah `.backup` (atau `.restore`) dari `sqlite3`. Sertakan juga file
report yang dihasilkan (`/work/engagement/report*.md`) dan config di
`/work/bugfound.toml` dalam paket backup; simpan hash report untuk verifikasi.
Drill lengkap v4→v5 (backup → restore → `bugfound verify-log`) ada di
`docs/RUNBOOK.md`.

Hentikan dulu proses BugFound yang memakai volume:

```sh
docker ps --filter name=bugfound
docker stop <CONTAINER>
```

Backup:

```sh
mkdir -p ./backup
docker run --rm \
  -v "bugfound-db:/work/.bugfound" \
  -v "$PWD/backup:/backup" \
  alpine:3.20 \
  sh -c 'apk add --no-cache sqlite >/dev/null && sqlite3 /work/.bugfound/bugfound.db ".backup /backup/bugfound-$(date +%F).db"'
```

Restore:

```sh
docker run --rm \
  -v "bugfound-db:/work/.bugfound" \
  -v "$PWD/backup:/backup:ro" \
  alpine:3.20 \
  sh -c 'apk add --no-cache sqlite >/dev/null && sqlite3 /work/.bugfound/bugfound.db ".restore /backup/bugfound-2026-11-19.db"'
```

Verifikasi integritas dan simpan backup di lokasi terpisah (enkripsi at-rest):

```sh
docker run --rm -v "bugfound-db:/work/.bugfound" alpine:3.20 \
  sh -c 'apk add --no-cache sqlite >/dev/null && sqlite3 /work/.bugfound/bugfound.db "PRAGMA integrity_check;"'
```

## 8. Rotasi kunci API

Kunci dibaca dari environment sekali saat proses start, jadi rotasi memerlukan restart
container.

```sh
# 1. Terbitkan kunci baru di provider LLM, simpan di secret store host
printf '%s' 'sk- BARU' > /run/secrets/openai_api_key
chmod 600 /run/secrets/openai_api_key

# 2. Hentikan container lama
docker stop <CONTAINER> 2>/dev/null || true
docker rm <CONTAINER> 2>/dev/null || true

# 3. Jalankan ulang dengan kunci baru (lihat contoh docker run di bagian 5)
export OPENAI_API_KEY="$(cat /run/secrets/openai_api_key)"

# 4. Uji kunci baru, lalu cabut kunci lama di provider
docker run --rm -e OPENAI_API_KEY \
  -v "$PWD/runtime/bugfound.toml:/work/bugfound.toml:ro" \
  -v "bugfound-db:/work/.bugfound" \
  bugfound:0.1.0 sessions
```

Simpan kunci lama beberapa saat untuk rollback, lalu hapus dari provider dan secret
store. Batasi akses ke Docker socket karena environment terlihat di `docker inspect`.

## 9. Log handling

- BugFound menulis log ke stdout/stderr lewat `tracing`; atur verbositas dengan
  `RUST_LOG`.
- Batasi ukuran log Docker seperti contoh di bagian 5 (`max-size=10m`, `max-file=3`)
  dan kirim ke collector pusat via `--log-driver syslog` atau fluentbit.
- Gunakan `docker logs <CONTAINER>` untuk investigasi. Batasi `debug`/`trace` pada
  lingkungan dengan log sensitif.
- Event audit juga tersimpan di SQLite (`bugfound logs --session <ID>`) dan ikut
  ter-backup bersama DB.

## 10. Batasan operasional & caveat keamanan

- **Tidak ada OS sandbox selain container.** Image hanya mengurangi permissions:
  ia tidak melindungi dari escape container, root host, atau target berbahaya
  yang diizinkan oleh scope. Jalankan di host/VM khusus, bukan mesin harian.
- **Egress allowlist adalah tanggung jawab operator.** Jaringan bridge Docker
  secara default mengizinkan keluar; image TIDAK memasang firewall. Terapkan
  default-deny di host (§6) hanya ke provider + target yang diotorisasi, dan
  verifikasi bahwa metadata endpoint/cloud tidak bisa dicapai.
- **Approval tetap manusia.** `mode = "ask"` dan tinjau setiap tool call. Jangan
  menambahkan `shell_exec` ke `allowed_tools`. Guardrail substring pada
  `ShellExecTool` bukan security boundary.
- **Tidak ada parallel sessions.** Satu proses `bugfound` per DB; satu operator
  per sesi; single-node. Tidak ada multi-tenancy, clustering, atau web UI.
- **Yang TIDAK dijamin image:** custom AppArmor/SELinux, custom seccomp JSON,
  enkripsi DB at-rest, pemindaian secret di log, dan pencegahan dua proses pada
  DB yang sama. Semua itu harus disiapkan/diawasi di level host.
- Isolasi OS yang disarankan: container/VM dengan egress default-deny, non-root
  UID/GID 10001, `--cap-drop ALL`, `--read-only`, tmpfs, `no-new-privileges`.
- Pantau pertumbuhan history dan biaya LLM untuk sesi panjang; gunakan
  `bugfound prune --dry-run` sebelum penghapusan nyata (lihat RUNBOOK).
